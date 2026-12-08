"""A capacity limit that can change while callers hold slots."""

import os
import tempfile
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import Condition, Lock, local


GIB = 1024 ** 3


def _fields(path):
    try:
        return dict(line.replace(":", "", 1).split()[:2] for line in path.read_text().splitlines() if line.strip())
    except (OSError, ValueError):
        return {}


def _number(value):
    return int(value) if value and value.isdecimal() else None


def _counter(path):
    try:
        return _number(path.read_text().strip())
    except OSError:
        return None


@dataclass(frozen=True)
class MemorySample:
    available_bytes: int | None
    total_bytes: int | None
    cgroup_remaining_bytes: int | None = None
    cgroup_oom_kill: int | None = None

    def evidence(self, after):
        result = dict(start_available_bytes=self.available_bytes, end_available_bytes=after.available_bytes)
        if self.cgroup_oom_kill is not None and after.cgroup_oom_kill is not None:
            result["host_cgroup_oom_kill_delta"] = max(0, after.cgroup_oom_kill - self.cgroup_oom_kill)
        return result


def sample_memory(proc=Path("/proc"), cgroups=Path("/sys/fs/cgroup")):
    info = _fields(proc / "meminfo")
    available, total = (_number(info.get(field)) for field in ("MemAvailable", "MemTotal"))
    available = available * 1024 if available is not None else None
    total = total * 1024 if total is not None else None
    remaining = oom = None
    try:
        groups = (proc / "self/cgroup").read_text().splitlines()
    except OSError:
        groups = []
    for line in groups:
        _, _, membership = line.partition(":")
        controllers, _, name = membership.partition(":")
        if controllers and "memory" not in controllers.split(","):
            continue
        base = cgroups / "memory" if controllers else cgroups
        # The mount can be rooted at the current cgroup inside a container.
        relative = Path(name.lstrip("/"))
        group = base / relative if ".." not in relative.parts else base
        while not group.is_dir() and group != base:
            group = group.parent
        events = "memory.oom_control" if controllers else "memory.events"
        oom = _number(_fields(group / events).get("oom_kill"))
        while group.is_relative_to(base):
            limit = _counter(group / ("memory.limit_in_bytes" if controllers else "memory.max"))
            usage = _counter(group / ("memory.usage_in_bytes" if controllers else "memory.current"))
            if limit is not None and limit < 2 ** 60:
                total = limit if total is None else min(total, limit)
                if usage is not None:
                    free = max(0, limit - usage)
                    remaining = free if remaining is None else min(remaining, free)
            if group == base:
                break
            group = group.parent
        break
    if remaining is not None:
        available = remaining if available is None else min(available, remaining)
    return MemorySample(available, total, remaining, oom)


class MemoryPressure:
    def __init__(self):
        self._lock = Lock()
        self._last_sample = float("-inf")
        self.sample = MemorySample(None, None)
        self.paused = False
        self.recovery_samples = 0

    def status(self, *, now=None):
        with self._lock:
            now = time.monotonic() if now is None else now
            if now - self._last_sample >= 1:
                self._last_sample = now
                self.sample = sample_memory()
                available = self.sample.available_bytes
                if available is not None and available < 3 * GIB:
                    self.paused = True
                if self.paused:
                    self.recovery_samples = (self.recovery_samples + 1 if available is not None
                                             and available >= 7 * GIB // 2 else 0)
                    if self.recovery_samples >= 3:
                        self.paused = False
                        self.recovery_samples = 0
            return dict(asdict(self.sample), paused=self.paused, recovery_samples=self.recovery_samples)


class CompileLock:
    """One host-wide slot, reentrant within the worker thread holding its claim."""

    def __init__(self, *, enabled, path=None):
        path = path or os.getenv("PROOFMESH_COMPILE_LOCK_PATH")
        default_dir = "/tmp" if os.name == "posix" else tempfile.gettempdir()
        self.path = Path(path) if path else Path(default_dir, "proofmesh-compile.lock")
        total = sample_memory().total_bytes if enabled else None
        self.enabled = enabled and (path is not None or total is None or total <= 8 * GIB)
        self._held = local()

    @contextmanager
    def slot(self, *, blocking=True):
        if not self.enabled or getattr(self._held, "value", False):
            yield True
            return
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o660)
        try:
            if not self._acquire(fd, blocking):
                yield False
                return
            self._held.value = True
            try:
                yield True
            finally:
                self._held.value = False
        finally:
            os.close(fd)

    @staticmethod
    def _acquire(fd, blocking):
        if os.name != "nt":
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                return False
            return True

        import errno
        import msvcrt

        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return True
            except OSError as exc:
                if exc.errno != errno.EACCES:
                    raise
                if not blocking:
                    return False
                time.sleep(0.1)


class Capacity:
    def __init__(self, limit):
        self._condition = Condition()
        self._active = 0
        self.limit = limit

    def resize(self, limit):
        if type(limit) is not int or limit < 1:
            raise ValueError("capacity must be a positive integer")
        with self._condition:
            self.limit = limit
            self._condition.notify_all()

    @property
    def active(self):
        with self._condition:
            return self._active

    def acquire(self, blocking=True, *, minimum_limit=0):
        with self._condition:
            if blocking:
                self._condition.wait_for(lambda: self._active < self.limit)
            elif self._active >= max(self.limit, minimum_limit):
                return False
            self._active += 1
            return True

    def release(self):
        with self._condition:
            if self._active == 0:
                raise ValueError("no active slot")
            self._active -= 1
            self._condition.notify()

    def __enter__(self):
        self.acquire()

    def __exit__(self, *exc):
        self.release()
