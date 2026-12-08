"""Static checks, local Lean compilation, and opt-in container preflight."""

import hashlib
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import tempfile
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

from .capacity import Capacity, CompileLock, sample_memory
from .guard import (_IMPORT_LINE_RE, check_lean_source, check_scoped_fragment, normalize_sublemma_hygiene,
                    signature_present, visible_source)
from .local_config import build_lean_env, find_lake_in_dir

RESULT_TIMING_FIELDS = ("queue_wait_ms", "container_startup_ms", "lean_compile_ms")
RESULT_EXECUTION_FIELDS = (
    "execution_class",
    "retryable",
    "counts_toward_job_outcome",
    "suggested_action",
    "resource_limits",
)
RESULT_FAILURE_FIELDS = ("failure_stage", "failure_source")
FAILURE_ORIGINS = {"dependency_load": "lean_object", "launcher": "lake"}
NO_VERIFIER_CAPACITY = "No verifier capacity: worker environment fault"
EXECUTION_CLASSES = ("LEAN_DIAG", "RESOURCE_LIMIT", "ENV_FAULT", "TRANSPORT")
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
LEAN_OPTIONS = ["-DmaxHeartbeats=400000", "-DautoImplicit=false"]
DECLARATION_NAME = r"[A-Za-z][\w]*(?:\.[A-Za-z][\w]*)*"
BENCHMARK_SCOPE = "ProofMeshBenchmarkCandidate"
BENCHMARK_CONTRACT = "ProofMeshBenchmarkContract"
MAX_BENCHMARK_LOG_BYTES = 1024 * 1024
LEAN_START_MARKER = "ProofMeshBenchmarkLeanStarted"
_overlay_paths = ContextVar("lean_overlay_paths", default=())
_overlay_image = ContextVar("lean_overlay_image", default=None)


_diagnostic_paths = ContextVar("lean_diagnostic_paths", default=None)


@contextmanager
def capture_diagnostic_paths():
    paths = set()
    token = _diagnostic_paths.set(paths)
    try:
        yield paths
    finally:
        _diagnostic_paths.reset(token)


@contextmanager
def lean_overlays(paths, image_id=None):
    token = _overlay_paths.set(tuple(paths))
    image_token = _overlay_image.set(image_id)
    try:
        yield
    finally:
        _overlay_paths.reset(token)
        _overlay_image.reset(image_token)

_worker_lease = ContextVar("worker_compile_lease", default=None)


class VerificationCancelled(subprocess.SubprocessError):
    """The Host revoked the worker's compile lease."""


@contextmanager
def compile_lease(cancelled, remaining_seconds=None):
    deadline = None if remaining_seconds is None else time.monotonic() + remaining_seconds
    token = _worker_lease.set((cancelled, deadline))
    try:
        yield
    finally:
        _worker_lease.reset(token)


def resolve_audit_target(source, signature, *, backend, l2, allow_sorry, target_module, audit_target):
    """Resolve the effective axiom-audit declaration identically for local and remote checks."""
    if l2 and target_module:
        audit_target = target_module
    errors = []
    if (backend == "lean" or l2) and not allow_sorry and audit_target is None:
        declaration = re.match(r"theorem ([A-Za-z][\w]*(?:\.[A-Za-z][\w]*)*)(?=\s)", signature or "")
        if declaration:
            audit_target = declaration[1]
            if audit_target == "goal":
                visible = visible_source(source)
                matches = re.findall(r"^\s*namespace\s+(ProofMesh\.Node_[A-Za-z0-9_]+)\s*$", visible or "", re.M)
                if len(matches) == 1:
                    audit_target = f"{matches[0]}.goal"
                elif len(matches) > 1:
                    errors.append("ambiguous ProofMesh.Node namespace; pass explicit audit_target")
        else:
            errors.append("strict verification requires an audit target or a frozen theorem signature")
    return audit_target, errors


@dataclass
class VerifyResult:
    ok: bool
    guard_ok: bool
    errors: list[str]
    lean_error_digest: str
    verifiable_fact: str
    duration_ms: int
    peak_rss_mb: float | None
    backend: str
    compiler_checked: bool
    diagnostic: str = ""
    queue_wait_ms: int | None = None
    container_startup_ms: int | None = None
    lean_compile_ms: int | None = None
    # A host-only routing outcome, outside the serialized compiler verdict.
    environment_unavailable = False
    verification_pending = False
    # Execution-axis classification is assigned by the Host or local verifier. It is
    # deliberately separate from ``failure_class``, which describes the mathematical
    # reason a contributor chose to change approach.
    execution_class: str | None = None
    retryable: bool = False
    counts_toward_job_outcome: bool = True
    suggested_action: str = ""
    resource_limits: dict | None = None
    failure_stage: str | None = None
    failure_source: str | None = None
    cache_hit: bool = False

    @classmethod
    def failure(cls, backend, message):
        return cls(False, True, [message], message[:300], "", 0, None, backend, False, message)

    def receipt(self, *, provenance=False):
        payload = asdict(self)
        if not provenance:
            # These receipts are also read by an older Host after a rollback.
            for field in RESULT_FAILURE_FIELDS:
                del payload[field]
        return payload


LEAN_ERROR = re.compile(r"^(?:([^\r\n]+?\.lean):(\d+):\d+: )?error: ?([^\r\n]*)\r?$", re.M)
OLEAN_PATH = r"[^'\r\n]+\.olean(?:\.(?:private|server))?"
MISSING_OBJECT = re.compile(rf"object file '({OLEAN_PATH})' of module ({DECLARATION_NAME}) does not exist")
UNREADABLE_OBJECT = re.compile(rf"(?:failed|unable|cannot) to (?:read|open|load|map) file '({OLEAN_PATH})'[,:] .+")


def lean_error_context(diagnostic, source):
    """Lean reports import failures before elaborating the first command."""
    errors = list(LEAN_ERROR.finditer(diagnostic.removeprefix("verifier dependency missing: ")))
    imports = {}
    if source is not None:
        for line_no, line in enumerate((visible_source(source) or "").splitlines(), 1):
            if match := _IMPORT_LINE_RE.fullmatch(line):
                imports[line_no] = match[1]
            elif line.strip():
                break
        for error in errors:
            if error[2] and is_proof_diagnostic(error) and int(error[2]) not in imports:
                return error, imports, True
    return errors[0] if errors else None, imports, False


def is_proof_diagnostic(error):
    return error[1].replace("\\", "/").rsplit("/", 1)[-1].lower() == "proof.lean"


def dependency_object_failure(error, imports, in_body):
    if not error or in_body or (error[2] and (not is_proof_diagnostic(error) or int(error[2]) not in imports)):
        return False
    missing = MISSING_OBJECT.fullmatch(error[3])
    match = missing or UNREADABLE_OBJECT.fullmatch(error[3])
    if not match:
        return False
    path = match[1].replace("\\", "/").removesuffix(".private").removesuffix(".server")
    # Accept a direct import's object, or an object in a compiler search root
    # (including transitive dependencies). The remote Host cannot stat worker paths.
    if missing and not ("/" + path).endswith("/" + missing[2].replace(".", "/") + ".olean"):
        return False
    return (bool(re.search(r"/(?:lib/lean|overlays/[0-9a-f]+)(?:/[^/]+)+\.olean$", path))
            or any(("/" + path).endswith("/" + module.replace(".", "/") + ".olean")
                   for module in imports.values()))


def apply_execution_class(result, *, force=False, source=None):
    """Attach the server-owned execution classification to a verification result."""
    if result.ok:
        result.execution_class = None
        result.retryable = False
        result.counts_toward_job_outcome = True
        result.suggested_action = ""
        result.failure_stage = result.failure_source = None
        return result

    classified = result.execution_class is not None and not force
    if classified and (result.execution_class != "ENV_FAULT" or result.failure_stage or source is None):
        return result

    diagnostic = result.diagnostic or "\n".join(result.errors) or result.lean_error_digest
    error, imports, in_body = lean_error_context(diagnostic, source)
    if (in_body and int(error[2]) <= len(source.splitlines())
            and diagnostic.startswith("verifier dependency missing: ")):
        # v2.12.0 could suppress compiler evidence based on the text of a body diagnostic.
        result.compiler_checked = True
    text = "\n".join([result.diagnostic or "", result.lean_error_digest or "", *result.errors]).lower()
    package_dirs = {part.lower() for part in re.findall(
        r"/packages/([^/\s']+)/\.lake/build/lib/lean", text)}
    missing_modules = {part.lower() for part in re.findall(
        r"no directory '([^']+)' or file '\1\.olean' in the search path entries", text)}
    unknown_import = bool(error and not in_body and re.fullmatch(r"unknown module prefix '[^']+'", error[3]))
    unbuilt_dependency = unknown_import and bool(package_dirs & missing_modules)
    if dependency_object_failure(error, imports, in_body):
        result.failure_stage = "dependency_load"
    elif not result.compiler_checked and re.search(r"^error: .*\blake(?:file\.(?:lean|toml)|-manifest\.json)\b", text, re.M):
        result.failure_stage = "launcher"
    else:
        result.failure_stage = None
    result.failure_source = FAILURE_ORIGINS.get(result.failure_stage)
    if classified:
        return result
    retryable = False
    if not result.guard_ok or (in_body and result.compiler_checked):
        execution_class = "LEAN_DIAG"
        action = "Revise the Lean proof using the attached compiler diagnostic."
    elif result.failure_stage:
        execution_class = "ENV_FAULT"
        retryable = True
        action = "Retry on another verifier worker; this attempt is an environment fault."
    elif any(marker in text for marker in (
            "http 499", "http error 499", "connection reset", "connection refused",
            "remote end closed", "remote verifier closed", "remote verification timed out",
            "verification lease revoked", "no verifier completed job in time")):
        execution_class = "TRANSPORT"
        retryable = True
        action = "Retry the same request after a short backoff."
    elif any(marker in text for marker in (
            "no space left on device", "errno 28", "no such image", "cannot connect to the docker daemon",
            "missing verifier executable", "launcher exited without observable lean execution",
            "no online verifier supports", "no compatible online",
            "configured verifier image is not allowed",
            "remote l2 is disabled", "module build failed",
            "missing or malformed lean axiom report", "toolkit preflight did not complete")) or unbuilt_dependency or (
                not result.compiler_checked and text.startswith("verifier dependency missing:")):
        execution_class = "ENV_FAULT"
        retryable = True
        action = "Retry on another verifier worker; this attempt is an environment fault."
    elif (re.search(r"\boom\b", text) or any(marker in text for marker in (
            "exit 137", "out of memory", "memory limit", "resource limit",
            "exceeded its sandbox time budget", "timed out after", "timeout expired",
            "resourcelimit"))):
        execution_class = "RESOURCE_LIMIT"
        retryable = True
        action = "Retry on a larger verifier tier, or split and simplify the proof."
    elif result.backend != "mock" and not result.compiler_checked:
        # Older clients do not carry execution-stage evidence beyond this flag.
        execution_class = "ENV_FAULT"
        retryable = True
        action = "Retry on another verifier worker; the compiler did not produce a verdict."
    else:
        execution_class = "LEAN_DIAG"
        action = "Revise the Lean proof using the attached compiler diagnostic."

    result.execution_class = execution_class
    result.retryable = retryable
    result.counts_toward_job_outcome = execution_class == "LEAN_DIAG"
    result.suggested_action = action
    if not result.counts_toward_job_outcome:
        result.verifiable_fact = ""
    return result


def prepare_source(source, signature, allow_sorry, target_module, allowed_imports, l2, audit_target):
    """Use identical static checks before local compilation or remote dispatch."""
    source = source if l2 or (audit_target and signature is None) else normalize_sublemma_hygiene(source)
    guard = check_lean_source(source, allowed_imports=set(allowed_imports or ()), target_module=target_module,
                              forbid_global_simp=True, allow_sorry=allow_sorry)
    errors = list(guard.errors)
    if guard.ok and signature is not None and not signature_present(source, signature):
        errors.append("expected exactly one frozen theorem signature")
    if audit_target is not None and not re.fullmatch(DECLARATION_NAME, audit_target):
        errors.append("invalid target theorem name")
    return source, guard, errors


def _sandbox_timeouts(total_timeout, *, max_kill_after=5, max_grace=15):
    """Split total_timeout into (inner, kill_after, outer) with inner + kill_after < outer."""
    if total_timeout >= max_kill_after + 6:
        kill_after = max_kill_after
        grace = max(kill_after + 3, min(max_grace, total_timeout // 10))
        inner = total_timeout - grace
        outer = total_timeout
    elif total_timeout >= 3:
        kill_after = min(max_kill_after, max(1, total_timeout // 4))
        teardown = max(1, min(3, (total_timeout - kill_after) // 3))
        inner = max(1, total_timeout - kill_after - teardown)
        outer = max(total_timeout, inner + kill_after + 1)
    else:
        inner = 1
        kill_after = 1
        outer = inner + kill_after + 1
    return inner, kill_after, outer


def docker_task_volume(path, destination, *, readonly, shared=False):
    mode = "ro" if readonly else "rw"
    if Path("/sys/fs/selinux/enforce").is_file():
        mode += ",z" if shared else ",Z"
    return ["--volume", f"{Path(path).resolve()}:{destination}:{mode}"]


def _overlay_command(source, paths, build, *, docker, lean_args, l2=False):
    mounts = []
    search = []

    def mount(host, guest, readonly=True, shared=False):
        host = str(Path(host).resolve())
        if docker:
            mounts.extend(docker_task_volume(host, guest, readonly=readonly, shared=shared))
        else:
            mounts.extend(("--ro-bind" if readonly else "--bind", host, guest))

    for index, path in enumerate(paths):
        guest = f"/tmp/proofmesh-overlay-{index}"
        mount(path, guest, shared=True)
        search.append(guest)
    if build is None:
        name = "/proof.lean" if docker else "/tmp/proof.lean"
        if l2:
            mounts.extend(("--mount", f"type=bind,src={Path(source).resolve()},dst={name},readonly"))
        else:
            mount(source, name)
        compile_args = [*lean_args, name]
    else:
        output, relative = build
        mount(source, "/tmp/proofmesh-source")
        mount(output, "/tmp/proofmesh-output", readonly=False)
        name = relative.as_posix()
        compile_args = [*lean_args, "-R", "/tmp/proofmesh-source", "-o",
                        f"/tmp/proofmesh-output/{name}.olean", f"/tmp/proofmesh-source/{name}.lean"]
    lean = ["lean", *compile_args]
    if search:
        lean = ["sh", "-c", 'export LEAN_PATH="$1${LEAN_PATH:+:$LEAN_PATH}"; shift; exec "$@"',
                "proofmesh-overlays", ":".join(search), *lean]
    return mounts, lean


# Run after lake has set up LEAN_PATH. The wrapper shares Lean's cgroup and
# reports its high-water mark before docker run --rm tears the container down.
_DOCKER_METRICS = r"""
read -r start rest 2>/dev/null < /proc/uptime || start=-
"$@"
status=$?
read -r end rest 2>/dev/null < /proc/uptime || end=-
peak=-
oom=-
while IFS=: read -r id controllers group; do
    case ",$controllers," in
        ,,) dir="/sys/fs/cgroup${group%/}"; file="$dir/memory.peak"; events="$dir/memory.events" ;;
        *,memory,*) dir="/sys/fs/cgroup/memory${group%/}"; file="$dir/memory.max_usage_in_bytes"; events="$dir/memory.oom_control" ;;
        *) continue ;;
    esac
    if [ -r "$events" ]; then
        while read -r key value; do
            if [ "$key" = oom_kill ]; then oom="$value"; break; fi
        done < "$events"
    fi
    if [ -r "$file" ] && read -r peak < "$file"; then break; fi
    peak=-
done 2>/dev/null < /proc/self/cgroup
if [ "$oom" = - ]; then
    printf '\n%s %s %s %s\n' "$0" "$start" "$end" "$peak"
else
    printf '\n%s %s %s %s %s\n' "$0" "$start" "$end" "$peak" "$oom"
fi
exit "$status"
"""


@dataclass
class _CompileUsage:
    peak_rss_mb: float | None = None
    container_startup_ms: int | None = None
    lean_compile_ms: int | None = None
    cgroup_oom_kill: int | None = None


_DOCKER_TRAILER_LIMIT = 256


def _read_docker_usage(output, marker, elapsed_ms):
    # Only consume the wrapper's final record. Preserve compiler output byte
    # for byte, including a missing final newline (axiom audits read the tail).
    end = output.seek(0, os.SEEK_END)
    offset = max(0, end - _DOCKER_TRAILER_LIMIT)
    output.seek(offset)
    trailer = re.search(rb"\n" + marker.encode() + rb" (\S+) (\S+) (\S+)(?: (\S+))?\n\Z", output.read(_DOCKER_TRAILER_LIMIT))
    usage = _CompileUsage()
    if trailer is None:
        return usage
    output.truncate(offset + trailer.start())
    start, finish, peak, oom = trailer.groups()
    if oom and re.fullmatch(rb"[0-9]{1,20}", oom):
        usage.cgroup_oom_kill = int(oom)
    if re.fullmatch(rb"[0-9]{1,20}", peak):
        usage.peak_rss_mb = int(peak) / (1024 ** 2)
    if all(re.fullmatch(rb"[0-9]{1,12}\.[0-9]{2}", stamp) for stamp in (start, finish)):
        # /proc/uptime is monotonic with centisecond resolution.
        inner_ms = (int(finish.replace(b".", b"")) - int(start.replace(b".", b""))) * 10
        if 0 <= inner_ms <= elapsed_ms + 10:
            usage.lean_compile_ms = min(inner_ms, elapsed_ms)
            usage.container_startup_ms = elapsed_ms - usage.lean_compile_ms
    return usage


def build_l1_docker_command(source_path, image, *, timeout, memory, cpus, pids_limit, kill_after=5,
                            overlays=(), overlay_build=None, metrics_marker=None):
    mounts, lean = _overlay_command(source_path, overlays, overlay_build, docker=True,
                                    lean_args=[f"--threads={cpus}", *LEAN_OPTIONS])
    if metrics_marker:
        lean = ["sh", "-c", _DOCKER_METRICS, metrics_marker, *lean]
    return [
        "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
        "--pids-limit", str(pids_limit), "--cpus", str(cpus), "--memory", memory, "--memory-swap", memory,
        "--ulimit", "fsize=67108864:67108864", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "1000:1000", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=128m",
        "--env", "LAKE_ARTIFACT_CACHE=true", "--env", "LAKE_RESTORE_ARTIFACTS=true",
        *mounts,
        image, "timeout", f"--kill-after={kill_after}", str(timeout), "lake", "env", *lean,
    ]


def _scope_env(env):
    return {**env, **{k: os.environ[k] for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}}


@lru_cache(maxsize=4)
def _probe(command, systemd=False):
    env = build_lean_env()
    try:
        return subprocess.run(command, env=_scope_env(env) if systemd else env, timeout=5,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


_BWRAP_RUNTIME = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc/ld.so.cache",
                  "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/localtime")


def _bwrap_rootfs(executable="bwrap"):
    command = [executable, "--unshare-all", "--clearenv", "--tmpfs", "/", "--dev", "/dev",
               "--proc", "/proc", "--tmpfs", "/tmp", "--die-with-parent"]
    for path in _BWRAP_RUNTIME:
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    return command


# systemd may accept resource properties for a controller that isn't delegated.
# Check the kernel's limits inside the actual scope before starting any payload.
_SCOPE_EXEC = """
import os
import sys
from pathlib import Path

memory, pids, cpus = map(int, sys.argv[1:4])
try:
    path = next(line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::"))
    group = Path("/sys/fs/cgroup") / path.lstrip("/")
    quota, period = map(int, (group / "cpu.max").read_text().split())
    bounded = (0 < quota <= cpus * period
               and int((group / "memory.max").read_text()) <= memory
               and int((group / "memory.swap.max").read_text()) == 0
               and int((group / "pids.max").read_text()) <= pids)
except (OSError, ValueError, StopIteration):
    bounded = False
if not bounded:
    sys.exit("L1 bwrap scope has missing or ineffective resource limits")
os.execvp(sys.argv[4], sys.argv[4:])
"""


def _scope_command(memory, cpus, pids_limit):
    unit = 1024 ** 3 if memory[-1].lower() == "g" else 1024 ** 2
    return ("systemd-run", "--user", "--quiet", "--scope", "-p", f"MemoryMax={memory.upper()}",
            "-p", "MemorySwapMax=0", "-p", f"TasksMax={pids_limit}", "-p", f"CPUQuota={cpus * 100}%",
            sys.executable, "-I", "-S", "-c", _SCOPE_EXEC, str(int(memory[:-1]) * unit), str(pids_limit), str(cpus))


def _bwrap_mount(path):
    home = Path.home().resolve()
    secret_dirs = (home / ".config", home / ".ssh")
    private_dirs = (*secret_dirs, home / ".elan/toolchains")
    if (home.is_relative_to(path)
            or any(directory.resolve().is_relative_to(path) for directory in private_dirs)
            or any(path.is_relative_to(directory.resolve()) for directory in secret_dirs)):
        raise ValueError(f"refusing broad or private L1 sandbox mount: {path}")
    return ["--ro-bind", str(path), str(path)]


def build_l1_bwrap_command(source_path, *, lean_bin, project_dir, memory, pids_limit, cpus=2,
                           timeout=None, kill_after=5, use_systemd_scope=True, lake_args=None,
                           overlays=(), overlay_build=None):
    env = build_lean_env(lean_bin, temp_home="/tmp")
    command = list(_scope_command(memory, cpus, pids_limit)) if use_systemd_scope else []
    command += _bwrap_rootfs()
    lake = find_lake_in_dir(lean_bin) or shutil.which("lake", path=env["PATH"])
    if lake:
        # Invoke the physical binary so linked elan toolchains need no parent or sibling mounts.
        lake = Path(lake).resolve()
        if not any(lake.is_relative_to(path) for path in _BWRAP_RUNTIME):
            prefix = lake.parent.parent
            if lake.parent.name == "bin" and (prefix / "lib/lean").is_dir():
                command += _bwrap_mount(prefix)
            else:
                command += _bwrap_mount(lake)
            env = build_lean_env(lake.parent, temp_home="/tmp")
    if project_dir:
        command += _bwrap_mount(Path(project_dir).resolve())
    if overlays or overlay_build is not None:
        mounts, lean = _overlay_command(source_path, overlays, overlay_build, docker=False,
                                        lean_args=[f"--threads={cpus}", *LEAN_OPTIONS])
        command += mounts
    else:
        if source_path is not None:
            command += ["--ro-bind", str(Path(source_path).resolve()), "/tmp/proof.lean"]
        lean = list(lake_args or ("lean", f"--threads={cpus}", *LEAN_OPTIONS, "/tmp/proof.lean"))
    for name, value in env.items():
        command += ["--setenv", name, value]
    command += ["--remount-ro", "/", "--chdir", str(Path(project_dir).resolve()) if project_dir else "/tmp"]
    inner = [str(lake or "lake"), "env", *lean]
    if timeout is not None:
        timeout_bin = shutil.which("timeout", path=env["PATH"]) or "timeout"
        inner = [timeout_bin, f"--kill-after={kill_after}", str(timeout), *inner]
    return [*command, *inner]


def build_l2_command(source_path, image, timeout=900, *, overlays=(), overlay_build=None, metrics_marker=None):
    """The image contains the pinned Lake project and caches at its WORKDIR."""
    mounts, lean = _overlay_command(source_path, overlays, overlay_build, docker=True,
                                    lean_args=["--threads=6", *LEAN_OPTIONS], l2=True)
    if metrics_marker:
        lean = ["sh", "-c", _DOCKER_METRICS, metrics_marker, *lean]
    return [
        "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
        "--pids-limit", "128", "--cpus", "6", "--memory", "12g", "--memory-swap", "12g",
        "--ulimit", "fsize=268435456:268435456", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "1000:1000",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
        "--env", "LAKE_ARTIFACT_CACHE=true", "--env", "LAKE_RESTORE_ARTIFACTS=true",
        *mounts, image, "timeout", "--kill-after=10", str(timeout), "lake", "env", *lean,
    ]


def _l2_remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("L2 preflight time budget exhausted")
    return remaining


def run_toolkit_guards(source_path, *, module, rel_path, community_imports=(),
                       toolkit_dir=None, goldbach_repo=None, timeout=120):
    toolkit_dir = toolkit_dir or os.getenv("PROOFMESH_TOOLKIT_DIR")
    goldbach_repo = goldbach_repo or os.getenv("PROOFMESH_GOLDBACH_REPO")
    if not toolkit_dir or not goldbach_repo:
        return
    script = Path(toolkit_dir, "scripts", "check_guards.py")
    cmd = [sys.executable, str(script), str(source_path), "--repo", str(goldbach_repo),
           "--module", module, "--rel-path", rel_path, "--community-imports", ",".join(community_imports)]
    if _worker_lease.get() is None:
        return subprocess.run(cmd, env=build_lean_env(), capture_output=True, text=True, timeout=timeout, check=True)
    with tempfile.TemporaryFile() as output:
        code, _ = run_compiler(cmd, output=output, cwd=None, local=False, timeout=timeout)
        output.seek(0)
        result = subprocess.CompletedProcess(cmd, code, output.read(4096).decode(errors="replace"))
        result.check_returncode()
        return result


class _WindowsCompilerJob:
    """Own a kill-on-close job; the gated launcher cannot spawn before assignment."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                        ("PerJobUserTimeLimit", ctypes.c_longlong),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", BasicLimits),
                        ("IoInfo", ctypes.c_ulonglong * 6),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int,
                                                    wintypes.LPVOID, wintypes.DWORD)
        kernel.SetInformationJobObject.restype = wintypes.BOOL
        kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        kernel.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel.CloseHandle.restype = wintypes.BOOL
        self.kernel = kernel
        self.handle = kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def attach(self, process):
        import ctypes
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle:
            import ctypes
            if not self.kernel.CloseHandle(self.handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self.handle = None


# The Windows gate is a trusted stdlib-only launcher. It waits until assigned
# to the job before spawning Lake; no PID lookup or post-spawn assignment race.
_WINDOWS_COMPILER_GATE = (
    "import subprocess, sys; "
    "sys.exit(subprocess.call(sys.argv[1:], stdin=subprocess.DEVNULL) "
    "if sys.stdin.buffer.read(1) == b'1' else 125)"
)


def _terminate_compiler_tree(process, job):
    if job is not None:
        job.close()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _posix_exit_observer(pid):
    """Observe exit without reaping the child; its PID still belongs to us.

    Linux and other waitid platforms use WNOWAIT. BSD/macOS Python builds
    without waitid can observe the same event via kqueue.
    """
    if all(hasattr(os, name) for name in ("waitid", "P_PID", "WEXITED", "WNOWAIT")):
        def exited():
            result = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            return result is not None and result.si_pid == pid

        return exited, lambda: None

    import select
    if not hasattr(select, "kqueue"):
        raise OSError("safe compiler process-group cleanup requires waitid(WNOWAIT) or kqueue")
    queue = select.kqueue()
    try:
        event = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                              flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                              fflags=select.KQ_NOTE_EXIT)
        try:
            queue.control([event], 0, 0)
        except ProcessLookupError:
            # The child already exited; we have not reaped it.
            return lambda: True, queue.close
        return lambda: bool(queue.control(None, 1, 0)), queue.close
    except BaseException:
        queue.close()
        raise


def _available_pipe_reader(pipe):
    """Return a nonblocking reader: None means no bytes yet, b'' means EOF.

    Windows Python 3.11 cannot set anonymous pipes nonblocking. Peek first,
    then read only the bytes available, without a competing reader thread.
    """
    fd = pipe.fileno()
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes

        peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
        peek.argtypes = (wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                         ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                         ctypes.POINTER(wintypes.DWORD))
        peek.restype = wintypes.BOOL
        handle = msvcrt.get_osfhandle(fd)

        def read():
            available = wintypes.DWORD()
            if not peek(handle, None, 0, None, ctypes.byref(available), None):
                error = ctypes.get_last_error()
                if error in (109, 232, 233):  # broken/closing/disconnected pipe
                    return b""
                raise ctypes.WinError(error)
            return os.read(fd, min(65536, available.value)) if available.value else None
    else:
        os.set_blocking(fd, False)

        def read():
            try:
                return os.read(fd, 65536)
            except BlockingIOError:
                return None
    return read


def run_compiler(cmd, *, output, cwd, timeout, local, lean_bin=None, temp_home=None, include_git=False,
                 on_invoke=None, max_output_bytes=None, on_truncate=None, deadline=None):
    env = build_lean_env(lean_bin, temp_home=temp_home, include_git=include_git)
    lease = _worker_lease.get()
    container = None
    if lease is not None:
        cancelled, lease_deadline = lease
        if cancelled.is_set():
            raise VerificationCancelled("verification lease revoked")
        if lease_deadline is not None:
            deadline = lease_deadline if deadline is None else min(deadline, lease_deadline)
    if (lease is not None or deadline is not None) and cmd[:2] == ["docker", "run"]:
        container = "proofmesh-" + uuid.uuid4().hex
        cmd = [*cmd[:2], "--name", container, *cmd[2:]]
    if Path(cmd[0]).name == "systemd-run":
        env = _scope_env(env)
    if os.name == "nt":
        executable = shutil.which(cmd[0]) if cmd[0] == "docker" else shutil.which(cmd[0], path=env["PATH"])
        if not executable:
            raise FileNotFoundError(f"missing verifier executable: {cmd[0]}")
        cmd = [executable, *cmd[1:]]
    options = dict(cwd=cwd, env=env, stdout=subprocess.PIPE if max_output_bytes is not None else output,
                   stderr=subprocess.STDOUT)
    use_wait4 = bool(local and hasattr(os, "wait4"))
    if os.name != "nt":
        options["start_new_session"] = True
    if max_output_bytes is not None:
        options["bufsize"] = 0

    written = 0

    def keep_chunk(chunk):
        nonlocal written
        keep = chunk[:max(0, max_output_bytes - written)]
        output.write(keep)
        written += len(keep)
        if len(keep) < len(chunk) and on_truncate is not None:
            on_truncate()

    job = _WindowsCompilerJob() if os.name == "nt" else None
    try:
        launch = cmd
        if job is not None:
            launch = [sys.executable, "-I", "-S", "-c", _WINDOWS_COMPILER_GATE, *cmd]
            options["stdin"] = subprocess.PIPE
        if deadline is not None and time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(cmd, timeout)
        process = subprocess.Popen(launch, **options)
    except BaseException:
        if job is not None:
            job.close()
        raise
    with process:
        reader = None
        peak = None
        close_observer = None
        owns_pid = True
        tree_cleaned = False

        def clean_tree():
            nonlocal tree_cleaned
            if not tree_cleaned:
                # Never signal a process group after reaping its leader.
                if job is not None or (owns_pid and process.returncode is None):
                    _terminate_compiler_tree(process, job)
                tree_cleaned = True

        def reap():
            nonlocal peak
            if process.returncode is not None or not owns_pid:
                return
            if use_wait4:
                _, status, usage = os.wait4(process.pid, 0)
                process.returncode = os.waitstatus_to_exitcode(status)
                divisor = 1024 ** 2 if sys.platform == "darwin" else 1024
                peak = round(usage.ru_maxrss / divisor, 2)
            else:
                process.wait()

        def drain_remaining():
            # No blocking reads: a descendant may have escaped the group or
            # retained the pipe. Incomplete diagnostics cannot certify a pass.
            nonlocal reader
            drain_deadline = time.monotonic() + 1
            while reader is not None and time.monotonic() < drain_deadline:
                chunk = reader()
                if chunk == b"":
                    reader = None
                elif chunk:
                    keep_chunk(chunk)
                else:
                    time.sleep(0.01)
            if reader is not None and on_truncate is not None:
                on_truncate()

        try:
            if job is not None:
                try:
                    job.attach(process)
                    process.stdin.write(b"1")
                    process.stdin.close()
                except BaseException:
                    # Fail closed: never release an uncontained compiler.
                    if process.poll() is None:
                        process.kill()
                    raise
            if on_invoke is not None:
                on_invoke(cmd)
            if job is None:
                exited, close_observer = _posix_exit_observer(process.pid)
            process_deadline = time.monotonic() + timeout
            if deadline is not None:
                process_deadline = min(process_deadline, deadline)
            if max_output_bytes is not None:
                reader = _available_pipe_reader(process.stdout)
            while True:
                if lease is not None and cancelled.is_set():
                    raise VerificationCancelled("verification lease revoked")
                # Poll the pipe and process together. An inherited stdout handle
                # cannot block shutdown or race a subsequent diagnostic read.
                chunk = reader() if reader is not None else None
                if chunk == b"":
                    reader = None
                elif chunk:
                    keep_chunk(chunk)
                try:
                    finished = process.poll() is not None if job is not None else exited()
                except ChildProcessError:
                    # Another reaper took ownership; the PID is no longer safe
                    # to signal. Propagate the error, never guess its status.
                    owns_pid = False
                    raise
                if finished:
                    # POSIX: leave the leader unreaped until group cleanup.
                    # Windows: the Job Object holds a kernel handle, not a PID.
                    clean_tree()
                    reap()
                    drain_remaining()
                    return process.returncode, peak
                if time.monotonic() >= process_deadline:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                if not chunk:
                    time.sleep(0.02)
        except BaseException:
            clean_tree()
            reap()
            if container is not None:
                subprocess.run([cmd[0], "rm", "-f", container], env=env, timeout=10,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            drain_remaining()
            raise
        finally:
            if close_observer is not None:
                close_observer()
            if job is not None:
                job.close()


def configured_timeout(value, name, fallback):
    if value is None:
        try:
            value = int(os.environ.get("PROOFMESH_" + name.upper(), fallback))
        except ValueError as exc:
            raise ValueError(f"{name} must be a positive integer") from exc
    if type(value) is not int or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


class VerificationChecks:
    def module_pins(self, conn, allowed_imports):
        return {}

    def template_environment_error(self, conn, imports):
        return None  # The local compiler resolves its own imports during elaboration.

    def verify_template(self, source, signature, *, target_module, allowed_imports):
        return apply_execution_class(self._check(source, signature, True, target_module, allowed_imports, l2=False),
                                     source=source)

    def verify(self, source, expected_signature, *, allow_sorry=False, target_module=None, allowed_imports=None, audit_target=None):
        return apply_execution_class(self._check(
            source, expected_signature, allow_sorry, target_module, allowed_imports, l2=False,
            audit_target=audit_target if self.backend == "lean" and not allow_sorry else None), source=source)

    def preflight(self, source, expected_signature, *, target_module=None, allowed_imports=None):
        return apply_execution_class(
            self._check(source, expected_signature, False, target_module, allowed_imports, l2=True), source=source)

    def check_axioms(self, source, target_theorem, *, allowed_imports=None):
        if not isinstance(target_theorem, str) or not target_theorem:
            raise ValueError("expected target theorem name")
        if self.backend != "lean":
            raise ValueError("axiom audit requires Lean")
        return apply_execution_class(self._check(
            source, None, False, target_theorem, allowed_imports, l2=False, audit_target=target_theorem), source=source)


class Verifier(VerificationChecks):
    mode = "local"

    def __init__(self, backend=None, project_dir=None, l2_image=None, max_concurrency=None,
                 l1_timeout=None, l2_timeout=None, lean_bin=None, goldbach_repo=None, toolkit_dir=None, *,
                 l1_sandbox=None, l1_image=None, l1_memory_limit=None, l1_pids_limit=64, l1_cpus=2,
                 unsafe_host_l1=False, require_l1_sandbox=False, allow_unsafe_host_env=True, compile_lock_path=None):
        self.l1_timeout = configured_timeout(l1_timeout, "l1_timeout", 180)
        self.l2_timeout = configured_timeout(l2_timeout, "l2_timeout", 930)
        if max_concurrency is None:
            max_concurrency = int(os.getenv("PROOFMESH_MAX_CONCURRENT_CHECKS", "2"))
        if type(max_concurrency) is not int or max_concurrency < 1:
            raise ValueError("max_concurrency must be a positive integer")
        self._compile_slots = Capacity(max_concurrency)
        self.lean_bin = lean_bin or os.getenv("PROOFMESH_LEAN_BIN")
        self.goldbach_repo = goldbach_repo
        self.toolkit_dir = toolkit_dir
        self.l1_sandbox = l1_sandbox or os.getenv("PROOFMESH_L1_SANDBOX", "auto")
        self._built_images = {}
        self._build_lock = threading.Lock()
        self.l1_image = l1_image or os.getenv("PROOFMESH_L1_IMAGE")
        self.l2_image = l2_image or os.getenv("PROOFMESH_L2_IMAGE")
        if self.l1_sandbox == "docker" and not self.l1_image:
            self.l1_image = self.l2_image
        if self.lean_bin and backend != "mock" and not find_lake_in_dir(self.lean_bin):
            raise ValueError("lean_bin must contain an executable lake")
        if not backend and not (self.lean_bin or shutil.which("lake") or self.l1_image or self.l1_sandbox == "docker"):
            raise ValueError("no Lean toolchain found (lake, lean_bin/PROOFMESH_LEAN_BIN, an L1 image or "
                             "l1_sandbox=docker); for the compile-free demo backend pass "
                             "--verifier-backend mock or Verifier(\"mock\")")
        self.backend = backend or "lean"
        self.compile_lock = CompileLock(enabled=self.backend == "lean", path=compile_lock_path)
        if self.backend not in {"lean", "mock"}:
            raise ValueError("backend must be lean or mock")
        if self.backend == "mock":
            logging.getLogger(__name__).warning(
                "MOCK BACKEND enabled: static checks only, no Lean compilation and no axiom audit")
        self.project_dir = project_dir or os.getenv("PROOFMESH_LEAN_PROJECT")
        self.l1_memory_limit = l1_memory_limit if l1_memory_limit is not None else os.getenv("PROOFMESH_L1_MEMORY_LIMIT", "8g")
        if not re.fullmatch(r"[0-9]+[gGmM]", self.l1_memory_limit) or not self.l1_memory_limit[:-1].strip("0"):
            raise ValueError("l1_memory_limit must be a positive size such as 8g or 512m")
        self.l1_pids_limit = configured_timeout(l1_pids_limit, "l1_pids_limit", 64)
        self.l1_cpus = configured_timeout(l1_cpus, "l1_cpus", 2)
        # PROOFMESH_UNSAFE_HOST_L1 stays available for direct single-operator construction such as a
        # test fixture. The entry points that compile untrusted member source (the Host and the
        # worker) pass allow_unsafe_host_env=False, so a leftover variable cannot drop a sandbox
        # requirement there.
        self.unsafe_host_l1 = unsafe_host_l1 or (allow_unsafe_host_env
                                                 and os.getenv("PROOFMESH_UNSAFE_HOST_L1") == "1")
        self.require_l1_sandbox = require_l1_sandbox
        self.use_systemd_scope = True
        self.active_sandbox = self.resolve_l1_sandbox() if self.backend == "lean" else "none"
        if self.unsafe_host_l1:
            logging.getLogger(__name__).warning(
                "UNSAFE HOST L1 enabled: Lean may execute directly on the verifier host")

    @property
    def max_concurrency(self):
        return self._compile_slots.limit

    @max_concurrency.setter
    def max_concurrency(self, value):
        self._compile_slots.resize(value)

    def resolve_l1_sandbox(self):
        mode = self.l1_sandbox
        path = build_lean_env(self.lean_bin)["PATH"]
        docker = shutil.which("docker") if os.name == "nt" else shutil.which("docker", path=path)
        bwrap = sys.platform.startswith("linux") and shutil.which("bwrap", path=path)
        if mode == "docker":
            if not (self.l1_image and docker):
                raise ValueError("L1 Docker requires an L1 image and the docker executable")
            return mode
        if mode not in ("bwrap", "auto", "none"):
            raise ValueError("unknown L1 sandbox mode")
        if mode == "auto" and self.l1_image and docker:
            return "docker"
        if mode in ("bwrap", "auto") and bwrap and _probe((*_bwrap_rootfs(bwrap), "--chdir", "/", "/bin/true")):
            scope = _scope_command(self.l1_memory_limit, self.l1_cpus, self.l1_pids_limit)
            self.use_systemd_scope = _probe((*scope, "/bin/true"), systemd=True)
            if not self.use_systemd_scope and not self.unsafe_host_l1:
                raise ValueError("L1 bwrap requires systemd-run --user --scope with memory, PID and CPU limits")
            return "bwrap"
        if mode == "bwrap":
            raise ValueError("L1 bwrap requires Linux and a working bwrap executable")
        if (self.require_l1_sandbox or mode == "none") and not self.unsafe_host_l1:
            raise ValueError("unsandboxed L1 requires --unsafe-host-l1")
        return "none"

    def supports_l1_overlays(self):
        return self.active_sandbox == "docker" or (self.active_sandbox == "bwrap" and self.use_systemd_scope)

    def compilation_image(self, image):
        return self._built_images.get(image, image)

    def build_module(self, module, image, baseline):
        """Publish an immutable local image only after the pinned project produces the requested olean."""
        from .verifier_environment import verify_image_baseline
        from .verifier_modules import IMAGE_ID, MODULE_NAME, image_inventory

        if not isinstance(module, str) or not MODULE_NAME.fullmatch(module):
            raise ValueError("invalid module name")
        verify_image_baseline(self, image, baseline)
        with self._build_lock:
            parent = self.compilation_image(image)
            inner, kill_after, outer = _sandbox_timeouts(self.l2_timeout)
            command = ["docker", "create", "--pull=never", "--network", "none", "--cap-drop", "ALL",
                       "--security-opt", "no-new-privileges", "--user", "1000:1000", "--memory", self.l1_memory_limit,
                       "--memory-swap", self.l1_memory_limit, "--cpus", str(self.l1_cpus),
                       "--pids-limit", str(self.l1_pids_limit), "--ulimit", "fsize=268435456:268435456",
                       "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=256m", "--entrypoint", "timeout", parent,
                       f"--kill-after={kill_after}", str(inner), "lake", "build", f"+{module}:olean"]
            container = subprocess.check_output(command, text=True, timeout=30).strip()
            try:
                with tempfile.TemporaryFile() as log:
                    completed = subprocess.run(["docker", "start", "--attach", container], timeout=outer,
                                               stdout=log, stderr=subprocess.STDOUT)
                    if completed.returncode:
                        log.seek(0)
                        raise ValueError(log.read(2048).decode(errors="replace") or "module build failed")
                derived = subprocess.check_output(["docker", "commit", "--change", 'ENTRYPOINT []', container],
                                                  text=True, timeout=180).strip()
                if not IMAGE_ID.fullmatch(derived):
                    raise ValueError("invalid built image ID")
                if module not in image_inventory(derived)["modules"]:
                    raise ValueError("built image does not contain the requested module")
                self._built_images[image] = derived
            finally:
                subprocess.run(["docker", "rm", "--force", container], stdout=subprocess.DEVNULL, timeout=30, check=False)

    def _check(self, source, signature, allow_sorry, target_module, allowed_imports, l2, audit_target=None):
        start = time.monotonic()
        backend = "docker" if l2 else self.backend
        audit_target, target_errors = resolve_audit_target(
            source, signature, backend=backend, l2=l2, allow_sorry=allow_sorry,
            target_module=target_module, audit_target=audit_target)
        source, guard, errors = prepare_source(source, signature, allow_sorry, target_module, allowed_imports,
                                              l2, audit_target)
        errors.extend(target_errors)
        static_rejection = bool(errors)
        compiled = False
        usage = None
        memory = None
        if not errors:
            if backend == "mock":
                # A deterministic transport fixture. Recognize the demo's explicit failure.
                if re.search(r"^\s*(?:by\s+)?fail\b", source, re.M):
                    errors.append("mock: explicit failing tactic")
            elif l2 and not self.l2_image:
                errors.append("PROOFMESH_L2_IMAGE is required for Docker preflight")
            else:
                try:
                    with self.compile_lock.slot(), self._compile_slots:
                        memory = sample_memory()
                        deadline = start + self.l2_timeout if l2 else None
                        if l2 and target_module:
                            with tempfile.TemporaryDirectory() as tmp:
                                path = Path(tmp, "Proof.lean")
                                path.write_bytes(source.encode("utf-8"))
                                run_toolkit_guards(path, module=target_module, toolkit_dir=self.toolkit_dir,
                                                   timeout=min(120, _l2_remaining(deadline)),
                                                   goldbach_repo=self.goldbach_repo,
                                                   rel_path="lean/" + target_module.replace(".", "/") + ".lean",
                                                   community_imports=sorted(m for m in allowed_imports or ()
                                                                            if m.startswith("Conjectures.")))
                        if l2:
                            errors, compiled, usage = self._compile(source, True, False, audit_target, deadline=deadline)
                        elif audit_target:
                            errors, compiled, usage = self._compile(source, l2, False, audit_target)
                        else:
                            errors, compiled, usage = self._compile(source, l2, allow_sorry)
                except subprocess.CalledProcessError as exc:
                    errors.append("Toolkit preflight did not complete: " + (exc.stderr or exc.stdout or str(exc))[:4096])
                except (OSError, subprocess.TimeoutExpired, VerificationCancelled) as exc:
                    errors.append(str(exc))
        fact = ""
        if compiled:
            fact = ("Lean rejected the generated source" if errors else
                    "Lean elaborated a draft with placeholders permitted" if allow_sorry else
                    "Lean compiled the frozen theorem")
        resource_limits = {"timeout_seconds": self.l2_timeout if l2 else self.l1_timeout}
        if not l2 and self.active_sandbox != "none":
            resource_limits["memory"] = self.l1_memory_limit
        timings = asdict(usage or _CompileUsage())
        oom = timings.pop("cgroup_oom_kill")
        if oom is not None:
            resource_limits["compile_cgroup_oom_kill"] = oom
        if memory is not None:
            resource_limits["memory_pressure"] = memory.evidence(sample_memory())
        return VerifyResult(not errors, guard.ok, errors, " ".join(" ".join(errors).split())[:300],
                            fact, round((time.monotonic() - start) * 1000), backend=backend, compiler_checked=compiled,
                            diagnostic="\n".join(errors)[:4096], **timings,
                            resource_limits=resource_limits, execution_class="LEAN_DIAG" if static_rejection else None)

    def verify_module(self, source, *, declarations, allowed_imports, trusted_suffix="",
                      certificates=(), max_heartbeats=400000, reviewed_source=False):
        """Compile a standalone module with full diagnostics and per-declaration audits.

        The evaluator alone may supply a trusted suffix or a byte-verified reference
        with embedded audits. Candidate source always passes the source guard.
        """
        declarations = tuple(declarations)
        targets = declarations + tuple(certificates)
        if not declarations or len(set(targets)) != len(targets) or any(
                not re.fullmatch(DECLARATION_NAME, name) for name in targets):
            raise ValueError("expected distinct audit declaration names")
        guard = check_lean_source(source, allowed_imports=set(allowed_imports), forbid_global_simp=True)
        if not reviewed_source:
            issues = [*guard.errors]
            issues.extend(f"benchmark import is not allowed: {name}"
                          for name in guard.imports if name not in allowed_imports)
            visible = visible_source(source)
            reserved = rf"\b(?:export|{BENCHMARK_SCOPE}|{BENCHMARK_CONTRACT})\b"
            if visible is None or re.search(reserved, visible):
                issues.append("candidate must preserve the contract scope and instance environment")
            # Local instances disappear with the enclosing evaluator section.
            # Reuse the shared fragment policy to reject global instances,
            # exports and unbalanced blocks before that section is generated.
            issues.extend(check_scoped_fragment(source))
            if issues:
                return dict(status="GUARD_REJECTED", errors=issues, diagnostic="", axioms={},
                            compiler_checked=False, compiler_invoked=False, launcher_invoked=False)
        if self.backend != "lean":
            return dict(status="NOT_RUN", errors=[], diagnostic="", axioms={},
                        compiler_checked=False, compiler_invoked=False, launcher_invoked=False)
        start = time.monotonic()
        observed = {"compiler_invoked": False, "launcher_invoked": False}
        if not reviewed_source:
            source, layout = self._candidate_layout(source, declarations, trusted_suffix)
        else:
            # Preserve the reference bytes as a prefix, including its embedded
            # audits, but always elaborate the evaluator's current contract.
            source = self._reference_source(source, trusted_suffix)
        with self.compile_lock.slot(), self._compile_slots:
            errors, checked, usage = self._compile(
                source, False, False, audit_targets=targets, observed=observed, max_heartbeats=max_heartbeats,
                embedded_audit=declarations if reviewed_source else (),
            )
        if (not reviewed_source and observed["status"] == "COMPILE_FAILED"
                and not observed.get("diagnostic_truncated")):
            status = self._classify_candidate_failure(
                observed["diagnostic"], observed["requested_command"][-1], layout,
                observed["audit_command_lines"].values())
            observed["status"] = status
            if status == "CONTRACT_MISMATCH":
                observed["semantic_review"] = "REQUIRED_FOR_ALTERNATE_ENCODING"
        return dict(**observed, errors=errors, compiler_checked=checked, **asdict(usage or _CompileUsage()),
                    duration_ms=round((time.monotonic() - start) * 1000))

    @staticmethod
    def _reference_source(source, trusted_suffix):
        return source + f'\n#check "{LEAN_START_MARKER}"\n' + trusted_suffix

    @staticmethod
    def _candidate_layout(source, declarations, trusted_suffix):
        """Build the evaluator-owned source and its exact diagnostic boundaries."""
        visible = visible_source(source)
        if visible is None:
            raise ValueError("unbalanced comment in candidate source")
        header = re.match(r"(?:[^\S\r\n]*\r?\n|[ \t]*import[ \t]+[\w.]+[ \t]*(?:\r?\n|$))*", visible)
        # The masked header may end on a newline inside a block comment.
        # Split after the last visible import's module name, or before all
        # comments if there are no imports; both are real token boundaries.
        import_end = max((match.end() for match in re.finditer(
            r"(?m)^[ \t]*import[ \t]+[\w.]+", header.group())), default=0)
        imports, body = source[:import_end], source[import_end:]
        source = (f'{imports}\n#check "{LEAN_START_MARKER}"\n'
                  f"section {BENCHMARK_SCOPE}\n{body}\nend {BENCHMARK_SCOPE}\n")
        root_start = source.count("\n") + 1
        source += "".join(f"#check _root_.{name}\n" for name in declarations)
        contract_start = source.count("\n") + 1
        source += trusted_suffix
        contract_last = contract_start + len(trusted_suffix.splitlines()) - 1
        return source, (root_start, contract_start, contract_last)

    @staticmethod
    def _append_module_audits(source, targets, embedded=()):
        lines = {}
        for name in targets:
            if name not in embedded:
                lines[name] = source.count("\n") + 2
                source += f"\n#print axioms _root_.{name}\n"
        return source, lines

    @staticmethod
    def _classify_candidate_failure(diagnostic, source_path, layout, audit_lines):
        root_start, contract_start, contract_last = layout
        failures = Verifier._candidate_errors(diagnostic, source_path)
        audit_lines = set(audit_lines)
        root_error = any(root_start <= line < contract_start for line, _ in failures)
        # A missing root also breaks its appended audit. Only ignore the
        # evaluator's exact audit lines, never candidate/dependency errors.
        if root_error and all(root_start <= line <= contract_last or line in audit_lines
                              for line, _ in failures):
            return "ROOT_MISSING"
        if failures and all(contract_start <= line <= contract_last for line, _ in failures):
            if any(re.search(r"(?i)type mismatch", message) for _, message in failures):
                return "CONTRACT_MISMATCH"
            return "SEMANTIC_REVIEW_REQUIRED"
        return "COMPILE_FAILED"

    def check_environment(self, *, l2=False, image_id=None, imports=("Lean",)):
        if not imports or any(not re.fullmatch(DECLARATION_NAME, item) for item in imports):
            raise ValueError("invalid verifier probe imports")
        source = "".join(f"import {item}\n" for item in imports) + (
            'theorem proofMeshSelfcheck : 1 + 1 = 2 := by decide\n'
            '#eval IO.println ("ProofMeshSelfcheckLean:" ++ Lean.versionString)\n'
        )
        info = {}
        with self._compile_slots, lean_overlays((), image_id):
            errors, compiled, _ = self._compile(source, l2, False, "proofMeshSelfcheck", version_info=info,
                                                deadline=time.monotonic() + 20)
        return errors, compiled, info.get("lean_version")

    def _compile(self, source, l2, allow_sorry, audit_target=None, *,
                 audit_targets=(), observed=None, max_heartbeats=None, embedded_audit=(), deadline=None, version_info=None):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as output:
            path = Path(tmp, "Proof.lean")
            home_dir = Path(tmp, "home")
            home_dir.mkdir()
            audit_line = source.count("\n") + 2 if audit_target else None
            if audit_target:
                source += f"\n#print axioms {audit_target}\n"
            elif observed is None:
                source += f'\n#check "{LEAN_START_MARKER}"\n'
            source, audit_command_lines = self._append_module_audits(source, audit_targets, embedded_audit)
            if observed is not None:
                observed["audit_command_lines"] = audit_command_lines
            path.write_bytes(source.encode("utf-8"))
            overlays = _overlay_paths.get()
            if overlays and not l2 and not self.supports_l1_overlays():
                return ["Lean overlays require Docker or resource-limited bwrap"], False, None
            overlay_options = {"overlays": overlays} if overlays else {}
            docker = l2 or self.active_sandbox == "docker"
            if docker:
                marker = "ProofMeshUsage-" + uuid.uuid4().hex
                overlay_options["metrics_marker"] = marker
            outer_timeout = self.l2_timeout if l2 else self.l1_timeout
            if deadline is not None:
                outer_timeout = min(outer_timeout, _l2_remaining(deadline))
            if l2:
                # The container runs as an unprivileged user.
                path.chmod(0o644)
                grace = min(30, outer_timeout // 10)
                cmd = build_l2_command(path, _overlay_image.get() or self.compilation_image(self.l2_image), timeout=outer_timeout - grace, **overlay_options)
            elif self.active_sandbox == "docker":
                path.chmod(0o644)
                inner_timeout, kill_after, outer_timeout = _sandbox_timeouts(outer_timeout)
                cmd = build_l1_docker_command(path, _overlay_image.get() or self.compilation_image(self.l1_image), timeout=inner_timeout,
                                              kill_after=kill_after, memory=self.l1_memory_limit,
                                              cpus=self.l1_cpus, pids_limit=self.l1_pids_limit, **overlay_options)
            elif self.active_sandbox == "bwrap":
                inner_timeout, kill_after, outer_timeout = _sandbox_timeouts(outer_timeout)
                cmd = build_l1_bwrap_command(path, lean_bin=self.lean_bin, project_dir=self.project_dir,
                                             memory=self.l1_memory_limit, pids_limit=self.l1_pids_limit,
                                             cpus=self.l1_cpus, timeout=inner_timeout, kill_after=kill_after,
                                             use_systemd_scope=self.use_systemd_scope, **overlay_options)
            else:
                cmd = ["lake", "env", "lean", f"--threads={self.l1_cpus}", *LEAN_OPTIONS, str(path)]
            if max_heartbeats is not None:
                cmd[cmd.index(LEAN_OPTIONS[0])] = f"-DmaxHeartbeats={max_heartbeats}"
            if observed is not None:
                observed.update(compiled_source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                                requested_command=cmd, cwd=str(self.project_dir), resources=dict(
                                    sandbox=self.active_sandbox, timeout_seconds=outer_timeout,
                                    max_heartbeats=max_heartbeats, auto_implicit=False,
                                    memory=self.l1_memory_limit if self.active_sandbox != "none" else None,
                                    pids=self.l1_pids_limit if self.active_sandbox != "none" else None,
                                    cpus=self.l1_cpus if self.active_sandbox != "none" else None))
            stream_truncated = False

            def _mark_truncated():
                nonlocal stream_truncated
                stream_truncated = True

            try:
                run_start = time.monotonic()
                code, peak = run_compiler(cmd, output=output, cwd=self.project_dir,
                                          timeout=outer_timeout, local=not docker,
                                          lean_bin=self.lean_bin, temp_home=home_dir,
                                          **({"deadline": deadline} if deadline is not None else {}),
                                          **({"include_git": True, "on_invoke": lambda argv: observed.update(command=argv, launcher_invoked=True, compiler_invoked=None),
                                              "max_output_bytes": MAX_BENCHMARK_LOG_BYTES + (_DOCKER_TRAILER_LIMIT if docker else 0),
                                              "on_truncate": _mark_truncated}
                                             if observed is not None else {}))
            except OSError as exc:
                if observed is None:
                    raise
                try:
                    diagnostic, truncated = self._read_bounded_output(output)
                except OSError:
                    diagnostic, truncated = "", True
                if observed["launcher_invoked"]:
                    errors, _, _ = self._module_result(
                        diagnostic, None, None, audit_targets, observed,
                        truncated=stream_truncated or truncated,
                    )
                    self._observe_lean_invocation(diagnostic, observed)
                    observed["status"] = "ERROR"
                    return [str(exc), *errors], False, None
                observed.update(status="ENV_BLOCKED", exit_code=None, diagnostic=diagnostic,
                                axioms={}, axiom_report_issues={})
                if stream_truncated or truncated:
                    observed["diagnostic_truncated"] = True
                return [str(exc)], False, None
            except subprocess.TimeoutExpired as exc:
                if observed is None:
                    raise
                diagnostic, truncated = self._read_bounded_output(output)
                errors, checked, usage = self._module_result(
                    diagnostic, None, None, audit_targets, observed,
                    timed_out=True, truncated=stream_truncated or truncated,
                )
                self._observe_lean_invocation(diagnostic, observed)
                return [str(exc), *errors], checked and observed["compiler_invoked"] is True, usage
            usage = _CompileUsage(peak)
            if docker and not stream_truncated:
                elapsed_ms = round((time.monotonic() - run_start) * 1000)
                usage = _read_docker_usage(output, marker, elapsed_ms)
            if observed is not None:
                diagnostic, truncated = self._read_bounded_output(output)
                errors, checked, usage = self._module_result(
                    diagnostic, code, usage, audit_targets, observed,
                    truncated=stream_truncated or truncated)
                self._observe_lean_invocation(diagnostic, observed)
                if observed["compiler_invoked"] is not True:
                    if observed["status"] not in {"TIMEOUT", "RESOURCE_LIMIT"}:
                        observed["status"] = "ERROR"
                    errors.append("launcher exited without observable Lean execution")
                    checked = False
                return errors, checked, usage
            output.seek(0)
            diagnostic = output.read(4 * 4096).decode(errors="replace")[:4096]
            if version_info is not None:
                match = re.search(r"^ProofMeshSelfcheckLean:([0-9A-Za-z.+-]{1,80})$", diagnostic, re.M)
                if match:
                    version_info["lean_version"] = match[1]
            paths = _diagnostic_paths.get()
            if paths is not None:
                source_path = str(cmd[-1])
                paths.add(source_path)
                if os.name == "nt":
                    paths.add(source_path.replace("\\", "/"))
            if code:
                if usage.cgroup_oom_kill:
                    return ["compiler cgroup reported an OOM kill"], False, usage
                if code == 137:
                    return ["compiler process killed by sandbox OOM or SIGKILL (exit 137)"], False, usage
                if code in (124, 143):
                    return ["compiler process exceeded its sandbox time budget"], False, usage
                error, imports, in_body = lean_error_context(diagnostic, source)
                if error and not in_body and (
                    MISSING_OBJECT.fullmatch(error[3]) and dependency_object_failure(error, imports, in_body)
                    or re.fullmatch(r"unknown module prefix '[^']+'", error[3])
                ):
                    return [f"verifier dependency missing: {diagnostic}"], False, usage
                lean_error = code == 1 and self._has_source_diagnostic(
                    diagnostic, str(cmd[-1]), errors_only=True, before_line=audit_line)
                return [diagnostic or f"compiler process exited with code {code}"], lean_error, usage
            if not allow_sorry:
                output.seek(0)
                if any(b"declaration uses 'sorry'" in line for line in output):
                    return ["compiler reported a placeholder in a strict proof"], True, usage
            if audit_target:
                size = output.seek(0, os.SEEK_END)
                output.seek(max(0, size - 8192))
                tail = output.read().decode(errors="replace").rstrip()
                name = re.escape(audit_target)
                if not re.search(rf"^'{name}' does not depend on any axioms\Z", tail, re.M):
                    match = re.search(rf"^'{name}' depends on axioms:\s*\[([^\]]+)\]\Z", tail, re.M)
                    if not match:
                        return ["missing or malformed Lean axiom report"], False, usage
                    axioms = {item.strip() for item in match[1].split(",")}
                    forbidden = axioms - STANDARD_AXIOMS
                    if forbidden:
                        return ["unapproved axioms: " + ", ".join(sorted(forbidden))], True, usage
            elif observed is None:
                output.seek(max(0, output.seek(0, os.SEEK_END) - 8192))
                lines = output.read().decode(errors="replace").splitlines()
                if f'"{LEAN_START_MARKER}" : String' not in lines:
                    return ["launcher exited without observable Lean execution"], False, usage
            return [], True, usage

    def compile_overlay(self, source, output, relative, dependencies, *, l2=False, image_id=None):
        if not l2 and not self.supports_l1_overlays():
            raise ValueError("Lean overlays require Docker or resource-limited bwrap")
        options = {"overlays": dependencies, "overlay_build": (output, relative)}
        budget = self.l2_timeout if l2 else self.l1_timeout
        inner, kill_after, outer = _sandbox_timeouts(budget)
        if l2 or self.active_sandbox == "docker":
            module_source = source / relative.with_suffix(".lean")
            module_source.chmod(0o644)
            for directory in module_source.parents:
                if directory.is_relative_to(source):
                    directory.chmod(0o755)
            for directory in (output / relative).parents:
                if directory.is_relative_to(output):
                    directory.chmod(0o777)
        if l2:
            command = build_l2_command(source, image_id or self.l2_image, timeout=inner, **options)
        elif self.active_sandbox == "docker":
            command = build_l1_docker_command(source, image_id or self.l1_image, timeout=inner, memory=self.l1_memory_limit,
                                              cpus=self.l1_cpus, pids_limit=self.l1_pids_limit,
                                              kill_after=kill_after, **options)
        else:
            command = build_l1_bwrap_command(source, lean_bin=self.lean_bin, project_dir=self.project_dir,
                                             memory=self.l1_memory_limit, pids_limit=self.l1_pids_limit,
                                             cpus=self.l1_cpus, timeout=inner, kill_after=kill_after,
                                             use_systemd_scope=self.use_systemd_scope, **options)
        with self.compile_lock.slot(), tempfile.TemporaryFile() as diagnostic:
            code, _ = run_compiler(command, output=diagnostic, cwd=self.project_dir, timeout=outer,
                                   local=False, lean_bin=self.lean_bin)
            if code:
                diagnostic.seek(0)
                message = diagnostic.read(4096).decode("utf-8", errors="replace")
                raise ValueError(f"overlay compilation failed (exit {code}): {message}")

    @staticmethod
    def _candidate_errors(diagnostic, source_path):
        """Locate errors in this invocation's source, not in dependency files.

        A relative basename is also accepted because Lean may shorten its
        input path. Mixed dependency errors are conservatively not reclassified.
        """
        normalized = diagnostic.replace("\r\n", "\n").replace("\r", "\n")
        headers = list(re.finditer(
            r"^(.+?\.lean):(\d+):(\d+): (error|warning|info)(?=[:(])", normalized, re.M))

        def key(path):
            path = path.replace("\\", "/")
            return path.casefold() if os.name == "nt" else path

        accepted = {key(source_path), key(source_path.replace("\\", "/").rsplit("/", 1)[-1])}
        failures = []
        for i, match in enumerate(headers):
            if match[4] != "error":
                continue
            if key(match[1]) not in accepted:
                return []
            end = headers[i + 1].start() if i + 1 < len(headers) else len(normalized)
            failures.append((int(match[2]), normalized[match.end():end]))
        return failures

    @staticmethod
    def _has_source_diagnostic(diagnostic, source_path=None, *, errors_only=False, before_line=None):
        def key(path):
            path = path.replace("\\", "/")
            return path.casefold() if os.name == "nt" else path

        # Live runs must match their own generated source; imported zero-call
        # receipts have no trusted source path, so any Lean file diagnostic
        # contradicts a claim that the compiler never ran.
        accepted = None
        if source_path is not None:
            source = key(source_path)
            accepted = {source, source.rsplit("/", 1)[-1]}
        severities = "error" if errors_only else "error|warning|info"
        return any((accepted is None or key(match[1]) in accepted)
                   and (before_line is None or int(match[2]) < before_line) for match in re.finditer(
                       rf"^(.+?\.lean):(\d+):\d+: (?:{severities})(?=[: (])", diagnostic, re.M))

    @staticmethod
    def _observe_lean_invocation(diagnostic, observed, *, any_source=False):
        """Record compiler evidence, not just successful spawning of Lake."""
        normalized = diagnostic.replace("\r\n", "\n").replace("\r", "\n")
        if f'"{LEAN_START_MARKER}" : String' in normalized.splitlines():
            evidence = "lean_marker"
        elif Verifier._has_source_diagnostic(
                normalized, None if any_source else observed.get("requested_command", ["Proof.lean"])[-1]):
            evidence = "lean_diagnostic"
        elif observed.get("axioms") or "ambiguous" in observed.get("axiom_report_issues", {}).values():
            evidence = "lean_axiom_report"
        else:
            # A launcher failure or timeout before any Lean output is ambiguous.
            observed["compiler_invoked"] = None
            return
        observed.update(compiler_invoked=True, launcher_invoked=True,
                        compiler_invocation_evidence=evidence)

    @staticmethod
    def _read_bounded_output(output, limit=None):
        if limit is None:
            limit = MAX_BENCHMARK_LOG_BYTES
        output.seek(0)
        raw = output.read(limit + 1)
        truncated = len(raw) > limit
        if truncated:
            raw = raw[:limit]
        return raw.decode("utf-8", errors="replace"), truncated

    @staticmethod
    def _reported_axiom_names(diagnostic):
        normalized = diagnostic.replace("\r\n", "\n").replace("\r", "\n")
        return set(re.findall(
            rf"^'({DECLARATION_NAME})' (?:does not depend on any axioms|depends on axioms:\s*\[[^\]]*\])$",
            normalized, re.M))

    @staticmethod
    def _module_result(diagnostic, code, usage, targets, observed, *, timed_out=False, truncated=False):
        normalized = diagnostic.replace("\r\n", "\n").replace("\r", "\n")
        observed.update(diagnostic=diagnostic, exit_code=code, axioms={}, axiom_report_issues={})
        errors = [f"Lean exited with code {code}"] if code else []
        if truncated:
            observed["diagnostic_truncated"] = True
            errors.append("compiler output exceeded log size limit")
        if "declaration uses 'sorry'" in normalized:
            errors.append("compiler reported a placeholder in a strict proof")
        for name in targets:
            pattern = rf"^'{re.escape(name)}' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])$"
            reports = re.findall(pattern, normalized, re.M)
            if len(reports) != 1:
                observed["axiom_report_issues"][name] = "ambiguous" if reports else "missing"
                errors.append(f"{name}: missing or ambiguous axiom report")
                continue
            axioms = {item.strip() for item in reports[0].split(",") if item.strip()}
            observed["axioms"][name] = sorted(axioms)
            if forbidden := axioms - STANDARD_AXIOMS:
                observed["axiom_report_issues"][name] = "unapproved"
                errors.append(f"{name}: unapproved axioms: {', '.join(sorted(forbidden))}")
        if timed_out or code:
            if code is not None and code < 0:
                observed["termination_signal"] = -code
            if timed_out or code == 124:
                observed["status"] = "TIMEOUT"
            elif code < 0 or code in (137, 143):
                # Neither a direct signal nor a shell-style termination code
                # establishes an out-of-memory or other resource-limit event.
                observed["status"] = "ERROR"
            else:
                observed["status"] = "COMPILE_FAILED"
            checked = observed["status"] != "ERROR" and bool(re.search(r"\.lean:\d+:\d+: error", normalized))
            return errors, checked, usage
        observed["status"] = "AUDIT_FAILED" if errors else "VERIFIED"
        return errors, True, usage
