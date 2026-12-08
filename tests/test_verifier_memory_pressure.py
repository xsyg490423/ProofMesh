"""Small-host compile admission and memory evidence."""

import subprocess
import sys

from proofmesh import capacity, worker
from proofmesh.capacity import GIB, CompileLock, MemoryPressure, MemorySample, sample_memory
from proofmesh.verifier import Verifier, VerifyResult, _read_docker_usage


def test_available_memory_respects_all_finite_cgroup_limits(tmp_path):
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "meminfo").write_text(f"MemTotal: {16 * GIB // 1024} kB\nMemAvailable: {6 * GIB // 1024} kB\n")
    (proc / "self/cgroup").write_text("0::/parent/worker\n")
    cgroup = tmp_path / "cgroup"
    leaf = cgroup / "parent/worker"
    leaf.mkdir(parents=True)
    (leaf / "memory.max").write_text("max\n")
    (leaf / "memory.events").write_text("oom 3\noom_kill 2\n")
    (leaf.parent / "memory.max").write_text(str(8 * GIB))
    (leaf.parent / "memory.current").write_text(str(5 * GIB))
    assert sample_memory(proc, cgroup) == MemorySample(3 * GIB, 8 * GIB, 3 * GIB, 2)
    assert sample_memory(tmp_path / "missing", cgroup) == MemorySample(None, None)


def test_hysteresis_requires_consecutive_samples(monkeypatch):
    levels = iter((3 * GIB, 3 * GIB - 1, 4 * GIB, None, 4 * GIB, 7 * GIB // 2, 4 * GIB))
    monkeypatch.setattr(capacity, "sample_memory", lambda: MemorySample(next(levels), 8 * GIB))
    pressure = MemoryPressure()
    assert not pressure.status(now=0)["paused"]
    assert pressure.status(now=1)["paused"]
    assert pressure.status(now=2)["recovery_samples"] == 1
    assert pressure.status(now=2.5)["recovery_samples"] == 1
    assert pressure.status(now=3)["recovery_samples"] == 0
    assert pressure.status(now=4)["paused"]
    assert pressure.status(now=5)["paused"]
    assert not pressure.status(now=6)["paused"]


def test_local_verifier_and_other_process_share_slot(monkeypatch, tmp_path):
    path = tmp_path / "compile.lock"
    monkeypatch.setenv("PROOFMESH_COMPILE_LOCK_PATH", str(path))
    verifier = Verifier("lean", l1_sandbox="none", unsafe_host_l1=True)
    script = """
from proofmesh.capacity import CompileLock
with CompileLock(enabled=True).slot(blocking=False) as available:
    raise SystemExit(0 if available else 1)
"""
    with verifier.compile_lock.slot():
        with verifier.compile_lock.slot(blocking=False) as nested:
            assert nested
        assert subprocess.run([sys.executable, "-c", script], check=False).returncode == 1
    assert subprocess.run([sys.executable, "-c", script], check=False).returncode == 0


def test_worker_backs_off_before_claim_and_reports_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(capacity, "sample_memory", lambda: MemorySample(8 * GIB, 8 * GIB))
    path = tmp_path / "compile.lock"
    instance = worker.VerifierWorker("http://localhost", backend="lean", unsafe_host_l1=True,
                                     l1_sandbox="none", max_concurrency=4, compile_lock_path=path, selfcheck_interval=0)
    assert instance.max_concurrency == 1
    calls = []
    monkeypatch.setattr(instance, "_claim_and_execute", lambda wait: calls.append(wait) or True)
    monkeypatch.setattr(instance._memory_pressure, "status", lambda: {"paused": True})
    assert not instance.run_once(15)
    monkeypatch.setattr(instance._memory_pressure, "status", lambda: {"paused": False})
    with CompileLock(enabled=True, path=path).slot():
        assert not instance.run_once(15)
    assert instance.run_once(15)
    assert calls == [1]

    samples = iter((MemorySample(4 * GIB, 8 * GIB, cgroup_oom_kill=2),
                    MemorySample(2 * GIB, 8 * GIB, cgroup_oom_kill=3)))
    monkeypatch.setattr(worker, "sample_memory", lambda: next(samples))
    monkeypatch.setattr(instance, "_execute", lambda job: VerifyResult(
        False, True, ["compiler cgroup reported an OOM kill"], "", "", 20, 2048, "lean", False,
        resource_limits={"compile_cgroup_oom_kill": 1}))
    result = instance._verification_result({"supports_execution_classes": True})["result"]
    assert result["peak_rss_mb"] == 2048
    assert result["resource_limits"]["compile_cgroup_oom_kill"] == 1
    assert result["resource_limits"]["memory_pressure"] == dict(
        start_available_bytes=4 * GIB, end_available_bytes=2 * GIB, host_cgroup_oom_kill_delta=1)


def test_docker_metrics_report_oom_kills(tmp_path):
    with (tmp_path / "lean.log").open("w+b") as output:
        output.write(b"Lean diagnostic\nMarker 1.00 1.10 1073741824 2\n")
        usage = _read_docker_usage(output, "Marker", 150)
        assert usage.peak_rss_mb == 1024
        assert usage.cgroup_oom_kill == 2
        output.seek(0)
        assert output.read() == b"Lean diagnostic"
