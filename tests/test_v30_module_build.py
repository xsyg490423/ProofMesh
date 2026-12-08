"""A check whose imports no online verifier provides queues a module build and resumes afterwards."""

import json
import time
from contextlib import closing
from dataclasses import asdict
from threading import Event, local
from concurrent.futures import ThreadPoolExecutor

import pytest

from proofmesh.db import ProofMeshDB
from proofmesh.overlays import overlay_profile, sha256, version_hash
from proofmesh.verifier import VerifyResult
from proofmesh.verifier_pool import LeaseConflict, RemoteVerifier, module_build_key, verification_overlays, verification_priority, verification_requester
from test_verifier_admission import BASELINE, IMAGE, _policy

SOURCE = "import Lib.Example\ntheorem proofMeshCheck : True := by trivial\n"
SIG = "theorem proofMeshCheck : True"
TARGET = "Conjectures.Demo.Build"


def lean_result(ok=True):
    fact = "Lean compiled the frozen theorem" if ok else "Lean rejected the generated source"
    return asdict(VerifyResult(ok, True, [] if ok else ["compile failed"], "", fact, 3, None, "lean", True))


@pytest.fixture
def build_pool(tmp_path):
    policy = tmp_path / "admission.json"
    _policy(policy)
    with closing(ProofMeshDB(tmp_path / "board.db")) as db:
        with closing(RemoteVerifier(db, "lean", admission_policy=policy, l1_timeout=5,
                                    max_in_flight_jobs_per_member=1)) as pool:
            heartbeat(pool, [])
            yield pool


def heartbeat(pool, modules):
    pool.record_heartbeat("builder", member_id="owner", trusted=True, backend="lean", worker_version="2.12.0",
                          max_concurrency=3, capabilities={"modules": modules, "build": True,
                          "toolchain": BASELINE["lean_toolchain"],
                          "modules_image": IMAGE, "modules_baseline_id": pool.policy().baseline_id})


def verify(pool, member, draft=False, source=SOURCE):
    with verification_requester(member):
        return pool.verify(source, SIG, allow_sorry=draft, target_module=TARGET, allowed_imports={"Lib.Example"})


def take_build(pool):
    return pool.claim_module_build("builder", backend="lean", member_id="owner", trusted=True, wait_seconds=2)["build"]


def finish(pool, build, ok, diagnostic=""):
    return pool.complete_module_build(build["build_key"], worker_id="builder", trusted=True, member_id="owner",
                                      lease_epoch=build["lease_epoch"], ok=ok, diagnostic=diagnostic)


def test_build_resumes_original_checks_and_reconnects_at_quota(build_pool, monkeypatch):
    pool = build_pool
    reconnected = Event()
    caller = local()
    wait = pool._cond.wait

    def observe_wait(timeout):
        if getattr(caller, "retry", False):
            reconnected.set()
        return wait(timeout)

    def retry():
        caller.retry = True
        return verify(pool, "alice")

    monkeypatch.setattr(pool._cond, "wait", observe_wait)
    with ThreadPoolExecutor(3) as executor:
        try:
            first = executor.submit(verify, pool, "alice")
            build = take_build(pool)
            assert build["module"] == "Lib.Example"
            again = executor.submit(retry)
            assert reconnected.wait(2)
            draft = executor.submit(verify, pool, "bob", True)
            for _ in range(300):
                with pool.db.transaction(write=False) as conn:
                    if conn.execute("SELECT COUNT(*) FROM verification_jobs").fetchone()[0] == 2:
                        break
                time.sleep(.01)
            with pool.db.transaction(write=False) as conn:
                assert conn.execute("SELECT COUNT(*) FROM module_build_jobs").fetchone()[0] == 1
                assert {r[0] for r in conn.execute("SELECT trust_tier FROM verification_jobs")} == {"DRAFT", "AUTHORITATIVE"}
            with pytest.raises(PermissionError):
                pool.claim_module_build("builder", backend="lean", member_id="owner", trusted=False)
            with pytest.raises(LeaseConflict):
                pool.complete_module_build(build["build_key"], worker_id="builder", lease_epoch=build["lease_epoch"],
                                           member_id="other", trusted=True, ok=True)
            pool.heartbeat_module_build(build["build_key"], worker_id="builder", lease_epoch=build["lease_epoch"],
                                        member_id="owner", trusted=True)
            heartbeat(pool, ["Lib.Example"])
            finish(pool, build, True)
            for _ in range(2):
                job = pool.claim_job("builder", backend="lean", member_id="owner", trusted=True, wait_seconds=2)["job"]
                pool.complete_job(job["job_id"], "builder", job["lease_epoch"], lean_result(), trusted=True, member_id="owner")
            assert all(f.result(timeout=2).ok for f in (first, again, draft))
            heartbeat(pool, [])
            executor.submit(verify, pool, "alice", source=SOURCE.replace("by trivial", "by trivial "))
            assert take_build(pool)["lease_epoch"] > build["lease_epoch"]
        finally:
            pool.close()


def test_same_member_strict_check_does_not_reuse_ready_draft(build_pool):
    pool = build_pool
    pool.max_in_flight_jobs_per_member = 2
    with ThreadPoolExecutor(2) as executor:
        try:
            draft = executor.submit(verify, pool, "alice", True)
            build = take_build(pool)
            heartbeat(pool, ["Lib.Example"])
            finish(pool, build, True)
            strict = executor.submit(verify, pool, "alice")
            jobs = [pool.claim_job("builder", backend="lean", member_id="owner", trusted=True,
                                   wait_seconds=2)["job"] for _ in range(2)]
            assert {job["trust_tier"] for job in jobs} == {"DRAFT", "AUTHORITATIVE"}
            for job in jobs:
                ok = job["trust_tier"] == "DRAFT"
                pool.complete_job(job["job_id"], "builder", job["lease_epoch"], lean_result(ok),
                                  member_id="owner", trusted=True)
            assert draft.result(timeout=2).ok
            assert not strict.result(timeout=2).ok
        finally:
            pool.close()


def test_policy_rotation_prevents_claim_and_completion_on_previous_baseline(build_pool):
    pool = build_pool
    with ThreadPoolExecutor(1) as executor:
        try:
            executor.submit(verify, pool, "alice")
            build = take_build(pool)
            heartbeat(pool, ["Lib.Example"])
            finish(pool, build, True)
            rotated = dict(BASELINE, goldbach_commit="1" * 40)
            _policy(pool.admission_policy, baseline=rotated)
            assert pool.claim_job("builder", backend="lean", member_id="owner", trusted=True)["job"] is None
            _policy(pool.admission_policy)
            job = pool.claim_job("builder", backend="lean", member_id="owner", trusted=True)["job"]
            _policy(pool.admission_policy, baseline=rotated)
            with pytest.raises(PermissionError, match="baseline"):
                pool.complete_job(job["job_id"], "builder", job["lease_epoch"], lean_result(),
                                  member_id="owner", trusted=True)
        finally:
            pool.close()


def test_failed_build_returns_diagnostic_without_blocking_other_jobs(build_pool):
    pool = build_pool
    with ThreadPoolExecutor(1) as executor:
        try:
            result = executor.submit(verify, pool, "alice")
            for attempt in range(1, 4):
                build = take_build(pool)
                assert build["attempts"] == attempt
                finish(pool, build, False, "missing dependency")
            assert "missing dependency" in result.result(timeout=2).errors[0]
            assert "missing dependency" in verify(pool, "bob").errors[0]
            heartbeat(pool, ["Lib.Example"])
            with pool.db.transaction() as conn:
                conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,created_at)
                               VALUES('plain','L1','lean','',?)""", (time.time(),))
            assert pool.claim_job("builder", member_id="owner", trusted=True, backend="lean")["job"]["job_id"] == "plain"
        finally:
            pool.close()


def test_build_key_is_stable_per_backend_and_module():
    assert module_build_key("lean", "Lib.Example") == module_build_key("lean", "Lib.Example")
    assert module_build_key("lean", "Lib.Example") != module_build_key("lean", "Lib.Other")
    assert module_build_key("lean", "Lib.Example") != module_build_key("mock", "Lib.Example")


def test_build_capability_is_required(tmp_path):
    with closing(ProofMeshDB(tmp_path / "board.db")) as db:
        pool = RemoteVerifier(db, "lean")
        pool.record_heartbeat("plain", trusted=True, backend="lean", worker_version="2.12.0",
                              capabilities={"modules": []})
        with pytest.raises(ValueError):
            pool.claim_module_build("plain", backend="lean", trusted=True)


def test_worker_claims_and_completes_a_module_build(monkeypatch, tmp_path):
    from proofmesh.worker import VerifierWorker

    worker = VerifierWorker("http://127.0.0.1:1", backend="mock")
    policy = tmp_path / "admission.json"
    _policy(policy)
    worker.baseline_policy = policy
    worker.verifier.l1_image = IMAGE
    worker.build_enabled = True
    from proofmesh.admission import AdmissionPolicy
    calls = []

    def fake_post(path, payload=None, timeout=10):
        calls.append((path, payload))
        if path == "builds/claim":
            return {"build": {"build_key": "ab" * 16, "module": "Lib.Example", "inventory_field": "modules",
                              "baseline_id": AdmissionPolicy(policy).baseline_id, "image": IMAGE, "lease_epoch": 1, "lease_ttl": 60}}
        if path.endswith("/complete"):
            return {"ok": True}
        return {"job": None}

    heartbeats = []
    monkeypatch.setattr(worker, "_post", fake_post)
    monkeypatch.setattr(worker, "_heartbeat", lambda: heartbeats.append(True))
    built = []
    monkeypatch.setattr(worker.verifier, "build_module", lambda *args: built.append(args))
    assert worker._claim_and_execute(0) is True
    assert calls[0][0] == "builds/claim"
    assert calls[-1][0] == "builds/" + "ab" * 16 + "/complete"
    assert calls[-1][1]["ok"] is True
    assert heartbeats == [True]
    assert built == [("Lib.Example", IMAGE, BASELINE)]


def test_verified_build_layer_used_for_subsequent_builds_and_checks(monkeypatch):
    import subprocess
    from proofmesh import verifier_environment, verifier_modules
    from proofmesh.verifier import Verifier

    verifier = Verifier('mock')
    calls = []
    derived = 'sha256:' + '1' * 64

    def output(command, **kwargs):
        calls.append(command)
        return 'container' if command[1] == 'create' else derived

    monkeypatch.setattr(verifier_environment, 'verify_image_baseline', lambda *args: None)
    monkeypatch.setattr(subprocess, 'check_output', output)
    monkeypatch.setattr(subprocess, 'run', lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0))
    monkeypatch.setattr(verifier_modules, 'image_inventory', lambda image: {'modules': ['Lib.Example']})
    verifier.build_module('Lib.Example', IMAGE, BASELINE)
    create = calls[0]
    assert create[create.index('--user')+1] == '1000:1000'
    assert create[create.index('--network')+1] == 'none'
    assert IMAGE in create and '--mount' not in create
    assert verifier.compilation_image(IMAGE) == derived
    with pytest.raises(ValueError, match='does not contain'):
        verifier.build_module('Lib.Other', IMAGE, BASELINE)
    assert derived in calls[2]
    assert verifier.compilation_image(IMAGE) == derived


def test_blocked_jobs_keep_distinct_overlay_versions_at_member_quota(build_pool):
    pool = build_pool
    pool.max_in_flight_jobs_per_member = 2
    name = "Conjectures.Demo.Published"
    toolchain = BASELINE["lean_toolchain"]
    profile = overlay_profile(toolchain, None)
    static = {"Lib.Example": "a" * 64}
    static_ref = "Lib.Example@" + static["Lib.Example"]
    versions = []
    with pool.db.transaction() as conn:
        for body in ("trivial", "constructor"):
            source = f"import Lib.Example\ntheorem {name} : True := by {body}\n"
            version = version_hash(name, sha256(source.encode()), toolchain, None, [], static)
            conn.execute("INSERT INTO verifier_modules VALUES(?,?,?,?,?,?,?)",
                         (name, version, source, toolchain, None, "[]", json.dumps(static)))
            versions.append(version)

    def report(worker, worker_profile, installed=False):
        pool.record_heartbeat(worker, member_id="owner", trusted=True, backend="lean", worker_version="2.12.0",
                              max_concurrency=3, capabilities=dict(toolchain=toolchain,
                              modules=list(static) if installed else [],
                              module_builds=[static_ref] if installed else [], build=True, modules_image=IMAGE,
                              modules_baseline_id=pool.policy().baseline_id, overlay_profiles={"L1": worker_profile}))

    def verify_version(version):
        with verification_requester("alice"), verification_priority(77), verification_overlays({name: version}):
            return pool.verify(f"import {name}\ntheorem proofMeshCheck : True := by trivial\n", SIG,
                               target_module=TARGET, allowed_imports={name})

    report("other", overlay_profile(toolchain, "b" * 40))
    assert not verify_version(versions[0]).ok
    with pool.db.transaction(write=False) as conn:
        assert not conn.execute("SELECT 1 FROM module_build_jobs").fetchone()
    report("builder", profile)
    with ThreadPoolExecutor(2) as clients:
        try:
            waiting = [clients.submit(verify_version, version) for version in versions]
            with pool._cond:
                assert pool._cond.wait_for(lambda: pool.pool_status()["jobs"]["QUEUED"] == 2, timeout=3)
            build = take_build(pool)
            assert build["module"] == "Lib.Example"
            with pool.db.transaction(write=False) as conn:
                assert conn.execute("SELECT count(*) FROM module_build_jobs").fetchone()[0] == 1
                assert [row[0] for row in conn.execute("SELECT priority FROM verification_jobs")] == [77, 77]
            report("builder", profile, installed=True)
            finish(pool, build, True)
            assert pool.claim_job("other", backend="lean", member_id="owner", trusted=True)["job"] is None
            claimed = []
            for _ in versions:
                job = pool.claim_job("builder", backend="lean", member_id="owner", trusted=True, wait_seconds=2)["job"]
                assert job["required_imports"] == [static_ref]
                ref, = job["overlay_modules"]
                claimed.append(ref)
                pool.complete_job(job["job_id"], "builder", job["lease_epoch"], lean_result(), member_id="owner", trusted=True)
            assert sorted(claimed) == sorted(f"{name}@{version}" for version in versions)
            assert all(request.result(timeout=3).ok for request in waiting)
        finally:
            pool.close()
