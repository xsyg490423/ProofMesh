"""Content-addressed L1 cache and zero-trust shared-worker sampling contracts."""

import json
import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict

import pytest

from proofmesh.db import ProofMeshDB
from proofmesh.verifier import VerifyResult
from proofmesh.verifier_health import HealthPolicy
from proofmesh.verifier_pool import RemoteVerifier
from test_verifier_admission import BASELINE, IMAGE, CAPABLE_INVENTORY, _policy


SOURCE = "theorem proofMeshCheck : True := by trivial\n"
SIGNATURE = "theorem proofMeshCheck : True"
SUCCESS = VerifyResult(True, True, [], "", "", 4, None, "mock", True)
FAILURE = VerifyResult(False, True, ["unknown tactic"], "unknown tactic", "", 4, None, "mock", True)


@pytest.fixture
def db(tmp_path):
    with closing(ProofMeshDB(tmp_path / "sampling.db")) as board:
        yield board


def ready(pool, worker="trusted", *, trusted=True, member=None, max_concurrency=1):
    pool.record_heartbeat(worker, trusted=trusted, backend="mock", member_id=member, max_concurrency=max_concurrency,
                          worker_version="2.11.0", capabilities={"kinds": ["L1", "AXIOMS"]})


def queued_id(db):
    with db.transaction(write=False) as conn:
        row = conn.execute("SELECT job_id FROM verification_jobs WHERE status='QUEUED' ORDER BY rowid DESC LIMIT 1").fetchone()
        return row[0] if row else None


def verify_once(pool, db, source=SOURCE, *, allow_sorry=False, result=SUCCESS, forget_job=False):
    clients = ThreadPoolExecutor(1)
    def finish(value):
        if forget_job:
            with db.transaction() as conn:
                conn.execute("DELETE FROM verification_jobs")
        return value
    try:
        pending = clients.submit(pool.verify, source, SIGNATURE, allow_sorry=allow_sorry)
        with db.verification_changed:
            assert db.verification_changed.wait_for(lambda: pending.done() or queued_id(db) is not None, 2)
            if pending.done():
                return finish(pending.result(timeout=2))
            job = pool.claim_job("trusted", trusted=True, backend="mock")["job"]
            pool.complete_job(job["job_id"], "trusted", job["lease_epoch"], asdict(result), trusted=True)
        return finish(pending.result(timeout=2))
    finally:
        clients.shutdown(wait=False, cancel_futures=True)


def insert_draft(db, *, job_id="shared", source=SOURCE, allow_sorry=True, profile="basic", modules="[]"):
    with db.transaction() as conn:
        conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,expected_signature,allow_sorry,
            required_profile,required_modules,created_at,trust_tier,preferred_member_id,baseline_id,max_attempts)
            VALUES(?,'L1','mock',?,?,?,?,?,?,'DRAFT','alice','baseline',1)""",
            (job_id, source, SIGNATURE, int(allow_sorry), profile, modules, time.time()))
        conn.execute("UPDATE verification_jobs SET cache_options='{}',source_sha256=? WHERE job_id=?",
                     ("a" * 64, job_id))


def wait_for_jobs(db, count=1):
    deadline = time.monotonic() + 2
    while True:
        with db.transaction(write=False) as conn:
            found = conn.execute("SELECT COUNT(*) FROM verification_jobs").fetchone()[0]
        if found >= count:
            return
        assert time.monotonic() < deadline, f"expected {count} jobs, found {found}"
        time.sleep(0.01)


def lean_pool(db, tmp_path, *, replicas=1):
    path = tmp_path / "admission.json"
    _policy(path)
    pool = RemoteVerifier(db, "lean", l1_timeout=5, affinity_grace_seconds=0,
                          admission_policy=path, authoritative_replicas=replicas)
    return pool


def ready_lean(pool, worker, member):
    pool.record_heartbeat(worker, trusted=True, backend="lean", member_id=member, worker_version="2.12.0",
                          capabilities={**CAPABLE_INVENTORY, "kinds": ["L1", "AXIOMS"],
                                        "modules_image": IMAGE, "l1_image_id": IMAGE.partition("@")[2],
                                        "modules_baseline_id": pool.policy().baseline_id,
                                        "module_builds": []})


def complete(pool, db, job_id, worker, result=SUCCESS, *, trusted, member=None):
    job = pool.claim_job(worker, trusted=trusted, backend=pool.backend, member_id=member,
                         only_own=not trusted)["job"]
    assert job and job["job_id"] == job_id
    extra = {}
    if pool.backend == "lean":
        with db.transaction(write=False) as conn:
            pin = conn.execute("SELECT environment_pin FROM verification_attempts WHERE job_id=? AND epoch=?",
                               (job_id, job["lease_epoch"])).fetchone()[0]
        extra = dict(environment_fingerprint=json.loads(pin) if pin else None, environment_verified=pin is not None)
    pool.complete_job(job_id, worker, job["lease_epoch"], asdict(result), trusted=trusted, member_id=member, **extra)


def test_trusted_result_is_content_addressed_and_guard_rechecked(db):
    pool = RemoteVerifier(db, "mock")
    ready(pool)
    first = verify_once(pool, db)
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 1
    second = verify_once(pool, db)
    assert first.ok and second.ok and not first.cache_hit and second.cache_hit
    assert pool._cache_hits == 1
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_jobs").fetchone()[0] == 1
    invalid = pool.verify("import Fake\n" + SOURCE, SIGNATURE)
    assert not invalid.ok and not invalid.cache_hit


def test_draft_and_strict_results_are_isolated(db):
    pool = RemoteVerifier(db, "mock")
    ready(pool)
    assert verify_once(pool, db, allow_sorry=True).ok
    assert not verify_once(pool, db, allow_sorry=False).cache_hit
    assert pool._cache_misses == 2


def test_untrusted_and_transient_results_are_never_cached(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=0)
    ready(pool, "shared", trusted=False, member="alice")
    insert_draft(db)
    complete(pool, db, "shared", "shared", trusted=False, member="alice")
    for diagnostic in ("remote verification timed out", "[Errno 28] No space left on device"):
        ready(pool, "trusted")
        insert_draft(db, job_id=diagnostic)
        with db.transaction() as conn:
            conn.execute("UPDATE verification_jobs SET trust_tier='AUTHORITATIVE',preferred_member_id=NULL WHERE job_id=?",
                         (diagnostic,))
        complete(pool, db, diagnostic, "trusted", VerifyResult.failure("mock", diagnostic), trusted=True)
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 0


def test_lru_eviction_uses_access_order_and_is_bounded(db):
    pool = RemoteVerifier(db, "mock", result_cache_entries=2)
    ready(pool)
    one = SOURCE
    two = SOURCE.replace("by trivial", "by exact True.intro")
    three = SOURCE.replace("by trivial", "by simp")
    verify_once(pool, db, source=one, forget_job=True)
    verify_once(pool, db, source=two, forget_job=True)
    assert verify_once(pool, db, source=one, forget_job=True).cache_hit
    verify_once(pool, db, source=three, forget_job=True)
    assert verify_once(pool, db, source=one, forget_job=True).cache_hit
    assert not verify_once(pool, db, source=two, forget_job=True).cache_hit
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 2


def test_sampling_enqueues_replay_before_source_cleanup_with_exact_environment(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1, sampling_seed=7)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool)
    insert_draft(db)
    complete(pool, db, "shared", "shared", trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        original = conn.execute("SELECT * FROM verification_jobs WHERE job_id='shared'").fetchone()
        replay = conn.execute("SELECT * FROM verification_jobs WHERE sample_of_job_id='shared'").fetchone()
    assert original["source"] == ""
    assert replay["source"] == SOURCE and replay["status"] == "QUEUED"
    assert replay["trust_tier"] == "AUTHORITATIVE" and replay["preferred_member_id"] is None
    for field in ("baseline_id", "required_profile", "required_modules", "allow_sorry", "expected_signature"):
        assert replay[field] == original[field]
    assert json.loads(replay["shared_verdict"])[0] is True
    with db.transaction(write=False) as conn:
        health = conn.execute("SELECT total_sampled FROM verifier_consistency WHERE worker_id='shared'").fetchone()
    assert health[0] == 1
    complete(pool, db, replay["job_id"], "trusted", result=FAILURE, trusted=True)
    with db.transaction(write=False) as conn:
        health = conn.execute("SELECT * FROM verifier_consistency WHERE worker_id='shared'").fetchone()
    assert health["total_sampled"] == health["confirmed_divergences"] == 1


def test_trusted_infra_fault_does_not_count_as_divergence(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool)
    insert_draft(db)
    complete(pool, db, "shared", "shared", trusted=False, member="alice")
    replay = queued_id(db)
    complete(pool, db, replay, "trusted", VerifyResult.failure("mock", "remote verification timed out"), trusted=True)
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT confirmed_divergences FROM verifier_consistency WHERE worker_id='shared'").fetchone()[0] == 0


def test_replay_compares_pass_fail_not_diagnostic_text(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool)
    insert_draft(db)
    complete(pool, db, "shared", "shared", FAILURE, trusted=False, member="alice")
    other_failure = VerifyResult(False, True, ["different tactic"], "different tactic", "", 4, None, "mock", True)
    complete(pool, db, queued_id(db), "trusted", other_failure, trusted=True)
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT confirmed_divergences FROM verifier_consistency WHERE worker_id='shared'").fetchone()[0] == 0


def test_three_divergences_trip_and_revoke_session_and_lease(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1)
    ready(pool, "shared", trusted=False, member="alice", max_concurrency=2)
    ready(pool)
    with db.transaction() as conn:
        conn.execute("""INSERT INTO verifier_admissions(token_hash,member_id,worker_id,tier,baseline_id,image,expires_at)
            VALUES('session','alice','shared','shared','baseline','image',?)""", (time.time() + 100,))
    for index in range(3):
        insert_draft(db, job_id=f"shared-{index}")
        complete(pool, db, f"shared-{index}", "shared", trusted=False, member="alice")
        if index == 1:
            with db.transaction() as conn:
                conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,created_at,trust_tier,preferred_member_id)
                    VALUES('held','L1','mock',?,?,'DRAFT','alice')""", (SOURCE, time.time()))
            assert pool.claim_job("shared", trusted=False, backend="mock", member_id="alice", only_own=True)["job"]["job_id"] == "held"
        complete(pool, db, queued_id(db), "trusted", result=FAILURE, trusted=True)
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verifier_admissions WHERE worker_id='shared'").fetchone()[0] == 0
        health = conn.execute("SELECT * FROM verifier_consistency WHERE worker_id='shared'").fetchone()
        assert health["confirmed_divergences"] == 3 and health["probe_pending"] == 0
        assert conn.execute("SELECT status,worker_id FROM verification_jobs WHERE job_id='held'").fetchone()[:] == ("QUEUED", None)
    blocked = pool.claim_job("shared", trusted=False, backend="mock", member_id="alice", only_own=True)
    assert blocked["job"] is None and blocked["cooldown_reason"] == "WORKER_CIRCUIT_OPEN"


def test_five_independent_env_faults_in_twenty_attempts_trip_circuit(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=0,
                          health_policy=HealthPolicy(env_streak=99, env_min_samples=99))
    ready(pool, "shared", trusted=False, member="alice")
    for index in range(5):
        insert_draft(db, job_id=f"fault-{index}")
        complete(pool, db, f"fault-{index}", "shared", VerifyResult.failure("mock", "[Errno 28] No space left on device"),
                 trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        health = conn.execute("SELECT * FROM verifier_consistency WHERE worker_id='shared'").fetchone()
        assert len(json.loads(health["env_faults"])) == 5 and health["probe_pending"] == 0
    blocked = pool.claim_job("shared", trusted=False, backend="mock", member_id="alice", only_own=True)
    assert blocked["cooldown_reason"] == "WORKER_CIRCUIT_OPEN"


def test_env_fault_window_only_counts_last_twenty_attempts(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=0,
                          health_policy=HealthPolicy(env_streak=99, env_min_samples=99))
    ready(pool, "shared", trusted=False, member="alice")
    for index in range(25):
        insert_draft(db, job_id=f"window-{index}")
        result = (VerifyResult.failure("mock", "[Errno 28] No space left on device")
                  if index < 4 or index == 24 else SUCCESS)
        complete(pool, db, f"window-{index}", "shared", result, trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        health = conn.execute("SELECT * FROM verifier_consistency WHERE worker_id='shared'").fetchone()
    attempts = json.loads(health["attempts"])[-20:]
    assert len(attempts) == 20 and len(set(attempts) & set(json.loads(health["env_faults"]))) == 1
    assert health["tripped_at"] is None


def test_cooldown_requires_fresh_probe_before_readmission(db, tmp_path):
    policy = dict(baseline={"lean_toolchain": "leanprover/lean4:v4.36.0", "lake_manifest_sha256": "a" * 64,
                            "goldbach_commit": "b" * 40},
                  images=["verifier@sha256:" + "c" * 64])
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy))
    pool = RemoteVerifier(db, "lean", shared_sampling_rate=0, admission_policy=policy_path)
    pool.record_heartbeat("shared", trusted=False, backend="lean", member_id="alice", worker_version="2.11.0",
                          capabilities={"kinds": ["L1"], "toolchain": "leanprover/lean4:v4.36.0", "modules": ["Std"]})
    with db.transaction() as conn:
        conn.execute("""INSERT INTO verifier_member_circuits(member_id,tripped_at,cooldown_until,probe_pending,reason)
            VALUES('alice',?,?,1,'confirmed divergence')""", (time.time(), time.time() + 100))
    evidence = dict(tier="shared", baseline_id=pool.policy().baseline_id, image=policy["images"][0],
                    probes=dict.fromkeys(("mathlib", "grh", "community"), True))
    with pytest.raises(PermissionError, match="cooldown"):
        pool.admit("alice", "shared", **evidence)
    with db.transaction() as conn:
        conn.execute("UPDATE verifier_member_circuits SET cooldown_until=? WHERE member_id='alice'", (time.time() - 1,))
    with pytest.raises(PermissionError, match="fresh Host admission challenge"):
        pool.admit("alice", "shared", challenge_id="forged", **evidence)
    challenge = pool.admission_challenge("alice", "shared", baseline_id=evidence["baseline_id"], image=evidence["image"])
    assert challenge and challenge["challenge_id"]
    with pytest.raises(PermissionError, match="fresh Host admission challenge"):
        pool.admit("alice", "shared", challenge_id="stale", **evidence)
    with pytest.raises(PermissionError, match="challenge-bound compiler probe evidence"):
        pool.admit("alice", "shared", challenge_id=challenge["challenge_id"], **evidence)
    probe_evidence = dict(nonce=challenge["challenge_id"], source_sha256=challenge["probe"]["source_sha256"],
                          registry_image=evidence["image"], image_id="sha256:" + "9" * 64,
                          ok=True, compiler_checked=True,
                          execution_class=None, diagnostic_sha256=hashlib.sha256(b"").hexdigest())
    assert probe_evidence["registry_image"] != probe_evidence["image_id"]
    grant = pool.admit("alice", "shared", challenge_id=challenge["challenge_id"],
                       **{**evidence, "probes": probe_evidence})
    assert grant["session"]
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT probe_pending,cooldown_until,challenge_id FROM verifier_member_circuits WHERE member_id='alice'").fetchone()[:] == (0, None, None)


def test_quorum_consensus_precedes_cache_write_and_hit(db, tmp_path):
    pool = lean_pool(db, tmp_path, replicas=2)
    ready_lean(pool, "one", "alice")
    ready_lean(pool, "two", "bob")
    with ThreadPoolExecutor(1) as clients:
        pending = clients.submit(pool.verify, SOURCE, SIGNATURE)
        wait_for_jobs(db)
        first = pool.claim_job("one", trusted=True, backend="lean", member_id="alice")["job"]
        pool.complete_job(first["job_id"], "one", first["lease_epoch"],
                          asdict(VerifyResult(True, True, [], "", "", 1, None, "lean", True)),
                          trusted=True, member_id="alice", environment_verified=True,
                          environment_fingerprint=first["environment_fingerprint"])
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 0
            assert conn.execute("SELECT status FROM verification_jobs WHERE job_id=?", (first["job_id"],)).fetchone()[0] == "QUEUED"
        second = pool.claim_job("two", trusted=True, backend="lean", member_id="bob")["job"]
        pool.complete_job(second["job_id"], "two", second["lease_epoch"],
                          asdict(VerifyResult(True, True, [], "", "", 1, None, "lean", True)),
                          trusted=True, member_id="bob", environment_verified=True,
                          environment_fingerprint=second["environment_fingerprint"])
        assert pending.result(timeout=2).ok
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 1
    assert pool.verify(SOURCE, SIGNATURE).cache_hit


def test_resolved_audit_target_is_part_of_cache_key(db, tmp_path):
    pool = lean_pool(db, tmp_path)
    ready_lean(pool, "trusted", None)
    source = "theorem first : True := by trivial\ntheorem second : True := by trivial\n"
    with ThreadPoolExecutor(1) as clients:
        pending = clients.submit(pool.verify, source, "theorem first : True")
        wait_for_jobs(db)
        job = pool.claim_job("trusted", trusted=True, backend="lean")["job"]
        pool.complete_job(job["job_id"], "trusted", job["lease_epoch"],
                          asdict(VerifyResult(True, True, [], "", "", 1, None, "lean", True)), trusted=True,
                          environment_verified=True, environment_fingerprint=job["environment_fingerprint"])
        assert pending.result(timeout=2).ok
    assert pool.verify(source, "theorem first : True").cache_hit
    assert not pool.verify(source, "theorem second : True").cache_hit


def test_unpinned_environment_neither_caches_nor_blames_replay(db, tmp_path):
    pool = lean_pool(db, tmp_path)
    ready_lean(pool, "trusted", None)
    with db.transaction() as conn:
        conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.modules_image',NULL)
            WHERE worker_id='trusted'""")
    with ThreadPoolExecutor(1) as clients:
        pending = clients.submit(pool.verify, SOURCE, SIGNATURE)
        wait_for_jobs(db)
        job = pool.claim_job("trusted", trusted=True, backend="lean")["job"]
        pool.complete_job(job["job_id"], "trusted", job["lease_epoch"],
                          asdict(VerifyResult(True, True, [], "", "", 1, None, "lean", True)), trusted=True,
                          environment_verified=True, environment_fingerprint=job["environment_fingerprint"])
        assert pending.result(timeout=2).ok
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 0
    pool.record_heartbeat("shared", trusted=False, backend="lean", member_id="alice", worker_version="2.12.0",
                          capabilities={**CAPABLE_INVENTORY, "kinds": ["L1"]})
    with db.transaction() as conn:
        conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.modules_image',NULL)
            WHERE worker_id='shared'""")
        conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,expected_signature,allow_sorry,
            created_at,trust_tier,preferred_member_id,baseline_id) VALUES('unpinned','L1','lean',?,?,1,?,'DRAFT','alice',?)""",
            (SOURCE, SIGNATURE, time.time(), pool.policy().baseline_id))
    complete(pool, db, "unpinned", "shared", VerifyResult(True, True, [], "", "", 1, None, "lean", True),
             trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_jobs WHERE sample_of_job_id IS NOT NULL").fetchone()[0] == 0


def test_replay_preserves_class_mathlib_and_excludes_source_identities(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool, "same-member", trusted=True, member="alice")
    ready(pool)
    insert_draft(db)
    with db.transaction() as conn:
        conn.execute("UPDATE verification_jobs SET job_class='LONG',requires_mathlib=1 WHERE job_id='shared'")
    complete(pool, db, "shared", "shared", trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        replay = conn.execute("SELECT * FROM verification_jobs WHERE sample_of_job_id='shared'").fetchone()
    assert replay["job_class"] == "LONG" and replay["requires_mathlib"] == 1 and replay["expires_at"] > time.time()
    assert pool.claim_job("shared", trusted=False, backend="mock", member_id="alice", only_own=True)["job"] is None
    assert pool.claim_job("same-member", trusted=True, backend="mock", member_id="alice")["job"] is None
    assert pool.claim_job("trusted", trusted=True, backend="mock")["job"]["job_id"] == replay["job_id"]


def test_guard_contradiction_is_force_sampled_and_retried(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=0)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool)
    insert_draft(db)
    with db.transaction() as conn:
        conn.execute("UPDATE verification_jobs SET max_attempts=3 WHERE job_id='shared'")
        contradiction = VerifyResult(False, False, ["guard rejected"], "guard rejected", "", 1, None, "mock", False)
    complete(pool, db, "shared", "shared", contradiction, trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT status,execution_class FROM verification_jobs WHERE job_id='shared'").fetchone()[:] == ("QUEUED", "ENV_FAULT")
        assert conn.execute("SELECT COUNT(*) FROM verification_jobs WHERE sample_of_job_id='shared'").fetchone()[0] == 1
    complete(pool, db, "shared", "trusted", SUCCESS, trusted=True)


def test_member_circuit_aggregates_rotating_worker_ids_and_blocks_admission(db, tmp_path):
    pool = lean_pool(db, tmp_path)
    for index in range(6):
        worker = f"worker-{index}"
        pool.record_heartbeat(worker, trusted=False, backend="lean", member_id="alice", worker_version="2.12.0",
                              capabilities={**CAPABLE_INVENTORY, "kinds": ["L1"]})
        with db.transaction() as conn:
            conn.execute("UPDATE verifier_workers SET jobs_completed=1 WHERE worker_id=?", (worker,))
        if index < 5:
            insert = f"fault-{index}"
            with db.transaction() as conn:
                conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,expected_signature,allow_sorry,
                    created_at,trust_tier,preferred_member_id,baseline_id,max_attempts)
                    VALUES(?,'L1','lean',?,?,1,?,'DRAFT','alice',?,1)""",
                    (insert, SOURCE, SIGNATURE, time.time(), pool.policy().baseline_id))
            complete(pool, db, insert, worker, VerifyResult.failure("lean", "[Errno 28] No space left on device"),
                     trusted=False, member="alice")
            with db.transaction() as conn:
                conn.execute("DELETE FROM verification_jobs WHERE job_id=?", (insert,))
    with db.transaction(write=False) as conn:
        circuit = conn.execute("SELECT * FROM verifier_member_circuits WHERE member_id='alice'").fetchone()
    assert circuit["probe_pending"] == 1
    with pytest.raises(PermissionError, match="cooldown"):
        pool.admit("alice", "worker-5", tier="shared", baseline_id=pool.policy().baseline_id, image=IMAGE,
                   probes=dict.fromkeys(("mathlib", "grh", "community"), True))
    assert pool.claim_job("worker-5", trusted=False, backend="lean", member_id="alice", only_own=True)["job"] is None


def test_replay_expiry_is_bounded_and_cleans_payload(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool)
    insert_draft(db)
    complete(pool, db, "shared", "shared", trusted=False, member="alice")
    with db.transaction() as conn:
        conn.execute("UPDATE verification_jobs SET expires_at=? WHERE sample_of_job_id IS NOT NULL", (time.time() - 1,))
    db.reclaim_expired_verification_jobs()
    with db.transaction(write=False) as conn:
        row = conn.execute("SELECT status,source FROM verification_jobs WHERE sample_of_job_id IS NOT NULL").fetchone()
    assert row["status"] == "EXPIRED" and row["source"] == ""


def test_pinned_replay_rejects_changed_trusted_environment(db, tmp_path):
    pool = lean_pool(db, tmp_path)
    pool.shared_sampling_settings = (1.0, *pool.shared_sampling_settings[1:])
    ready_lean(pool, "trusted", None)
    pool.record_heartbeat("shared", trusted=False, backend="lean", member_id="alice", worker_version="2.12.0",
                          capabilities={**CAPABLE_INVENTORY, "kinds": ["L1"], "modules_image": IMAGE,
                                        "l1_image_id": IMAGE.partition("@")[2],
                                        "modules_baseline_id": pool.policy().baseline_id, "module_builds": []})
    with db.transaction() as conn:
        conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,expected_signature,allow_sorry,
            created_at,trust_tier,preferred_member_id,baseline_id) VALUES('pinned','L1','lean',?,?,1,?,'DRAFT','alice',?)""",
            (SOURCE, SIGNATURE, time.time(), pool.policy().baseline_id))
    complete(pool, db, "pinned", "shared", VerifyResult(True, True, [], "", "", 1, None, "lean", True),
             trusted=False, member="alice")
    with db.transaction() as conn:
        conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.modules_image',?) WHERE worker_id='trusted'""",
                     ("other@sha256:" + "f" * 64,))
    assert pool.claim_job("trusted", trusted=True, backend="lean")["job"] is None
    with db.transaction() as conn:
        conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.modules_image',?) WHERE worker_id='trusted'""",
                     (IMAGE,))
    ready_lean(pool, "trusted", None)
    assert pool.claim_job("trusted", trusted=True, backend="lean")["job"]["sample_of_job_id"] == "pinned"


def test_cache_uses_lease_bound_image_id_not_latest_heartbeat(db, tmp_path):
    pool = lean_pool(db, tmp_path)
    ready_lean(pool, "trusted", None)
    with ThreadPoolExecutor(1) as clients:
        pending = clients.submit(pool.verify, SOURCE, SIGNATURE)
        wait_for_jobs(db)
        job = pool.claim_job("trusted", trusted=True, backend="lean")["job"]
        with db.transaction() as conn:
            conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.l1_image_id',?)
                WHERE worker_id='trusted'""", ("sha256:" + "e" * 64,))
        pool.complete_job(job["job_id"], "trusted", job["lease_epoch"],
                          asdict(VerifyResult(True, True, [], "", "", 1, None, "lean", True)), trusted=True,
                          environment_verified=True, environment_fingerprint=job["environment_fingerprint"])
        assert pending.result(timeout=2).ok
    with db.transaction(write=False) as conn:
        options = conn.execute("SELECT canonical_lean_options FROM verification_result_cache").fetchone()[0]
        lease_pin = conn.execute("SELECT environment_pin FROM verification_attempts WHERE job_id=?", (job["job_id"],)).fetchone()[0]
    assert json.loads(options)["environment_pin"]["image_id"] == IMAGE.partition("@")[2]
    assert json.loads(lease_pin)["image_id"] == IMAGE.partition("@")[2]


def test_distinct_pinned_import_builds_do_not_share_cache(db, tmp_path):
    from proofmesh.verifier_pool import _worker_environment_pin
    pool = lean_pool(db, tmp_path)
    ready_lean(pool, "one", None)
    ready_lean(pool, "two", None)
    refs = ["Ext.A@" + "1" * 64, "Ext.A@" + "2" * 64]
    pins = []
    for index, ref in enumerate(refs):
        worker = ("one", "two")[index]
        with db.transaction() as conn:
            conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.module_builds',json(?))
                WHERE worker_id=?""", (json.dumps([ref]), worker))
            row = conn.execute("SELECT * FROM verifier_workers WHERE worker_id=?", (worker,)).fetchone()
        job = dict(backend="lean", kind="L1", baseline_id=pool.policy().baseline_id,
                   required_imports=json.dumps([ref]), required_modules="[]", overlay_modules="[]")
        pins.append(_worker_environment_pin(row, job))
    assert pins[0] != pins[1]
    assert json.loads(pins[0])["module_builds"] == [refs[0]]
    assert json.loads(pins[1])["module_builds"] == [refs[1]]
    with db.transaction() as conn:
        conn.execute("""UPDATE verifier_workers SET capabilities=json_set(capabilities,'$.l1_image_id',NULL)
            WHERE worker_id='one'""")
        row = conn.execute("SELECT * FROM verifier_workers WHERE worker_id='one'").fetchone()
    assert _worker_environment_pin(row, dict(backend="lean", kind="L1", baseline_id=pool.policy().baseline_id,
        required_imports=json.dumps([refs[0]]), required_modules="[]", overlay_modules="[]")) is None


def test_admission_disabled_circuit_auto_recovers_without_probe(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=0,
                          health_policy=HealthPolicy(env_streak=99, env_min_samples=99))
    ready(pool, "personal", trusted=False, member="alice")
    for index in range(5):
        insert_draft(db, job_id=f"personal-{index}")
        complete(pool, db, f"personal-{index}", "personal",
                 VerifyResult.failure("mock", "[Errno 28] No space left on device"), trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        circuit = conn.execute("SELECT * FROM verifier_member_circuits WHERE member_id='alice'").fetchone()
    assert circuit["probe_pending"] == 0
    with db.transaction() as conn:
        conn.execute("UPDATE verifier_member_circuits SET cooldown_until=? WHERE member_id='alice'", (time.time() - 1,))
        conn.execute("DELETE FROM verifier_member_cooldowns")
        conn.execute("UPDATE verifier_workers SET cooldown_until=NULL WHERE worker_id='personal'")
    insert_draft(db, job_id="recovered")
    assert pool.claim_job("personal", trusted=False, backend="mock", member_id="alice", only_own=True)["job"]["job_id"] == "recovered"


def test_admission_disabled_bypasses_legacy_probe_gate(db):
    pool = RemoteVerifier(db, "mock")
    ready(pool, "personal", trusted=False, member="alice")
    with db.transaction() as conn:
        conn.execute("""INSERT INTO verifier_member_circuits(member_id,tripped_at,cooldown_until,probe_pending,reason)
            VALUES('alice',?,?,1,'legacy')""", (time.time(), time.time() - 1))
    insert_draft(db, job_id="legacy-gate")
    assert pool.claim_job("personal", trusted=False, backend="mock", member_id="alice", only_own=True)["job"]["job_id"] == "legacy-gate"


def test_first_completion_after_cooldown_does_not_retrip_from_old_counters(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=0,
                          health_policy=HealthPolicy(env_streak=99, env_min_samples=99))
    ready(pool, "personal", trusted=False, member="alice")
    for index in range(5):
        job_id = f"old-{index}"
        insert_draft(db, job_id=job_id)
        complete(pool, db, job_id, "personal", VerifyResult.failure("mock", "[Errno 28] No space left on device"),
                 trusted=False, member="alice")
        with db.transaction() as conn:
            conn.execute("DELETE FROM verification_jobs WHERE job_id=?", (job_id,))
    with db.transaction() as conn:
        conn.execute("UPDATE verifier_member_circuits SET cooldown_until=? WHERE member_id='alice'", (time.time() - 1,))
        conn.execute("DELETE FROM verifier_member_cooldowns")
        conn.execute("UPDATE verifier_workers SET cooldown_until=NULL WHERE worker_id='personal'")
    insert_draft(db, job_id="healthy")
    complete(pool, db, "healthy", "personal", SUCCESS, trusted=False, member="alice")
    with db.transaction(write=False) as conn:
        circuit = conn.execute("SELECT * FROM verifier_member_circuits WHERE member_id='alice'").fetchone()
        worker = conn.execute("SELECT * FROM verifier_consistency WHERE worker_id='personal'").fetchone()
    assert circuit["cooldown_until"] is None and circuit["tripped_at"] is None
    assert worker["confirmed_divergences"] == 0 and json.loads(worker["env_faults"]) == []


def test_claim_returns_fingerprint_and_unconfirmed_replay_is_not_blamed(db):
    pool = RemoteVerifier(db, "mock", shared_sampling_rate=1)
    ready(pool, "shared", trusted=False, member="alice")
    ready(pool)
    insert_draft(db, job_id="unconfirmed")
    job = pool.claim_job("shared", trusted=False, backend="mock", member_id="alice", only_own=True)["job"]
    assert job["environment_fingerprint"] == {"backend": "mock"}
    pool.complete_job(job["job_id"], "shared", job["lease_epoch"], asdict(SUCCESS), trusted=False,
                      member_id="alice", environment_verified=False, environment_fingerprint={"backend": "other"})
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_jobs WHERE sample_of_job_id IS NOT NULL").fetchone()[0] == 0


def test_unconfirmed_lean_execution_skips_cache(db, tmp_path):
    pool = lean_pool(db, tmp_path)
    ready_lean(pool, "trusted", None)
    with ThreadPoolExecutor(1) as clients:
        pending = clients.submit(pool.verify, SOURCE, SIGNATURE)
        wait_for_jobs(db)
        job = pool.claim_job("trusted", trusted=True, backend="lean")["job"]
        assert job["environment_fingerprint"]["image_id"] == IMAGE.partition("@")[2]
        pool.complete_job(job["job_id"], "trusted", job["lease_epoch"],
                          asdict(VerifyResult(True, True, [], "", "", 1, None, "lean", True)), trusted=True,
                          environment_verified=False, environment_fingerprint=job["environment_fingerprint"])
        assert pending.result(timeout=2).ok
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] == 0


def test_worker_rejects_execution_environment_drift(monkeypatch):
    import proofmesh.worker as worker_module
    from proofmesh.verifier import Verifier
    worker = worker_module.VerifierWorker("http://127.0.0.1:1", token="token", worker_id="worker", backend="lean")
    worker.verifier = Verifier("lean")
    monkeypatch.setattr(worker, "_job_overlays", lambda job, stack: ([], "sha256:" + "1" * 64))
    monkeypatch.setattr(worker_module, "image_inventory", lambda image_id: {
        "toolchain": BASELINE["lean_toolchain"], "module_builds": []})
    monkeypatch.setattr(worker, "_verify_job", lambda job: pytest.fail("drifted environment reached Lean"))
    job = dict(kind="L1", backend="lean", baseline_id="baseline", environment_fingerprint={
        "toolchain": BASELINE["lean_toolchain"], "image": IMAGE, "image_id": "sha256:" + "2" * 64,
        "baseline_id": "baseline", "module_builds": []})
    with pytest.raises(ValueError, match="lease-bound fingerprint"):
        worker._execute(job)
