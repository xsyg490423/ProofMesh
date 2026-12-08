"""Third-round verifier health regressions, including published-worker loopback."""

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from proofmesh.service import ProofMeshService
from proofmesh.verifier import VerifyResult
from proofmesh.verifier_pool import RemoteVerifier
from test_v02_ops import team_server
from test_v20a_multi_planner_dispatch import roster
from test_verifier_health import ENV_FAULT, OK, SIGNATURE, SOURCE, WORKER, complete, db, enqueue, measurement, report, state
from test_verifier_health_review205 import LEAN_HEARTBEAT, clock, legacy_worker_code
from test_verifier_health_review205b import LEGACY_WORKER, enqueue_lean, lean_project, worker_for


def observed(db, job_id):
    with db.transaction(write=False) as conn:
        job = conn.execute("SELECT status,attempts,lease_epoch,replica_members FROM verification_jobs WHERE job_id=?",
                           (job_id,)).fetchone()
        attempts = conn.execute("""SELECT epoch,worker_id,execution_class,counts_toward_job_outcome,env_result_json
                                   FROM verification_attempts WHERE job_id=? ORDER BY epoch""", (job_id,)).fetchall()
    return tuple(job), [tuple(attempt) for attempt in attempts]


@pytest.mark.parametrize("legacy", [False, True], ids=["current-worker", "v2.12.0"])
def test_lean_verdict_matching_scope(db, lean_project, legacy_worker_code, legacy):
    project, bin_dir = lean_project
    (project / "lakefile.toml").write_text('name = "fixture"\n[[lean_lib]]\nname = "Fixture"\n')
    (project / "Fixture.lean").write_text(
        'import Lean\nopen Lean Elab Tactic\n'
        'elab "fixtureReject" : tactic => throwError "validation error: failed to load expected payload.olean"\n'
        'elab "fixtureUnknown" : tactic => throwError "unknown module prefix \'Fixture\'"\n'
    )
    subprocess.run([bin_dir / "lake", "build", "Fixture"], cwd=project, check=True, timeout=30)
    keys, tokens = roster(alice="verifier")
    pool = RemoteVerifier(db, "lean")
    with team_server(ProofMeshService(db, pool), tokens) as url:
        worker = worker_for(url, keys["alice"], lean_project)
        clean = worker.verifier.verify("import Fixture\n" + SOURCE, SIGNATURE, allowed_imports={"Fixture"})
        assert clean.ok
        for name, body in (
            ("ordinary-type-error", "exact 0"),
            ("imported-tactic-error", "fixtureReject"),
            ("imported-tactic-mimics-missing-module", "fixtureUnknown"),
        ):
            enqueue_lean(db, name, "Fixture")
            with db.transaction() as conn:
                conn.execute("UPDATE verification_jobs SET source=? WHERE job_id=?",
                             ("import Fixture\n" + SIGNATURE + " := by\n  " + body + "\n", name))
            if legacy:
                subprocess.run([sys.executable, "-c", LEGACY_WORKER + "assert worker.run_once()", url, keys["alice"],
                                str(project), str(bin_dir)], cwd=legacy_worker_code,
                               env={**os.environ, "PYTHONPATH": str(legacy_worker_code)},
                               check=True, timeout=20)
            else:
                assert worker.run_once()
            job, attempts = observed(db, name)
            assert job[0] == "DONE"
            assert attempts[0][2:4] == ("LEAN_DIAG", 1)
            with db.transaction(write=False) as conn:
                result = json.loads(conn.execute(
                    "SELECT result_json FROM verification_jobs WHERE job_id=?", (name,)).fetchone()[0])
            assert result["compiler_checked"] and "Proof.lean:3:" in result["diagnostic"]


@pytest.mark.parametrize(("diagnostic", "is_dependency_failure"), [
    ("Proof.lean:1:0: error: failed to read file 'Fixture.olean', invalid header", True),
    ("error: failed to read file '/project/.lake/build/lib/lean/Fixture.olean', invalid header", True),
    ("Proof.lean:3:2: error: failed to read file '/project/.lake/build/lib/lean/Fixture.olean', invalid header", False),
    ("Proof.lean:3:2: error:\nerror: failed to read file '/project/.lake/build/lib/lean/Fixture.olean', invalid header", False),
    ("Proof.lean:1:0: error: failed to read file 'unrelated.olean', invalid header", False),
    ("error: failed to load expected payload.olean", False),
])
def test_dependency_diagnostic_requires_import_location_and_object(db, diagnostic, is_dependency_failure):
    pool = RemoteVerifier(db, "lean")
    ident = LEAN_HEARTBEAT | {"capabilities": LEAN_HEARTBEAT["capabilities"] | {"modules": ["Fixture"]}}
    pool.record_heartbeat("legacy", **ident)
    enqueue_lean(db, "fixture", "Fixture")
    job = pool.claim_job("legacy", backend="lean", trusted=True)["job"]
    result = VerifyResult.failure("lean", diagnostic)
    result.compiler_checked = True
    complete(pool, "legacy", job, result.receipt())
    outcome, attempts = observed(db, "fixture")
    if is_dependency_failure:
        assert outcome[0] == "QUEUED"
        assert attempts[0][2:4] == ("ENV_FAULT", 0)
        assert json.loads(attempts[0][4])["failure_stage"] == "dependency_load"
    else:
        assert outcome[0] == "DONE"
        assert attempts[0][2:4] == ("LEAN_DIAG", 1)


@pytest.mark.parametrize("who,trigger", [
    ("one-fault-per-newcomer", True),
    ("only-two-newcomers", False),
    ("one-newcomer-had-success", False),
    ("one-newcomer-aged-out", False),
    ("three-established-ids", False),
])
def test_member_expansion_matrix(db, clock, who, trigger):
    pool = RemoteVerifier(db, "mock")
    original_time = clock.now

    def outcome(machine, name, result):
        enqueue(db, name)
        with db.transaction() as conn:
            conn.execute("UPDATE verification_jobs SET max_attempts=1 WHERE job_id=?", (name,))
        job = pool.claim_job(machine, member_id="alice", **WORKER)["job"]
        assert job and job["job_id"] == name
        complete(pool, machine, job, result, member_id="alice")
        if result == ENV_FAULT:
            # Only the unrelated claim below measures dispatch during the churn window.
            with db.transaction() as conn:
                conn.execute("UPDATE verification_jobs SET status='FAILED' WHERE job_id=?", (name,))

    clock.now -= 400
    outcome("healthy-existing", "warmup-healthy", OK)
    if who == "three-established-ids":
        for index in range(3):
            pool.record_heartbeat(f"addition-{index}", member_id="alice", **WORKER)
    if who == "one-newcomer-aged-out":
        pool.record_heartbeat("addition-0", member_id="alice", **WORKER)
    clock.now = original_time
    pool.record_heartbeat("healthy-existing", member_id="alice", **WORKER)
    if who == "one-newcomer-had-success":
        outcome("addition-0", "warmup-addition", OK)
    count = 2 if who == "only-two-newcomers" else 3
    for index in range(count):
        outcome(f"addition-{index}", f"fault-{index}", ENV_FAULT)
        assert state(pool, "healthy-existing")["health_status"] == "LEGACY"
    enqueue(db, "unrelated-valid")
    if trigger:
        event = pool.worker_health_events()[0]
        assert event["reason"] == "WORKER_ID_CHURN" and event["cooldown_until"] == original_time + 60
        assert pool.claim_job("brand-new", member_id="alice", **WORKER)["job"] is None
    job = pool.claim_job("healthy-existing", member_id="alice", **WORKER)["job"]
    assert job["job_id"] == "unrelated-valid"
    if trigger:
        enqueue(db, "after-cooldown")
        clock.now = original_time + 59.999
        assert pool.claim_job("brand-new", member_id="alice", **WORKER)["job"] is None
        clock.now = original_time + 60
        assert pool.claim_job("brand-new", member_id="alice", **WORKER)["job"]["job_id"] == "after-cooldown"
    else:
        assert not any(e["reason"] == "WORKER_ID_CHURN" for e in pool.worker_health_events())


def test_cross_job_fault_does_not_block_healthy_legacy_sibling(db, clock):
    pool = RemoteVerifier(db, "lean")
    # Same member on two distinct machines; the backup has prior verdicts and
    # just had an environment fault on a different job.
    ident = dict(backend="lean", member_id="alice", trusted=True)
    for worker in ("broken", "healthy-sibling"):
        pool.record_heartbeat(worker, **(LEAN_HEARTBEAT | ident))
    fault = VerifyResult.failure("lean", "docker: No such image: fixture").receipt()
    good = VerifyResult(True, True, [], "", "", 0, None, "lean", True).receipt()
    enqueue_lean(db, "previous-good")
    complete(pool, "healthy-sibling", pool.claim_job("healthy-sibling", **ident)["job"], good, member_id="alice")
    enqueue_lean(db, "different-job")
    with db.transaction() as conn:
        conn.execute("UPDATE verification_jobs SET max_attempts=1 WHERE job_id='different-job'")
    complete(pool, "healthy-sibling", pool.claim_job("healthy-sibling", **ident)["job"], fault, member_id="alice")
    with db.transaction() as conn:
        conn.execute("UPDATE verification_jobs SET status='FAILED' WHERE job_id='different-job'")
    enqueue_lean(db, "only-backup-can-verify")
    assigned = pool.claim_job("broken", **ident)["job"]
    assert assigned["job_id"] == "only-backup-can-verify"
    complete(pool, "broken", assigned, fault, member_id="alice")
    pool.set_worker_cooldown("broken", 60, "machine maintenance", actor="admin")
    assert state(pool, "healthy-sibling")["health_status"] == "LEGACY"
    job = pool.claim_job("healthy-sibling", **ident)["job"]
    assert job["job_id"] == "only-backup-can-verify"
    complete(pool, "healthy-sibling", job, good, member_id="alice")
    outcome, attempts = observed(db, "only-backup-can-verify")
    assert outcome[:3] == ("DONE", 2, 2)
    assert [attempt[1:4] for attempt in attempts] == [
        ("broken", "ENV_FAULT", 0), ("healthy-sibling", None, 1),
    ]


def test_paged_upgrade_keeps_legacy_dispatch_until_probe_passes_and_preserves_claim_retry(db, clock):
    pool = RemoteVerifier(db, "lean")
    ident = dict(backend="lean", member_id="alice", trusted=True)
    iid = "a" * 32
    batch = dict(id="b" * 32, total=2)

    def heartbeat(index, nonce=None, ok=True):
        caps = report(ok, nonce=nonce) if nonce else report(None)
        return pool.record_heartbeat(
            "machine", **ident, worker_version="2.12.1",
            capabilities=caps | LEAN_HEARTBEAT["capabilities"] | dict(
                selfcheck_instance=iid, modules=["Lib.Fixture", f"Fixture.Page{index}"],
                inventory_batch=batch | {"index": index}),
        )

    pool.record_heartbeat("machine", **(LEAN_HEARTBEAT | ident))
    assert heartbeat(0)["inventory_batch"] == batch["id"]
    pool.record_heartbeat("machine", **(LEAN_HEARTBEAT | ident))
    enqueue_lean(db, "between-pages")
    old = pool.claim_job("machine", claim_id="legacy-first", **ident)["job"]
    assert old["job_id"] == "between-pages"
    challenge = heartbeat(1)["selfcheck_challenge"]
    good = VerifyResult(True, True, [], "", "", 0, None, "lean", True).receipt()
    complete(pool, "machine", old, good, member_id="alice")

    assert heartbeat(0, challenge["id"], ok=False)["inventory_batch"] == batch["id"]
    rejected = heartbeat(1, challenge["id"], ok=False)
    assert "selfcheck_accepted" not in rejected
    challenge = rejected["selfcheck_challenge"]
    enqueue_lean(db, "during-probe")
    old = pool.claim_job("machine", claim_id="legacy-pending", **ident)["job"]
    assert old["job_id"] == "during-probe"
    assert pool.claim_job("machine", instance_id=iid, **ident)["job"] is None
    assert heartbeat(0, challenge["id"])["inventory_batch"] == batch["id"]
    final = heartbeat(1, challenge["id"])
    assert final["selfcheck_accepted"] == challenge["id"]
    assert final["selfcheck_generation"] == 1
    assert pool.claim_job("machine", claim_id="legacy-new", **ident) == {"job": None, "selfcheck_retired": True}
    replay = pool.claim_job("machine", claim_id="legacy-pending", **ident)["job"]
    assert (replay["job_id"], replay["lease_epoch"]) == (old["job_id"], old["lease_epoch"])
    assert pool.heartbeat_job(old["job_id"], "machine", old["lease_epoch"], member_id="alice", trusted=True)["ok"]
    complete(pool, "machine", old, good, member_id="alice")
    enqueue_lean(db, "after-upgrade")
    assert pool.claim_job("machine", instance_id=iid, **ident)["job"]["job_id"] == "after-upgrade"


def test_exhausted_corrupt_dependency_stays_pending_without_compiler_evidence(db, lean_project, legacy_worker_code):
    project, bin_dir = lean_project
    (project / "lakefile.toml").write_text('name = "fixture"\n[[lean_lib]]\nname = "Fixture"\n')
    (project / "Fixture.lean").write_text("def reviewFixture : Nat := 1\n")
    subprocess.run([bin_dir / "lake", "build", "Fixture"], cwd=project, check=True, timeout=30)
    artifact = project / ".lake/build/lib/lean/Fixture.olean"
    good_bytes = artifact.read_bytes()
    pool = RemoteVerifier(db, "lean", l1_timeout=30)
    service = ProofMeshService(db, pool)
    compiler = worker_for("http://127.0.0.1:1", "fixture", lean_project).verifier
    publisher = ProofMeshService(db, compiler)
    publisher.create_task("Conjectures.Demo.EvenSumBound", "True", imports=["Fixture"], task_id="diag", root_node_id="root")
    publisher.claim_node("root", "solver-one", model_id="gpt-6.2-sol")
    keys, tokens = roster(alice="verifier")
    with team_server(service, tokens) as url:
        child_env = {**os.environ, "PYTHONPATH": str(legacy_worker_code)}
        child_args = (url, keys["alice"], str(project), str(bin_dir))
        # The published worker heartbeats and lets the service observe the real lease.
        with subprocess.Popen([
            sys.executable, "-c", LEGACY_WORKER + """
for _ in range(3):
    assert worker.run_once(wait_seconds=8)
""", *child_args], cwd=legacy_worker_code, env=child_env) as child:
            with pool._cond:
                assert pool._cond.wait_for(lambda: any(
                    w["worker_id"] == "legacy" for w in pool.pool_status()["workers"]), timeout=8)
            artifact.write_bytes(b"")
            accepted = service.submit_proof("root", "solver-one", "by trivial", wait_seconds=0)
            assert accepted["pending"]
            assert child.wait(timeout=24) == 0
        deadline = time.monotonic() + pool.l1_timeout + 2
        job = service.get_verification_job(accepted["job_id"])
        while job["pending"]:
            assert time.monotonic() < deadline
            time.sleep(0.05)
            job = service.get_verification_job(accepted["job_id"])
        final = job["result"]
        assert final["error_code"] == "WORKER_ENV_FAULT"
    artifact.write_bytes(good_bytes)
    repaired = worker_for("http://127.0.0.1:1", "fixture", lean_project).verifier
    assert repaired.verify("import Fixture\n" + SOURCE, SIGNATURE, allowed_imports={"Fixture"}).ok
    assert not final["ok"] and final["execution_class"] == "ENV_FAULT"
    assert final["compiler_checked"] and not final["counts_toward_job_outcome"]
    assert final["failure_stage"] == "dependency_load" and final["verifiable_fact"] == ""
    assert final["environment_unavailable"] and final["retryable"]
    assert "No verifier capacity" in final["suggested_action"]
    report_result = service.report_failure("root", "solver-one", "STATEMENT_FALSE", "first analysis")
    assert report_result["execution_class"] == "ENV_FAULT"
    assert not report_result["replan_triggered"]
    with db.transaction(write=False) as conn:
        attempts = conn.execute("""SELECT a.epoch,a.execution_class,a.counts_toward_job_outcome
            FROM verification_attempts a JOIN verification_jobs j USING(job_id) WHERE j.allow_sorry=0 ORDER BY a.epoch""").fetchall()
        assert conn.execute("SELECT count(*) FROM negative_cache").fetchone()[0] == 0
        assert conn.execute("SELECT verify_calls FROM contribution_sessions").fetchone()[0] == 0
        assert tuple(conn.execute("SELECT status,version,lease_epoch FROM nodes").fetchone()) == ("LEASED", 1, 1)
        job_id, status = conn.execute("SELECT job_id,status FROM verification_jobs").fetchone()
        assert status == "QUEUED"
    assert [tuple(a) for a in attempts] == [(1, "ENV_FAULT", 0), (2, "ENV_FAULT", 0), (3, "ENV_FAULT", 0)]
    pool = RemoteVerifier(db, "lean", l1_timeout=30)
    service = ProofMeshService(db, pool)
    with team_server(service, tokens) as url:
        recovered = worker_for(url, keys["alice"], lean_project)
        recovered.worker_id = "repaired"
        assert recovered.run_once()
        assert observed(db, job_id)[0][:3] == ("DONE", 4, 4)
        assert service.submit_proof("root", "solver-one", "by trivial")["ok"]
    with db.transaction(write=False) as conn:
        assert conn.execute("SELECT status FROM nodes").fetchone()[0] == "VERIFIED"


def test_exhausted_frozen_template_env_fault_keeps_node_open(db, lean_project, legacy_worker_code):
    project, bin_dir = lean_project
    (project / "lakefile.toml").write_text('name = "fixture"\n[[lean_lib]]\nname = "Fixture"\n')
    (project / "Fixture.lean").write_text("def reviewFixture : Nat := 1\n")
    subprocess.run([bin_dir / "lake", "build", "Fixture"], cwd=project, check=True, timeout=30)
    verifier = worker_for("http://127.0.0.1:1", "fixture", lean_project).verifier
    publisher = ProofMeshService(db, verifier)
    publisher.create_task("Conjectures.Demo.EvenSumBound", "True", imports=["Fixture"], task_id="diag", root_node_id="root")
    artifact = project / ".lake/build/lib/lean/Fixture.olean"
    original = artifact.read_bytes()
    artifact.write_bytes(b"")
    pool = RemoteVerifier(db, "lean", l1_timeout=30)
    service = ProofMeshService(db, pool)
    keys, tokens = roster(alice="verifier")
    with team_server(service, tokens) as url, ThreadPoolExecutor() as workers:
        with subprocess.Popen([
            sys.executable, "-c", LEGACY_WORKER + """
for _ in range(3):
    assert worker.run_once(wait_seconds=8)
""", url, keys["alice"], str(project), str(bin_dir)], cwd=legacy_worker_code,
            env=dict(os.environ, PYTHONPATH=str(legacy_worker_code))) as child:
            with pool._cond:
                assert pool._cond.wait_for(lambda: any(
                    w["worker_id"] == "legacy" for w in pool.pool_status()["workers"]), timeout=8)
            future = workers.submit(service.claim_node, "root", "solver", model_id="gpt-6.2-sol")
            assert child.wait(timeout=24) == 0
            with pytest.raises(ValueError, match="No verifier capacity"):
                future.result(timeout=4)
    artifact.write_bytes(original)
    assert verifier.verify("import Fixture\n" + SOURCE, SIGNATURE, allowed_imports={"Fixture"}).ok
    with db.transaction(write=False) as conn:
        attempts = conn.execute("SELECT epoch,execution_class,counts_toward_job_outcome FROM verification_attempts ORDER BY epoch").fetchall()
        node = conn.execute("SELECT status,version,lease_epoch FROM nodes WHERE node_id='root'").fetchone()
        assert conn.execute("SELECT count(*) FROM negative_cache").fetchone()[0] == 0
        job_id, status = conn.execute("SELECT job_id,status FROM verification_jobs").fetchone()
        assert status == "QUEUED"
    assert [tuple(a) for a in attempts] == [(1, "ENV_FAULT", 0), (2, "ENV_FAULT", 0), (3, "ENV_FAULT", 0)]
    assert tuple(node) == ("OPEN", 1, 0)
    pool = RemoteVerifier(db, "lean", l1_timeout=30)
    service = ProofMeshService(db, pool)
    with team_server(service, tokens) as url:
        recovered = worker_for(url, keys["alice"], lean_project)
        recovered.worker_id = "repaired"
        assert recovered.run_once()
        assert observed(db, job_id)[0][:3] == ("DONE", 4, 4)
        assert service.claim_node("root", "solver", model_id="gpt-6.2-sol")["lease_epoch"] == 1


SIBLING_WORKER = """
import sys
from proofmesh import __version__
from proofmesh.worker import VerifierWorker
assert __version__ == '2.12.0'
url, key, name, project, lean_bin, seconds = sys.argv[1:]
worker = VerifierWorker(url, token=key, worker_id=name, backend='lean', project_dir=project,
                        lean_bin=lean_bin, l1_sandbox='none', unsafe_host_l1=True)
worker._heartbeat()
print(name, 'executed', worker.run_once(wait_seconds=float(seconds)))
"""


def test_only_compatible_published_sibling_completes_after_unrelated_fault(db, lean_project, legacy_worker_code):
    good, bin_dir = lean_project
    bad = good.with_name("bad")
    bad.mkdir()
    (bad / "lakefile.toml").write_bytes((good / "lakefile.toml").read_bytes())
    (bad / "lean-toolchain").write_bytes((good / "lean-toolchain").read_bytes())
    for project, modules in ((good, ["FixtureA", "FixtureB"]), (bad, ["FixtureA"])):
        with (project / "lakefile.toml").open("a") as lakefile:
            for module in modules:
                lakefile.write(f'[[lean_lib]]\nname = "{module}"\n')
                (project / (module + ".lean")).write_text(f"def toy{module} : Nat := 1\n")
        subprocess.run([bin_dir / "lake", "build", *modules], cwd=project, check=True, timeout=30)

    pool = RemoteVerifier(db, "lean")
    keys, tokens = roster(alice="verifier")
    bad_a = bad / ".lake/build/lib/lean/FixtureA.olean"
    good_b = good / ".lake/build/lib/lean/FixtureB.olean"
    backup = good_b.read_bytes()
    bad_a.write_bytes(b"")
    for index in range(8):
        pool.record_heartbeat(f"generic-{index}", backend="lean", trusted=True, member_id=f"peer-{index}",
                              worker_version="2.12.0", capabilities={"modules": ["OtherLibrary"]})

    with team_server(ProofMeshService(db, pool), tokens) as url:
        def run(name, project, seconds):
            args = (sys.executable, "-c", SIBLING_WORKER, url, keys["alice"], name, str(project), str(bin_dir), str(seconds))
            result = subprocess.check_output(args, cwd=legacy_worker_code, text=True,
                                             env=dict(os.environ, PYTHONPATH=str(legacy_worker_code)), timeout=20)
            print(result.strip())
            return result.strip().endswith("True")
        enqueue_lean(db, "good-history", "FixtureA")
        assert run("healthy", good, 0)
        good_b.write_bytes(b"")
        enqueue_lean(db, "separate-b-fault", "FixtureB")
        with db.transaction() as conn:
            conn.execute("UPDATE verification_jobs SET max_attempts=1 WHERE job_id='separate-b-fault'")
        assert run("healthy", good, 0)
        good_b.write_bytes(backup)

        enqueue_lean(db, "a-needs-fallback", "FixtureA")
        with db.transaction() as conn:
            conn.execute("UPDATE verification_jobs SET expires_at=? WHERE job_id='a-needs-fallback'", (time.time() + 45,))
        assert run("broken", bad, 0)
        pool.set_worker_cooldown("broken", 60, "repair fixture", actor="admin")
        verifier = worker_for(url, keys["alice"], lean_project).verifier
        assert verifier.verify("import FixtureA\n" + SOURCE, SIGNATURE, allowed_imports={"FixtureA"}).ok
        assert run("healthy", good, 6)
    result, attempts = observed(db, "a-needs-fallback")
    assert result[:3] == ("DONE", 2, 2)
    assert [attempt[1:4] for attempt in attempts] == [
        ("broken", "ENV_FAULT", 0), ("healthy", None, 1),
    ]
