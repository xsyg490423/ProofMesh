"""Public verification queue contracts across transports and Host restarts."""

import json
import threading
import time
from contextlib import closing
from dataclasses import asdict
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from proofmesh.db import ProofMeshDB
from proofmesh.rpc import dispatch
from proofmesh.server import ProofMeshHTTPServer
from proofmesh.service import ProofMeshService, authenticated_as
from proofmesh.verifier import Verifier, VerifyResult
from proofmesh.verifier_pool import RemoteVerifier


def seed(db, verifier=None):
    service = ProofMeshService(db, verifier or Verifier("mock"))
    service.create_task("Conjectures.Demo.AsyncJobs", "True", task_id="async", root_node_id="root")
    lease = service.claim_node("root", "alice", model_id="gpt-6-sol")
    return service, dict(node_id="root", agent_id="alice", proof_body="by trivial",
                         lease_epoch=lease["lease_epoch"], submission_id="first")


def poll(read, timeout=4):
    deadline = time.monotonic() + timeout
    while True:
        job = read()
        if not job["pending"]:
            return job
        assert time.monotonic() < deadline, job
        time.sleep(0.02)


def mcp(service, name, arguments, member="alice"):
    reply = dispatch(service, {"id": 1, "jsonrpc": "2.0", "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}},
                     role="prover", member_id=member)
    assert not reply["result"]["isError"], reply
    return json.loads(reply["result"]["content"][0]["text"])


def test_rest_and_mcp_share_job_contract(tmp_path, monkeypatch):
    with closing(ProofMeshDB(tmp_path / "jobs.db")) as db:
        service, args = seed(db)
        verify = service.verifier.verify
        gate = threading.Event()

        def blocking(*args, **kwargs):
            assert gate.wait(4)
            return verify(*args, **kwargs)

        monkeypatch.setattr(service.verifier, "verify", blocking)
        tokens = {"owner-token": {"role": "prover", "member_id": "alice"},
                  "peer-token": {"role": "prover", "member_id": "bob"}}
        with ProofMeshHTTPServer(("127.0.0.1", 0), service, tokens=tokens) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"

            def request(path, data=None, token="owner-token"):
                body = json.dumps(data).encode() if data is not None else None
                return urlopen(Request(base + path, data=body, headers={"Authorization": "Bearer " + token,
                                                                        "Content-Type": "application/json"}), timeout=3)

            try:
                with request("/api/verification-jobs", dict(args, operation="submit_proof")) as reply:
                    accepted = json.load(reply)
                    assert reply.status == 202 and accepted["pending"]
                    location = reply.headers["Location"]
                    assert location == "/api/verification-jobs/" + accepted["job_id"]
                with pytest.raises(HTTPError) as denied:
                    request(location, token="peer-token")
                assert denied.value.code == 403
                with request(location) as reply:
                    assert json.load(reply)["pending"]
                gate.set()

                def read_job():
                    with request(location) as reply:
                        return json.load(reply)

                result = poll(read_job)
                assert result["status"] == "DONE" and result["result"]["error_code"] is None
                assert not result["result"]["retryable"]
                assert result == mcp(service, "get_verification_job", {"job_id": accepted["job_id"]})
                with request("/api/verification-jobs", dict(args, operation="submit_proof")) as reply:
                    assert json.load(reply) == result
            finally:
                gate.set()
                server.shutdown()
                thread.join()


def test_mcp_wait_timeout_and_legacy_response(tmp_path, monkeypatch):
    with closing(ProofMeshDB(tmp_path / "jobs.db")) as db:
        service, args = seed(db)
        sync = mcp(service, "verify_draft", args)
        assert sync["ok"] and "job_id" not in sync
        verify = service.verifier.verify
        gate = threading.Event()
        calls = []

        def blocking(*args, **kwargs):
            calls.append(1)
            assert gate.wait(4)
            return verify(*args, **kwargs)

        monkeypatch.setattr(service.verifier, "verify", blocking)
        args["submission_id"] = "second"
        first = mcp(service, "verify_draft", dict(args, wait_seconds=0.01))
        second = mcp(service, "verify_draft", dict(args, wait_seconds=0))
        assert first["pending"] and second["pending"] and first["job_id"] == second["job_id"]
        gate.set()
        job = poll(lambda: mcp(service, "get_verification_job", {"job_id": first["job_id"]}))
        assert job["result"]["budget"]["verify_attempts_used"] == 2
        assert calls == [1]


@pytest.mark.parametrize("claimed", [False, True], ids=["queued", "interrupted-runner"])
def test_recover_after_restart(tmp_path, monkeypatch, claimed):
    path = tmp_path / "jobs.db"
    with closing(ProofMeshDB(path)) as db:
        service, args = seed(db)
        monkeypatch.setattr(service, "resume_verification_jobs", lambda: None)
        with authenticated_as("prover", "alice"):
            accepted = service.submit_proof(**args, wait_seconds=0)
        if claimed:
            with db.transaction() as conn:
                conn.execute("""UPDATE public_verification_jobs SET status='RUNNING', runner='interrupted',
                              runner_expires_at=0 WHERE job_id=?""", (accepted["job_id"],))
    with closing(ProofMeshDB(path, recover_submissions=True)) as db:
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT state FROM submission_attempts").fetchone()[0] == "QUEUED"
        service = ProofMeshService(db, Verifier("mock"))
        with authenticated_as("prover", "bob"), pytest.raises(PermissionError):
            service.get_verification_job(accepted["job_id"])
        with authenticated_as("prover", "alice"):
            complete = poll(lambda: service.get_verification_job(accepted["job_id"]))
            assert complete["status"] == "DONE"
            assert service.submit_proof(**args, wait_seconds=0) == complete
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM submission_receipts").fetchone()[0] == 1


def test_background_result_cannot_cross_lease_epoch(tmp_path, monkeypatch):
    with closing(ProofMeshDB(tmp_path / "jobs.db")) as db:
        service, args = seed(db)
        verify = service.verifier.verify
        started = threading.Event()
        gate = threading.Event()

        def blocking(*args, **kwargs):
            started.set()
            assert gate.wait(4)
            return verify(*args, **kwargs)

        monkeypatch.setattr(service.verifier, "verify", blocking)
        accepted = service.submit_proof(**args, wait_seconds=0)
        try:
            assert started.wait(2)
            service.force_release_node("root")
            replacement = service.claim_node("root", "alice", model_id="gpt-6-sol")
        finally:
            gate.set()
        job = poll(lambda: service.get_verification_job(accepted["job_id"]))
        assert job["status"] == "FAILED"
        assert "active lease required" in job["result"]["errors"][0]
        with db.transaction(write=False) as conn:
            row = conn.execute("SELECT status,lease_epoch FROM nodes WHERE node_id='root'").fetchone()
            assert tuple(row) == ("LEASED", replacement["lease_epoch"])
            assert conn.execute("SELECT COUNT(*) FROM submission_receipts").fetchone()[0] == 0


@pytest.mark.parametrize(("diagnostic", "code", "retryable", "rss"), [
    ("unknown tactic", "COMPILE_ERROR", False, None),
    ("exit 137", "RESOURCE_LIMIT", True, 32.5),
    ("docker: no such image", "WORKER_ENV_FAULT", True, None),
    ("remote verification timed out", "TRANSPORT_TIMEOUT", True, 4.0),
])
def test_structured_errors(tmp_path, monkeypatch, diagnostic, code, retryable, rss):
    with closing(ProofMeshDB(tmp_path / "jobs.db")) as db:
        service, args = seed(db)
        result = VerifyResult.failure("mock", diagnostic)
        result.peak_rss_mb = rss
        result.resource_limits = {"timeout_seconds": 8}
        monkeypatch.setattr(service.verifier, "verify", lambda *args, **kwargs: result)
        accepted = service.submit_proof(**args, wait_seconds=0)
        job = poll(lambda: service.get_verification_job(accepted["job_id"]))
        assert job["status"] == "FAILED"
        assert {key: job["result"][key] for key in ("error_code", "retryable", "peak_rss_mb", "resource_limits")} == {
            "error_code": code, "retryable": retryable, "peak_rss_mb": rss, "resource_limits": {"timeout_seconds": 8}}


def test_async_remote_worker_completion(tmp_path):
    with closing(ProofMeshDB(tmp_path / "jobs.db")) as db:
        service, args = seed(db)
        verifier = service.verifier
        pool = RemoteVerifier(db, "mock", l1_timeout=4)
        pool.record_heartbeat("worker", trusted=True, backend="mock")
        service.verifier = pool
        accepted = service.submit_proof(**args, wait_seconds=0)
        with db.verification_changed:
            assert db.verification_changed.wait_for(lambda: pool.pool_status()["jobs"]["QUEUED"] == 1, 2)
        worker_job = pool.claim_job("worker", trusted=True, backend="mock")["job"]
        result = verifier.verify(worker_job["source"], worker_job["expected_signature"])
        pool.complete_job(worker_job["job_id"], "worker", worker_job["lease_epoch"], asdict(result), trusted=True)
        job = poll(lambda: service.get_verification_job(accepted["job_id"]))
        assert job["status"] == "DONE" and job["result"]["ok"]


def test_recover_after_committing_leaf_before_preflight(tmp_path, monkeypatch):
    path = tmp_path / "jobs.db"
    with closing(ProofMeshDB(path)) as db:
        service, args = seed(db, Verifier("mock", l2_image="fixture"))
        committed = threading.Event()
        monkeypatch.setattr(service, "_finish_job_preflight", lambda *args: committed.set())
        accepted = service.submit_proof(**args, wait_seconds=0)
        assert committed.wait(2)
        assert service.get_verification_job(accepted["job_id"])["pending"]
        with db.transaction() as conn:
            conn.execute("UPDATE public_verification_jobs SET runner_expires_at=0 WHERE job_id=?",
                         (accepted["job_id"],))
    with closing(ProofMeshDB(path, recover_submissions=True)) as db:
        verifier = Verifier("mock", l2_image="fixture")
        service = ProofMeshService(db, verifier)
        monkeypatch.setattr(verifier, "verify", lambda *a, **kw: pytest.fail("already committed L1 ran again"))
        monkeypatch.setattr(verifier, "preflight", lambda *a, **kw: VerifyResult(
            True, True, [], "", "", 0, None, "mock", False))
        result = poll(lambda: service.get_verification_job(accepted["job_id"]))
        assert result["status"] == "DONE"
        assert service.get_merged_proof("async")["status"] == "PREFLIGHT_PASSED"
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM submission_receipts").fetchone()[0] == 1
            assert list(map(tuple, conn.execute("SELECT tier,COUNT(*) FROM verifications GROUP BY tier"))) == [
                ("L1", 1), ("L2", 1)]
