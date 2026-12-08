"""Retries for existing lease-ending tools, including clients resuming after restart."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock
from contextlib import closing

import pytest

from proofmesh.db import ProofMeshDB
from proofmesh.rpc import dispatch
from proofmesh.service import ProofMeshService
from proofmesh.verifier import Verifier


REQUESTS = {
    "submit_proof": dict(proof_body="by trivial"),
    "submit_refinement": dict(child_specs=[dict(node_id="left", statement="True"),
                                           dict(node_id="right", statement="True")], glue_proof="by exact left"),
    "save_checkpoint": dict(partial_code="by trivial", note="resume here", release=True),
}


def create_and_claim(service):
    service.create_task("Conjectures.Demo.EvenSumBound", "True", task_id="toy", root_node_id="root")
    return service.claim_node("root", "peer", model_id="gpt-6-sol")["lease_epoch"]


def call(service, name, args):
    return dispatch(service, dict(jsonrpc="2.0", id=1, method="tools/call",
                                  params=dict(name=name, arguments=args)), member_id="peer", role="prover")["result"]


@pytest.mark.parametrize("name", REQUESTS)
def test_successful_replay_after_restart_and_payload_conflict(tmp_path, name, monkeypatch):
    path = tmp_path / "test.db"
    with closing(ProofMeshDB(path)) as db:
        service = ProofMeshService(db, Verifier("mock"))
        epoch = create_and_claim(service)
        args = dict(node_id="root", agent_id="peer", lease_epoch=epoch, submission_id="one", input_tokens=7,
                    **REQUESTS[name])
        first = call(service, name, args)
        assert not first["isError"] and json.loads(first["content"][0]["text"])["submission_id"] == "one"
        if name == "save_checkpoint":
            assert service.claim_node("root", "second", model_id="gpt-5.4")["draft_checkpoint"]["partial_code"]
    with closing(ProofMeshDB(path)) as db:
        service = ProofMeshService(db, Verifier("mock"))
        monkeypatch.setattr(service.verifier, "verify", lambda *a, **kw: pytest.fail("receipt replay compiled"))
        assert call(service, name, args) == first
        changed = call(service, name, dict(args, input_tokens=8))
        assert changed["isError"] and "SUBMISSION_CONFLICT" in changed["content"][0]["text"]
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM submission_receipts").fetchone()[0] == 1
            row = conn.execute("SELECT reported_input_tokens,verify_calls FROM contribution_sessions "
                               "WHERE node_id='root' AND lease_epoch=?", (epoch,)).fetchone()
            assert tuple(row) == (7, int(name != "save_checkpoint"))
            if name == "save_checkpoint":
                root = conn.execute("SELECT status,claimed_by FROM nodes WHERE node_id='root'").fetchone()
                assert tuple(root) == ("LEASED", "second")


@pytest.mark.parametrize("name", REQUESTS)
def test_incomplete_identity_and_delayed_request_fail_before_work(tmp_path, name, monkeypatch):
    with closing(ProofMeshDB(tmp_path / "test.db")) as db:
        service = ProofMeshService(db, Verifier("mock"))
        epoch = create_and_claim(service)
        service.force_release_node("root")
        assert service.claim_node("root", "peer", model_id="gpt-5.4")["lease_epoch"] == epoch + 1
        monkeypatch.setattr(service.verifier, "verify", lambda *a, **kw: pytest.fail("invalid request compiled"))
        args = dict(node_id="root", agent_id="peer", **REQUESTS[name])
        for fields, error in [(dict(lease_epoch=epoch + 1), "submission_id"), (dict(submission_id="one"), "lease_epoch"),
                              (dict(lease_epoch=epoch, submission_id="one"), "active lease")]:
            reply = call(service, name, dict(args, **fields))
            assert reply["isError"] and error in reply["content"][0]["text"]
        if name == "save_checkpoint":
            reply = call(service, name, dict(args, release=False, lease_epoch=epoch + 1, submission_id="one"))
            assert reply["isError"] and "release=True" in reply["content"][0]["text"]
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM submission_receipts").fetchone()[0] == 0
            state, = conn.execute("SELECT status,claimed_by,lease_epoch FROM nodes")
            assert tuple(state) == ("LEASED", "peer", epoch + 1)


@pytest.mark.parametrize("name", ["submit_proof", "submit_refinement"])
def test_lease_replaced_while_verifying_cannot_commit(tmp_path, name, monkeypatch):
    with closing(ProofMeshDB(tmp_path / "test.db")) as db:
        service = ProofMeshService(db, Verifier("mock"))
        epoch = create_and_claim(service)
        verify = service.verifier.verify

        def reassign(*args, **kwargs):
            service.force_release_node("root")
            service.claim_node("root", "peer", model_id="gpt-5.4")
            return verify(*args, **kwargs)

        monkeypatch.setattr(service.verifier, "verify", reassign)
        with pytest.raises(ValueError, match="active lease"):
            getattr(service, name)("root", "peer", lease_epoch=epoch, submission_id="one", **REQUESTS[name])
        with db.transaction(write=False) as conn:
            assert not conn.execute("SELECT 1 FROM submission_receipts").fetchone()
            root, = conn.execute("SELECT lease_epoch,status FROM nodes")
            assert tuple(root) == (epoch + 1, "LEASED")


@pytest.mark.parametrize("name", REQUESTS)
def test_concurrent_retries_commit_once(tmp_path, name, monkeypatch):
    with closing(ProofMeshDB(tmp_path / "test.db")) as db:
        service = ProofMeshService(db, Verifier("mock"))
        epoch = create_and_claim(service)
        barrier = threading.Barrier(2)
        verify = service.verifier.verify

        def verify_together(*args, **kwargs):
            barrier.wait(timeout=10)
            return verify(*args, **kwargs)

        verifier = Mock(side_effect=verify if name == "submit_proof" else verify_together)
        monkeypatch.setattr(service.verifier, "verify", verifier)

        def submit():
            if name in ("save_checkpoint", "submit_proof"):
                barrier.wait(timeout=10)
            return getattr(service, name)("root", "peer", lease_epoch=epoch, submission_id="same",
                                          tokens_used=9, **REQUESTS[name])

        with ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(submit) for _ in range(2)]
            first, second = [future.result() for future in futures]
        assert first == second and first["submission_id"] == "same"
        if name == "submit_proof":
            assert verifier.call_count == 1
        with db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM submission_receipts").fetchone()[0] == 1
            assert conn.execute("SELECT reported_total_tokens FROM contribution_sessions").fetchone()[0] == 9
