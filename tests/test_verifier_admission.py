"""Check the three verifier permission boundaries and source-versioned delivery."""

import base64
import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from types import SimpleNamespace
from urllib.error import URLError

import pytest

from proofmesh import cli, goldbach, verifier as compiler, verifier_environment, worker as worker_module
from proofmesh.admission import AdmissionPolicy, PROBES, digest
from proofmesh.db import ProofMeshDB
from proofmesh.server import ProofMeshHTTPServer
from proofmesh.service import ProofMeshService, authenticated_as
from proofmesh.verifier import Verifier, VerifyResult
from proofmesh.verifier_pool import LeaseConflict, RemoteVerifier, matching_workers, verification_requester
from proofmesh.worker import CertificateSessionTooShort, VerifierWorker
from test_mcp_and_merger import http
from test_v02_ops import children, team_server
from test_v20a_multi_planner_dispatch import roster
from test_v20b_decoupled_verifier_pool import rejected


IMAGE = "example.invalid/proofmesh@sha256:" + "a" * 64
NEXT_IMAGE = "example.invalid/proofmesh@sha256:" + "b" * 64
BASELINE = dict(goldbach_commit="c" * 40, lean_toolchain="leanprover/lean4:v4.36.0", lake_manifest_sha256="d" * 64)
MODULE = "Conjectures.Demo.TeamCertificate"
SIGNATURE = "theorem admittedDraft : True"
SOURCE = SIGNATURE + " := by trivial\n"
SUCCESS = asdict(VerifyResult(True, True, [], "", "", 0, None, "lean", True))
CAPABLE_INVENTORY = {"toolchain": BASELINE["lean_toolchain"], "modules": ["Std"]}


def _policy(path, *, baseline=BASELINE, image=IMAGE, revoked=()):
    path.write_text(json.dumps(dict(baseline=baseline, images=[image], revoked_images=list(revoked),
                                    advanced_workers={"exporter": ["advance", "replacement"]})), encoding="utf-8")


@pytest.fixture
def pool(tmp_path):
    policy = tmp_path / "admission.json"
    _policy(policy)
    with closing(ProofMeshDB(tmp_path / "board.sqlite3")) as db:
        yield RemoteVerifier(db, "lean", l1_timeout=5, affinity_grace_seconds=0, admission_policy=policy)


def _json(base, route, token=None, data=None):
    return json.loads(http(base, route, data, token)[1])


def _register(base, token, worker_id, *, tier="shared", image=IMAGE):
    route = "/api/verifiers/"
    _json(base, route + "heartbeat", token, dict(worker_id=worker_id, backend="lean", worker_version="2.11.0",
                                                  capabilities=CAPABLE_INVENTORY))
    policy = _json(base, route + "admission", token)
    probes = dict.fromkeys(PROBES, True)
    if tier == "advanced":
        probes["kproof"] = True
    return _json(base, route + "admission", token, dict(worker_id=worker_id, tier=tier, baseline_id=policy["baseline_id"],
                                                       image=image, probes=probes))["session"]


def _draft(pool, source=SOURCE, allowed_imports=()):
    with verification_requester("alice"):
        return pool.verify(source, SIGNATURE, allow_sorry=True, allowed_imports=allowed_imports)


def test_shared_draft_admission_is_bound_to_member_instance_and_image(pool):
    keys, tokens = roster(alice="prover", bob="draft_verifier", another="draft_verifier")
    with team_server(ProofMeshService(pool.db, pool), tokens) as base, ThreadPoolExecutor(2) as clients:
        route = "/api/verifiers/"
        bob = keys["bob"]
        extension = "ResearchSupport.Fixture"
        source = f"import {extension}\n{SOURCE}"
        claim = dict(worker_id="bob-box", backend="lean", wait_seconds=0)
        _json(base, route + "heartbeat", bob, dict(worker_id=claim["worker_id"], backend="lean", worker_version="2.11.0",
                                                 capabilities={**CAPABLE_INVENTORY, "modules": [extension]}))
        policy = _json(base, route + "admission", bob)
        evidence = dict(worker_id=claim["worker_id"], tier="shared", image=IMAGE, baseline_id=policy["baseline_id"],
                        probes=dict.fromkeys(PROBES, True))
        rejected(403, http, base, route + "admission", dict(evidence, image=NEXT_IMAGE), bob)
        rejected(400, http, base, route + "admission", dict(evidence, probes={"mathlib": True}), bob)
        rejected(403, http, base, route + "admission", dict(evidence, tier="advanced"), bob)
        denied = _draft(pool, source, [extension])
        assert not denied.ok and denied.errors == [f"No online verifier supports required imports: {extension}"]
        session = _json(base, route + "admission", bob, evidence)["session"]

        draft = clients.submit(_draft, pool, source, [extension])
        strict = clients.submit(pool.verify, SOURCE, SIGNATURE)
        assert _json(base, route + "jobs/claim", bob, claim)["job"] is None
        rejected(403, http, base, route + "jobs/claim", dict(claim, session=""), bob)
        rejected(403, http, base, route + "jobs/claim", dict(claim, session=session), keys["another"])
        rejected(403, http, base, route + "jobs/claim", dict(claim, worker_id="other-box", session=session), bob)

        job = _json(base, route + "jobs/claim", bob, dict(claim, session=session, wait_seconds=1))["job"]
        assert job["source"] == source and job["preferred_member_id"] == "alice" and job["trust_tier"] == "DRAFT"
        assert job["required_imports"] == [extension]
        assert "worker_admission" not in job
        active = dict(worker_id=claim["worker_id"], lease_epoch=job["lease_epoch"], session=session)
        path = route + "jobs/" + job["job_id"]
        rejected(403, http, base, path + "/heartbeat", {k: v for k, v in active.items() if k != "session"}, bob)
        rejected(403, http, base, path + "/complete", dict(active, result=SUCCESS), keys["another"])
        assert _json(base, path + "/heartbeat", bob, active)["ok"]
        assert _json(base, path + "/complete", bob, dict(active, result=SUCCESS))["ok"]
        assert draft.result(timeout=2).ok
        assert _json(base, route + "jobs/claim", bob, dict(claim, session=session))["job"] is None
        pool.close()
        assert not strict.result(timeout=2).ok


def test_shared_grant_does_not_make_a_mock_worker_eligible_for_peer_drafts(pool):
    extension = "ResearchSupport.Fixture"
    capabilities = {**CAPABLE_INVENTORY, "modules": [extension]}
    heartbeat = dict(member_id="bob", trusted=False, capabilities=capabilities, worker_version="2.11.0")
    pool.record_heartbeat("bob-box", backend="lean", **heartbeat)
    policy = pool.policy()
    grant = pool.admit("bob", "bob-box", tier="shared", image=IMAGE, baseline_id=policy.baseline_id,
                       probes=dict.fromkeys(PROBES, True))

    def eligible(backend):
        with pool.db.transaction(write=False) as conn:
            workers = matching_workers(conn, backend=backend, kind="L1", required=json.dumps([extension]),
                                       requester="alice", now=time.time(), stale_seconds=90, policy=policy)
            return [worker["worker_id"] for worker in workers]

    assert eligible("lean") == ["bob-box"]
    pool.record_heartbeat("bob-box", backend="mock", **heartbeat)
    with pool.db.transaction(write=False) as conn:
        assert policy.has_current_grant(conn, "bob", "bob-box", time.time())
    assert eligible("mock") == []
    with pytest.raises(ValueError, match="admitted workers use the Lean backend"):
        pool.claim_job("bob-box", member_id="bob", trusted=False, backend="mock", session=grant["session"])


@pytest.mark.parametrize("revoked", [False, True])
def test_baseline_upgrade_can_finish_old_leases_unless_image_revoked(pool, revoked):
    pool.record_heartbeat("bob-box", member_id="bob", trusted=False, backend="lean", worker_version="2.11.0",
                          capabilities=CAPABLE_INVENTORY)

    def grant(worker, member, image):
        return pool.admit(member, worker, tier="shared", image=image, baseline_id=pool.policy().baseline_id,
                          probes=dict.fromkeys(PROBES, True))["session"]

    old = grant("bob-box", "bob", IMAGE)
    with ThreadPoolExecutor(1) as clients:
        pending = clients.submit(_draft, pool)
        job = pool.claim_job("bob-box", member_id="bob", trusted=False, backend="lean", wait_seconds=1, session=old)["job"]
        _policy(pool.admission_policy, image=NEXT_IMAGE, baseline={**BASELINE, "goldbach_commit": "e" * 40},
                revoked=[IMAGE.replace("example.invalid", "mirror.invalid")] if revoked else [])
        with pytest.raises(PermissionError):
            pool.claim_job("bob-box", member_id="bob", trusted=False, backend="lean", session=old)
        lease = (job["job_id"], "bob-box", job["lease_epoch"])
        ownership = dict(member_id="bob", trusted=False, session=old)
        if revoked:
            with pytest.raises(PermissionError):
                pool.heartbeat_job(*lease, **ownership)
            with pytest.raises(PermissionError):
                pool.complete_job(*lease, SUCCESS, **ownership)
            pool.close()
            assert not pending.result(timeout=2).ok
        else:
            assert pool.heartbeat_job(*lease, **ownership)["ok"]
            assert pool.complete_job(*lease, SUCCESS, **ownership)["ok"]
            assert pending.result(timeout=2).ok
            fresh = grant("bob-box", "bob", NEXT_IMAGE)
            pending = clients.submit(_draft, pool)
            new_job = pool.claim_job("bob-box", member_id="bob", trusted=False, backend="lean", wait_seconds=1,
                                     session=fresh)["job"]
            assert new_job["baseline_id"] != job["baseline_id"]
            assert pool.complete_job(new_job["job_id"], "bob-box", new_job["lease_epoch"], SUCCESS,
                                     member_id="bob", trusted=False, session=fresh)["ok"]
            assert pending.result(timeout=2).ok


@pytest.fixture
def docker_image(monkeypatch):
    monkeypatch.setattr(Verifier, "resolve_l1_sandbox", lambda self: "docker")
    monkeypatch.setattr(Verifier, "check_environment", lambda *args, **kwargs: ([], True, "4.36.0"))
    monkeypatch.setattr(worker_module, "local_image_id", lambda image: "sha256:" + "a" * 64)
    monkeypatch.setattr(worker_module, "image_inventory", lambda image: dict(CAPABLE_INVENTORY))
    return IMAGE


def test_worker_launcher_probes_before_claiming_peer_draft(pool, monkeypatch, docker_image):
    keys, tokens = roster(bob="draft_verifier")
    events = []

    def probe(verifier, baseline, *, advanced):
        events.append(("probe", verifier.l1_image, baseline, advanced))
        return dict.fromkeys(PROBES, True)

    def verify(verifier, source, signature, **kwargs):
        events.append(("compile", source, signature, kwargs["allow_sorry"]))
        return VerifyResult(**SUCCESS)

    monkeypatch.setattr(goldbach, "probe", probe)
    monkeypatch.setattr(Verifier, "verify", verify)
    with team_server(ProofMeshService(pool.db, pool), tokens) as base, ThreadPoolExecutor(1) as clients:
        worker = VerifierWorker(base, worker_id="bob-box", token=keys["bob"], backend="lean", l1_sandbox="docker",
                                l1_image=docker_image, admission="shared")
        result = clients.submit(_draft, pool)
        assert worker.run_once(wait_seconds=1)
        assert result.result(timeout=2).ok
        assert events == [("probe", IMAGE, BASELINE, False), ("compile", SOURCE, SIGNATURE, True)]


def test_admin_can_promote_and_revoke_one_running_auto_worker(pool, tmp_path, monkeypatch):
    keys, tokens = roster(bob="draft_verifier", lead="admin")
    monkeypatch.setattr(Verifier, "resolve_l1_sandbox", lambda self: "docker")
    probes = []

    def probe(verifier, baseline, *, advanced):
        probes.append(advanced)
        return dict.fromkeys((*PROBES, "kproof") if advanced else PROBES, True)

    monkeypatch.setattr(goldbach, "probe", probe)
    settings = tmp_path / "settings.json"
    with team_server(ProofMeshService(pool.db, pool), tokens, admin_settings_file=settings) as base:
        worker = VerifierWorker(base, worker_id="bob-box", token=keys["bob"], backend="lean",
                                l1_sandbox="docker", l1_image=IMAGE, admission="auto", selfcheck_interval=0)
        assert not worker.run_once(wait_seconds=0)
        route = "/api/admin/settings"
        pair = {"bob:bob-box": True}
        grant = dict(key="advanced_worker_overrides", member_id="bob", worker_id="bob-box", expected=False, value=True)
        rejected(403, http, base, route, grant, keys["bob"])
        assert _json(base, route, keys["lead"], grant)["value"] is True
        assert json.loads(settings.read_text())["advanced_worker_overrides"] == pair
        worker._check_policy_at = 0
        assert not worker.run_once(wait_seconds=0)
        advanced = worker._grant
        assert probes == [False, True]
        assert not pool.policy().describe("bob", "another-box")["advanced"]
        overview = _json(base, "/api/admin/overview", keys["lead"])
        assert overview["live"]["workers"][0]["advanced_admitted"]

        _json(base, route, keys["lead"], {**grant, "expected": True, "value": False})
        rejected(403, http, base, "/api/verifiers/certificates/claim",
                 {"worker_id": "bob-box", "session": advanced}, keys["bob"])
        worker._check_policy_at = 0
        assert not worker.run_once(wait_seconds=0)
        assert probes == [False, True, False]


def test_revoke_one_worker_with_many_saved_authorizations(pool, tmp_path):
    keys, tokens = roster(bob="draft_verifier", lead="admin")
    stored = {f"bob:retired-worker-{i:04}": False for i in range(240)}
    stored.update({"bob:first": True, "bob:second": True})
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"advanced_worker_overrides": stored}))
    route = "/api/admin/settings"
    with team_server(ProofMeshService(pool.db, pool), tokens, admin_settings_file=settings) as base:
        first, second = (_register(base, keys["bob"], worker, tier="advanced") for worker in ("first", "second"))
        claim = "/api/verifiers/certificates/claim"
        update = dict(key="advanced_worker_overrides", member_id="bob", worker_id="first", expected=True, value=False)
        bulk = dict(key=update["key"], expected=stored, value={**stored, "bob:first": False})
        assert len(json.dumps(bulk).encode()) > 4096
        rejected(400, http, base, route, bulk, keys["lead"])
        assert _json(base, route, keys["lead"], update)["value"] is False
        rejected(409, http, base, route, update, keys["lead"])
        rejected(403, http, base, claim, dict(worker_id="first", session=first), keys["bob"])
        assert _json(base, claim, keys["bob"], dict(worker_id="second", session=second))["job"] is None
        assert json.loads(settings.read_text())["advanced_worker_overrides"] == {**stored, "bob:first": False}


@pytest.mark.parametrize("outcome", ["recover", "interrupt", "denied"])
def test_invited_auto_worker_retries_host_connection_limit(pool, tmp_path, monkeypatch, docker_image, outcome):
    keys, tokens = roster(bob="draft_verifier")
    instance_file = tmp_path / "verifier.instance-id"
    token = keys["bob"] if outcome != "denied" else "wrong-token"
    monkeypatch.setenv("PROOFMESH_TOKEN", token)
    monkeypatch.delenv("PROOFMESH_VERIFIER_CONFIG", raising=False)
    monkeypatch.setattr(goldbach, "probe", lambda verifier, baseline, *, advanced: dict.fromkeys(PROBES, True))
    delays = []
    expected_backoff = [1, 2, 4, 8, 15, 15]

    with (ProofMeshHTTPServer(("127.0.0.1", 0), ProofMeshService(pool.db, pool), tokens=tokens,
                              max_connections=1) as server, ThreadPoolExecutor(1) as threads):
        threads.submit(server.serve_forever, poll_interval=0.02)
        slots_held = server.connections.limit
        for _ in range(slots_held):
            assert server.connections.acquire(blocking=False)

        def release_capacity():
            nonlocal slots_held
            while slots_held:
                server.connections.release()
                slots_held -= 1

        def sleep(delay):
            delays.append(delay)
            if outcome == "interrupt":
                raise KeyboardInterrupt
            if len(delays) == len(expected_backoff):
                release_capacity()

        monkeypatch.setattr(worker_module, "time", SimpleNamespace(monotonic=time.monotonic, sleep=sleep))
        argv = ["--url", f"http://127.0.0.1:{server.server_port}", "--admission", "auto",
                "--instance-file", str(instance_file), "--no-auto-discover", "--poll-wait", "0", "--once"]
        try:
            if outcome == "denied":
                release_capacity()
                with pytest.raises(SystemExit) as exc:
                    worker_module.main(argv)
                assert exc.value.code == 2 and not delays
            else:
                assert worker_module.main(argv) == (0 if outcome == "recover" else 130)
                assert delays == (expected_backoff if outcome == "recover" else [1])
            assert instance_file.exists() == (outcome == "recover")
            with pool.db.transaction(write=False) as conn:
                expected = 1 if outcome == "recover" else 0
                assert conn.execute("SELECT count(*) FROM verifier_workers").fetchone()[0] == expected
                assert conn.execute("SELECT count(*) FROM verifier_admissions").fetchone()[0] == expected
        finally:
            release_capacity()
            server.shutdown()


def test_invited_auto_worker_starts_after_connection_refusal(pool, tmp_path, monkeypatch, docker_image):
    keys, tokens = roster(bob="draft_verifier")
    request_json = cli.request_json
    delays = []
    failures = iter((ConnectionRefusedError(), TimeoutError()))

    def request(args, path):
        if (error := next(failures, None)) is not None:
            raise URLError(error)
        return request_json(args, path)

    monkeypatch.setattr(cli, "request_json", request)
    monkeypatch.setattr(worker_module, "time", SimpleNamespace(monotonic=time.monotonic, sleep=delays.append))
    monkeypatch.setattr(goldbach, "probe", lambda *args, **kwargs: dict.fromkeys(PROBES, True))
    monkeypatch.setenv("PROOFMESH_TOKEN", keys["bob"])
    monkeypatch.delenv("PROOFMESH_VERIFIER_CONFIG", raising=False)
    with team_server(ProofMeshService(pool.db, pool), tokens) as base:
        assert worker_module.main(["--url", base, "--admission", "auto", "--no-auto-discover",
                                   "--instance-file", str(tmp_path / "worker.id"), "--poll-wait", "0", "--once"]) == 0
    assert delays == [1, 2]
    with pool.db.transaction(write=False) as conn:
        assert conn.execute("SELECT count(*) FROM verifier_admissions").fetchone()[0] == 1


def test_once_auto_worker_exits_when_admission_policy_stays_invalid(pool, tmp_path, monkeypatch, capsys):
    keys, tokens = roster(bob="draft_verifier")
    pool.admission_policy.write_text("invalid policy", encoding="utf-8")
    instance_file = tmp_path / "worker.id"
    delays = []
    monkeypatch.setattr(worker_module, "time", SimpleNamespace(sleep=delays.append))
    monkeypatch.setenv("PROOFMESH_TOKEN", keys["bob"])
    monkeypatch.delenv("PROOFMESH_VERIFIER_CONFIG", raising=False)
    with team_server(ProofMeshService(pool.db, pool), tokens) as base:
        with pytest.raises(SystemExit) as exc:
            worker_module.main(["--url", base, "--admission", "auto", "--no-auto-discover",
                                "--instance-file", str(instance_file), "--once"])
    assert exc.value.code == 2
    assert delays == [1, 2, 4, 8, 15, 15]
    assert "Host admission still unavailable after 7 attempts (HTTP 503)" in capsys.readouterr().err
    assert not instance_file.exists()


@pytest.mark.parametrize("keeps_rotating", [False, True])
def test_once_auto_worker_retries_claim_after_approved_image_switch(
        pool, tmp_path, monkeypatch, docker_image, capsys, keeps_rotating):
    keys, tokens = roster(bob="draft_verifier")
    request = VerifierWorker._request
    checked_images, claim_images = [], []

    def rotate_before_admission(worker, path, payload=None, timeout=10):
        image = worker.verifier.l1_image
        if path.startswith("admission?worker_id="):
            if keeps_rotating or not checked_images:
                _policy(pool.admission_policy, image=NEXT_IMAGE if image == IMAGE else IMAGE)
            checked_images.append(image)
        elif path == "jobs/claim":
            claim_images.append(image)
        return request(worker, path, payload, timeout)

    monkeypatch.setattr(VerifierWorker, "_request", rotate_before_admission)
    monkeypatch.setattr(goldbach, "probe", lambda *args, **kwargs: dict.fromkeys(PROBES, True))
    monkeypatch.setattr(Verifier, "verify", lambda *args, **kwargs: VerifyResult(**SUCCESS))
    monkeypatch.setenv("PROOFMESH_TOKEN", keys["bob"])
    monkeypatch.delenv("PROOFMESH_VERIFIER_CONFIG", raising=False)
    monkeypatch.delenv("PROOFMESH_L1_IMAGE", raising=False)
    with team_server(ProofMeshService(pool.db, pool), tokens) as base, ThreadPoolExecutor(1) as clients:
        argv = ["--url", base, "--admission", "auto", "--no-auto-discover",
                "--instance-file", str(tmp_path / "worker.id"), "--once"]
        if keeps_rotating:
            with pytest.raises(SystemExit) as exc:
                worker_module.main(argv)
            assert exc.value.code == 2
            assert "Host kept changing the approved verifier image" in capsys.readouterr().err
            assert checked_images == [IMAGE, NEXT_IMAGE, IMAGE, NEXT_IMAGE]
            assert not claim_images
        else:
            pending = clients.submit(_draft, pool)
            with pool._cond:
                assert pool._cond.wait_for(lambda: pool.db.conn.execute(
                    "SELECT 1 FROM verification_jobs WHERE status='QUEUED'").fetchone(), timeout=2)
            assert worker_module.main(argv) == 0
            assert pending.result(timeout=2).ok
            assert checked_images == [IMAGE, NEXT_IMAGE]
            assert claim_images == [NEXT_IMAGE]


def test_auto_worker_drains_existing_verification_before_switching_approved_image(pool, monkeypatch, docker_image):
    from threading import Event

    keys, tokens = roster(bob="draft_verifier")
    started, release = Event(), Event()
    probes, compiles = [], []

    def probe(verifier, baseline, *, advanced):
        probes.append(verifier.l1_image)
        return dict.fromkeys(PROBES, True)

    def verify(verifier, source, signature, **kwargs):
        image = verifier.l1_image
        compiles.append(image)
        if image == IMAGE:
            started.set()
            assert release.wait(timeout=4)
            assert verifier.l1_image == image
        return VerifyResult(**SUCCESS)

    monkeypatch.setattr(goldbach, "probe", probe)
    monkeypatch.setattr(Verifier, "verify", verify)
    with team_server(ProofMeshService(pool.db, pool), tokens) as base, ThreadPoolExecutor(2) as clients:
        worker = VerifierWorker(base, worker_id="rotate-box", token=keys["bob"], backend="lean",
                                l1_sandbox="docker", l1_image=docker_image, admission="auto",
                                auto_select_image=True, max_concurrency=2)
        pending = clients.submit(_draft, pool)
        running = clients.submit(worker.run_once, 2)
        try:
            assert started.wait(timeout=3)
            _policy(pool.admission_policy, image=NEXT_IMAGE, baseline={**BASELINE, "goldbach_commit": "e" * 40})
            worker._check_policy_at = 0
            assert not worker.run_once()
            assert not worker.run_once()
            assert worker.verifier.l1_image == IMAGE and probes == [IMAGE]
        finally:
            release.set()
        assert running.result(timeout=2) and pending.result(timeout=2).ok
        assert worker.verifier.l1_image == NEXT_IMAGE
        pending = clients.submit(_draft, pool)
        assert worker.run_once(wait_seconds=2) and pending.result(timeout=2).ok
        assert compiles == probes == [IMAGE, NEXT_IMAGE]
        with pool.db.transaction(write=False) as conn:
            images = [row[0] for row in conn.execute("SELECT image FROM verifier_admissions")]
        assert images == [NEXT_IMAGE]


def test_auto_worker_keeps_explicitly_configured_image_when_policy_changes(pool, docker_image):
    keys, tokens = roster(bob="draft_verifier")
    with team_server(ProofMeshService(pool.db, pool), tokens) as base:
        worker = VerifierWorker(base, worker_id="pinned", token=keys["bob"], backend="lean",
                                l1_sandbox="docker", l1_image=docker_image, admission="auto")
        _policy(pool.admission_policy, image=NEXT_IMAGE)
        with pytest.raises(ValueError, match="configured verifier image"):
            worker.run_once()
        assert worker.verifier.l1_image == IMAGE


def test_auto_worker_keeps_independent_identity_and_authorization(pool, tmp_path, monkeypatch, docker_image):
    keys, tokens = roster(bob="draft_verifier", lead="admin")
    monkeypatch.setattr(worker_module.socket, "gethostname", lambda: "same-container-hostname")
    monkeypatch.setattr(goldbach, "probe", lambda verifier, baseline, *, advanced:
                        dict.fromkeys((*PROBES, "kproof") if advanced else PROBES, True))
    files = [tmp_path / name / "verifier.instance-id" for name in ("first", "second")]
    monkeypatch.setattr(worker_module, "DEFAULT_CONFIG_PATHS", [files[0].with_suffix(".json")])
    monkeypatch.delenv("PROOFMESH_VERIFIER_CONFIG", raising=False)
    monkeypatch.setenv("PROOFMESH_TOKEN", keys["bob"])
    with team_server(ProofMeshService(pool.db, pool), tokens) as base:
        options = ["--url", base, "--admission", "auto", "--no-auto-discover", "--poll-wait", "0", "--once"]
        assert worker_module.main(options) == 0
        assert worker_module.main([*options, "--instance-file", str(files[1])]) == 0
        first, second = ("bob-" + path.read_text().strip() for path in files)
        assert first != second and first.startswith("bob-same-contain-") and second.startswith("bob-same-contain-")
        overview = _json(base, "/api/admin/overview", keys["lead"])
        assert {w["worker_id"] for w in overview["live"]["workers"]} == {first, second}

        with worker_module.local_worker_id(files[0], "bob") as reserved:
            assert reserved == first
            with pytest.raises(ValueError, match="separate --instance-file"):
                with worker_module.local_worker_id(files[0], "bob"):
                    pytest.fail("Two running instances must not share a profile")
        monkeypatch.setattr(worker_module.socket, "gethostname", lambda: "new-container-name")
        assert worker_module.main(options) == 0
        overview = _json(base, "/api/admin/overview", keys["lead"])
        assert {w["worker_id"] for w in overview["live"]["workers"]} == {first, second}

        route = "/api/admin/settings"
        update = dict(key="advanced_worker_overrides", member_id="bob", expected=False, value=True)
        for worker in (first, second):
            _json(base, route, keys["lead"], dict(update, worker_id=worker))
        first_session, second_session = (_register(base, keys["bob"], worker, tier="advanced") for worker in (first, second))
        _json(base, route, keys["lead"], dict(update, worker_id=first, expected=True, value=False))
        claim = "/api/verifiers/certificates/claim"
        rejected(403, http, base, claim, dict(worker_id=first, session=first_session), keys["bob"])
        assert _json(base, claim, keys["bob"], dict(worker_id=second, session=second_session))["job"] is None

        ignored = tmp_path / "explicit-worker.instance-id"
        assert worker_module.main([*options, "--instance-file", str(ignored), "--worker-id", "explicit"]) == 0
        assert not ignored.exists()
        overview = _json(base, "/api/admin/overview", keys["lead"])
        assert {w["worker_id"] for w in overview["live"]["workers"]} == {first, second, "explicit"}


@pytest.fixture
def advanced_worker(monkeypatch, docker_image):
    monkeypatch.delenv("PROOFMESH_L2_TIMEOUT", raising=False)
    monkeypatch.setattr(goldbach, "probe", lambda *args, **kwargs: dict.fromkeys((*PROBES, "kproof"), True))
    return VerifierWorker("https://host.example", worker_id="advance", token="test-token", backend="lean",
                          l1_sandbox="docker", l1_image=docker_image, admission="advanced", selfcheck_interval=0)


def test_advanced_worker_refreshes_before_claiming_with_less_than_the_export_budget(advanced_worker, monkeypatch):
    clock = SimpleNamespace(now=0)
    monkeypatch.setattr(worker_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    policy = dict(images=[IMAGE], advanced=True, baseline=BASELINE, baseline_id="team", session_seconds=3600)
    monkeypatch.setattr(advanced_worker, "_request", lambda path: policy)
    issued = []
    claimed = []

    def post(path, payload, timeout=10):
        if path == "admission":
            session = f"session-{len(issued) + 1}"
            issued.append(session)
            return dict(session=session, server_time=clock.now, expires_at=clock.now + 3600)
        if path == "certificates/claim":
            claimed.append(payload["session"])
        return {"job": None}

    monkeypatch.setattr(advanced_worker, "_post", post)
    for now in (0, 2500, 2620, 5910):
        clock.now = now
        assert not advanced_worker.run_once()

    assert issued == ["session-1", "session-2", "session-3"]
    assert claimed == ["session-1", "session-1", "session-2", "session-3"]


@pytest.mark.parametrize("advertised_lifetime", [900, 3600])
def test_auto_renews_shared_when_advanced_window_is_too_short(advanced_worker, monkeypatch, advertised_lifetime):
    clock = SimpleNamespace(now=0)
    advanced_worker.admission = "auto"
    monkeypatch.setattr(worker_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    policy = dict(images=[IMAGE], advanced=False, baseline=BASELINE, baseline_id="team", session_seconds=900)
    monkeypatch.setattr(advanced_worker, "_request", lambda path: policy)
    probes, claims = [], []
    issued_lifetime = 900
    monkeypatch.setattr(goldbach, "probe", lambda verifier, baseline, *, advanced: probes.append(advanced) or {})

    def post(path, payload, timeout=10):
        if path == "admission":
            return dict(session=f"{payload['tier']}-{clock.now}", server_time=clock.now, expires_at=clock.now + issued_lifetime)
        if path in {"jobs/claim", "certificates/claim"}:
            claims.append((path, payload["session"]))
        return {"job": None}

    monkeypatch.setattr(advanced_worker, "_post", post)
    advanced_worker.run_once(wait_seconds=0)
    policy.update(advanced=True, session_seconds=advertised_lifetime)
    clock.now = 601
    advanced_worker.run_once(wait_seconds=0)
    clock.now = 603
    advanced_worker.run_once(wait_seconds=0)

    assert probes == ([False, False] if advertised_lifetime == 900 else [False, True, False])
    assert claims == [("jobs/claim", "shared-0"), ("jobs/claim", "shared-601"), ("jobs/claim", "shared-601")]
    clock.now = 620
    issued_lifetime = policy["session_seconds"] = 3600
    advanced_worker.run_once(wait_seconds=0)
    assert claims[-2:] == [("certificates/claim", "advanced-620"), ("jobs/claim", "advanced-620")]


@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("checklemma", 5), ValueError("invalid KProof")])
def test_auto_renews_shared_after_advanced_probe_failure(advanced_worker, monkeypatch, error):
    clock = SimpleNamespace(now=0)
    advanced_worker.admission = "auto"
    monkeypatch.setattr(worker_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    policy = dict(images=[IMAGE], advanced=False, baseline=BASELINE, baseline_id="team", session_seconds=1200)
    monkeypatch.setattr(advanced_worker, "_request", lambda path: policy)
    probes, claims = [], []
    advanced_fails = True

    def probe(verifier, baseline, *, advanced):
        probes.append(advanced)
        if advanced and advanced_fails:
            raise error
        return dict.fromkeys((*PROBES, "kproof") if advanced else PROBES, True)

    def post(path, payload, timeout=10):
        if path == "admission":
            return dict(session=f"{payload['tier']}-{clock.now}", server_time=clock.now, expires_at=clock.now + 1200)
        if path in {"jobs/claim", "certificates/claim"}:
            claims.append((path, payload["session"]))
        return {"job": None}

    monkeypatch.setattr(goldbach, "probe", probe)
    monkeypatch.setattr(advanced_worker, "_post", post)
    assert not advanced_worker.run_once(wait_seconds=0)
    policy["advanced"] = True
    for now in (880, 900, 920, 941):
        clock.now = now
        assert not advanced_worker.run_once(wait_seconds=0)

    assert probes == [False, True, False, True]
    assert claims[:2] == [("jobs/claim", "shared-0")] * 2
    assert claims[2:] == [("jobs/claim", "shared-900")] * 3
    advanced_fails = False
    clock.now = 1003
    assert not advanced_worker.run_once(wait_seconds=0)
    assert claims[-2:] == [("certificates/claim", "advanced-1003"), ("jobs/claim", "advanced-1003")]


@pytest.mark.parametrize("advertised_lifetime", [900, 3600])
def test_advanced_worker_rejects_sessions_too_short_for_export(advanced_worker, monkeypatch, advertised_lifetime):
    policy = dict(images=[IMAGE], advanced=True, baseline=BASELINE, baseline_id="team",
                  session_seconds=advertised_lifetime)
    monkeypatch.setattr(advanced_worker, "_request", lambda path: policy)
    posts = []

    def post(path, payload, timeout=10):
        posts.append(path)
        if path == "admission":
            return dict(session="short-session", server_time=0, expires_at=900)

    monkeypatch.setattr(advanced_worker, "_post", post)
    with pytest.raises(CertificateSessionTooShort, match=r"990s.*session_seconds.*--l2-timeout"):
        advanced_worker.run_once()
    assert posts == ([] if advertised_lifetime == 900 else ["heartbeat", "admission"])


@pytest.mark.parametrize("options", [[], ["--retry"], ["--out-dir", "private-proof"]])
def test_certificate_rejects_remote_http_before_opening_transport(monkeypatch, capsys, options):
    def open_transport(*args, **kwargs):
        pytest.fail("remote HTTP must be rejected before opening the transport")

    monkeypatch.setattr(cli, "build_opener", open_transport)
    assert cli.main(["certificate", "toy", "--url", "http://host.example", "--token", "test-token", *options]) == 1
    assert "certificate access requires an HTTPS Host or local loopback" in capsys.readouterr().err


def test_admitted_draft_failover_keeps_source_and_rejects_previous_lease(pool):
    sessions = {}
    for worker in ("first", "second"):
        pool.record_heartbeat(worker, member_id=worker, trusted=False, backend="lean", worker_version="2.11.0",
                              capabilities=CAPABLE_INVENTORY)
        sessions[worker] = pool.admit(worker, worker, tier="shared", image=IMAGE, baseline_id=pool.policy().baseline_id,
                                      probes=dict.fromkeys(PROBES, True))["session"]
    with ThreadPoolExecutor(1) as clients:
        result = clients.submit(_draft, pool)
        first = pool.claim_job("first", member_id="first", trusted=False, backend="lean", wait_seconds=1,
                               session=sessions["first"])["job"]
        with pool.db.transaction() as conn:
            conn.execute("UPDATE verification_jobs SET lease_expires_at=0 WHERE job_id=?", (first["job_id"],))
        second = pool.claim_job("second", member_id="second", trusted=False, backend="lean",
                                session=sessions["second"])["job"]
        assert (second["job_id"], second["source"], second["baseline_id"]) == (
            first["job_id"], first["source"], first["baseline_id"])
        assert second["lease_epoch"] == first["lease_epoch"] + 1
        with pytest.raises((LeaseConflict, PermissionError)):
            pool.complete_job(first["job_id"], "first", first["lease_epoch"], SUCCESS, member_id="first",
                              trusted=False, session=sessions["first"])
        pool.complete_job(second["job_id"], "second", second["lease_epoch"], SUCCESS, member_id="second",
                          trusted=False, session=sessions["second"])
        assert result.result(timeout=2).ok


@pytest.mark.parametrize(("code", "message", "expected"), [
    (1, b"Proof.lean:1:0: error: object file '/project/.lake/build/lib/lean/Main.olean' of module Main does not exist", "dependency missing"),
    (124, b"", "time budget"),
    (137, b"some compiler output", "OOM"),
])
def test_infrastructure_errors_are_separate_from_lean_proof_rejections(monkeypatch, code, message, expected):
    monkeypatch.setattr(Verifier, "resolve_l1_sandbox", lambda self: "none")

    def run(command, *, output, **kwargs):
        output.write(message)
        return code, None

    monkeypatch.setattr(compiler, "run_compiler", run)
    result = Verifier("lean").verify("import Main\n" + SOURCE, SIGNATURE, allow_sorry=True, allowed_imports={"Main"})
    assert not result.ok and result.guard_ok and not result.compiler_checked and expected in result.diagnostic


def test_baseline_probe_checks_actual_imports_and_advanced_roundtrip(monkeypatch):
    metadata = [{"RepoDigests": [IMAGE], "Config": {"Labels": {"org.opencontainers.image.revision": BASELINE["goldbach_commit"]}}}]
    monkeypatch.setattr(verifier_environment.subprocess, "run", lambda *args, **kwargs:
                        SimpleNamespace(returncode=0, stdout=json.dumps(metadata).encode()))
    identity_checks = []
    monkeypatch.setattr(verifier_environment, "run_container", lambda image, args, **kwargs: identity_checks.append((image, args[-2:])))
    sources = []

    def compile_source(source, sig, **kwargs):
        sources.append(tuple(line.removeprefix("import ") for line in source.splitlines() if line.startswith("import ")))
        return VerifyResult(**SUCCESS)

    roundtrips = []
    monkeypatch.setattr(goldbach, "certificate", lambda *args: roundtrips.append(args[2:]))
    worker = SimpleNamespace(l1_image=IMAGE, active_sandbox="docker", l1_memory_limit="8g", l1_cpus=2, verify=compile_source)
    assert goldbach.probe(worker, BASELINE, advanced=True) == dict.fromkeys([*PROBES, "kproof"], True)
    assert identity_checks == [(IMAGE, [BASELINE["lean_toolchain"], BASELINE["lake_manifest_sha256"]])]
    assert sources == [("Mathlib",), ("Main", "Statements"), (goldbach.COMMUNITY_PROBE,)]
    assert roundtrips == [("Conjectures.Demo.ProofMeshCertificateProbe", "True", ["Mathlib"])]


def test_certificate_claim_and_export_use_merged_version_pins(pool, tmp_path, monkeypatch, docker_image):
    name = "Conjectures.Demo.Pinned"
    static_ref = "Statements@" + "f" * 64
    toolchain = BASELINE["lean_toolchain"]
    old, new = (f"theorem {name} : True := by {proof}\n" for proof in ("trivial", "constructor"))
    ref = f"{name}@{digest(old.encode())}"
    with pool.db.transaction() as conn:
        conn.execute("INSERT INTO verifier_modules VALUES(?,?,?,?,?,?,?)",
                     (name, digest(old.encode()), old, toolchain, None, "[]", json.dumps({"Statements": "f" * 64})))
    service = ProofMeshService(pool.db, pool)
    service.create_task(MODULE, "True", imports=[name], task_id="pinned")
    source = f"import {name}\ntheorem {MODULE} : True := by exact {name}\n"
    with pool.db.transaction() as conn:
        conn.execute("INSERT INTO verifier_modules VALUES(?,?,?,?,?,?,?)",
                     (name, digest(new.encode()), new, toolchain, None, "[]", "[]"))
        conn.execute("UPDATE tasks SET merged_source=?,merge_version=1 WHERE task_id='pinned'", (source,))
        pool.certificates.schedule(conn, "pinned", 1, source)
    keys, tokens = roster(exporter="draft_verifier")
    inventory = {"modules": ["Statements"], "module_builds": [static_ref], "toolchain": toolchain}
    derived = "sha256:" + "b" * 64
    monkeypatch.setattr(worker_module, "local_image_id", lambda image: derived if image == derived else "sha256:" + "a" * 64)
    monkeypatch.setattr(worker_module, "image_inventory", lambda image: {"modules": ["Statements"], "module_builds": [static_ref], "toolchain": toolchain}
                        if image == derived else inventory)
    monkeypatch.setattr(goldbach, "probe", lambda *a, **kw: dict.fromkeys((*PROBES, "kproof"), True))

    def compile_overlay(self, source, output, relative, deps, *, image_id, l2):
        assert image_id == "sha256:" + "a" * 64 and not l2 and not deps
        assert (source / relative.with_suffix(".lean")).read_text() == old
        (output / relative.with_suffix(".olean")).write_bytes(b"pinned")

    def export(verifier, merged, module, statement, allowed_imports, *, overlays):
        path, = overlays
        assert (path / "Conjectures/Demo/Pinned.olean").read_bytes() == b"pinned"
        assert merged == source and verifier.l1_image == docker_image
        artifact = goldbach.KPROOF_MAGIC + b"fixture"
        return dict(source_sha256=digest(merged.encode()), kproof_sha256=digest(artifact),
                    kproof=base64.b64encode(artifact).decode(), dependencies=[])

    monkeypatch.setattr(Verifier, "compile_overlay", compile_overlay)
    monkeypatch.setattr(goldbach, "certificate", export)
    with team_server(service, tokens) as base:
        token = keys["exporter"]
        session = _register(base, token, "advance", tier="advanced")
        claim = lambda: pool.certificates.claim("advance", member_id="exporter", session=session)["job"]
        worker = VerifierWorker(base, token=token, worker_id="advance", backend="lean", admission="advanced",
                                l1_sandbox="docker", l1_image=docker_image, overlay_cache=tmp_path / "cache", selfcheck_interval=0)
        assert claim() is None
        worker.verifier._built_images[docker_image] = derived
        inventory["toolchain"] += "-other"
        worker._send_heartbeat()
        assert claim() is None
        inventory.update(toolchain=toolchain, modules=[], module_builds=[])
        worker._send_heartbeat()
        assert claim() is None
        inventory.update(modules=["Statements"], module_builds=[static_ref])
        worker._send_heartbeat()
        job = claim()
        assert job["overlay_modules"] == [ref] and job["required_imports"] == [static_ref]
        result = worker._certificate_result(job)["result"]
        pool.certificates.complete("pinned", 1, "advance", job["lease_epoch"], member_id="exporter", session=session, result=result)
        bundle = pool.certificates.fetch("pinned", "admin", None, download=True)
        manifest, = bundle["overlays"]
        assert bundle["lean"] == source and manifest["source"] == old
        assert manifest["module_name"] + "@" + manifest["version_sha256"] == ref
        assert manifest["toolchain"] == toolchain and manifest["dependencies"] == []


def test_multileaf_delivery_retries_and_never_attaches_a_stale_certificate(pool, tmp_path, monkeypatch):
    pool.result_cache_entries = 0  # This test exercises delivery retries, not content-cache hits.
    keys, tokens = roster(owner="planner", outsider="planner", exporter="draft_verifier", helper="draft_verifier",
                          prover="prover")
    service = ProofMeshService(pool.db, pool)
    with team_server(service, tokens) as base, ThreadPoolExecutor(1) as clients:
        export_session = _register(base, keys["exporter"], "advance", tier="advanced")
        replacement = _register(base, keys["exporter"], "replacement", tier="advanced")
        rejected(403, lambda: _register(base, keys["exporter"], "personal-box", tier="advanced"))
        shared_session = _register(base, keys["helper"], "shared")
        pool.record_heartbeat("trusted", trusted=True, backend="lean", worker_version="2.11.0",
                              capabilities=CAPABLE_INVENTORY)

        def run_check(operation, count=1):
            pending = clients.submit(operation)
            for _ in range(count):
                job = pool.claim_job("trusted", trusted=True, backend="lean", wait_seconds=2)["job"]
                assert job["trust_tier"] == "AUTHORITATIVE"
                pool.complete_job(job["job_id"], "trusted", job["lease_epoch"], SUCCESS, trusted=True)
            return pending.result(timeout=2)

        def create():
            with authenticated_as("planner", "owner"):
                service.create_task(MODULE, "True", task_id="toy", root_node_id="root",
                                    child_specs=children("left", "right"), glue_proof="by exact left")

        def submit(node):
            service.claim_node(node, "prover", model_id="gpt-5.4")
            assert run_check(lambda: service.submit_proof(node, "prover", "by trivial"))["ok"]

        run_check(create, count=3)
        submit("left")
        submit("right")
        service.replan_approval = "none"
        assert pool.l2_image is None
        approved = run_check(lambda: _json(base, "/api/tasks/toy/proposals", keys["prover"], dict(
            target_node_id="root", glue_proof="by exact left", keep_children=["left", "right"], rationale="keep both")))
        assert approved["proposal"]["status"] == "APPROVED"
        assert approved["task"]["status"] == "MERGED"
        delivery = "/api/tasks/toy/certificate"
        route = "/api/verifiers/certificates/"
        pending = _json(base, delivery, keys["owner"])
        assert (pending["task_status"], pending["status"]) == ("MERGED", "QUEUED")
        rejected(403, http, base, route + "claim", dict(worker_id="shared", session=shared_session), keys["helper"])
        rejected(403, http, base, delivery, None, keys["outsider"])
        rejected(403, http, base, delivery, None, keys["prover"])
        rejected(401, http, base, delivery, None, None)

        def take(worker, session):
            job = _json(base, route + "claim", keys["exporter"], dict(worker_id=worker, session=session))["job"]
            assert digest(job["source"].encode()) == job["source_sha256"] and job["module"] == MODULE
            return job, dict(worker_id=worker, session=session, lease_epoch=job["lease_epoch"],
                             merge_version=job["merge_version"])

        first, first_lease = take("advance", export_session)
        assert "Node_left.goal" in first["source"] and first["statement"] == "True"
        def reopen():
            with authenticated_as("planner", "owner"):
                service.replan_node("root")

        run_check(reopen)
        submit("root")
        rejected(409, http, base, route + "toy/complete", dict(first_lease, error="stale"), keys["exporter"])
        second, second_lease = take("advance", export_session)
        assert second["merge_version"] == first["merge_version"] + 1
        assert second["source_sha256"] != first["source_sha256"]
        with pool.db.transaction() as conn:
            conn.execute("UPDATE certificate_jobs SET lease_expires_at=0 WHERE task_id='toy'")
        third, third_lease = take("replacement", replacement)
        assert third["lease_epoch"] == second["lease_epoch"] + 1
        rejected(409, http, base, route + "toy/heartbeat", second_lease, keys["exporter"])
        assert _json(base, route + "toy/complete", keys["exporter"], dict(third_lease, error="fixture export failed"))["ok"]
        assert _json(base, delivery, keys["owner"])["status"] == "FAILED"
        assert _json(base, delivery + "/retry", keys["owner"], {})["status"] == "QUEUED"
        recovered, final_lease = take("replacement", replacement)
        assert recovered["source_sha256"] == second["source_sha256"]

        artifact = goldbach.KPROOF_MAGIC + b"fixture"
        result = dict(source_sha256=recovered["source_sha256"], kproof_sha256=digest(artifact),
                      kproof=base64.b64encode(artifact).decode(), dependencies=[])
        rejected(400, http, base, route + "toy/complete",
                 dict(final_lease, result={**result, "source_sha256": first["source_sha256"]}), keys["exporter"])
        assert _json(base, route + "toy/complete", keys["exporter"], dict(final_lease, result=result))["ok"]
        assert "kproof" not in _json(base, delivery, keys["owner"])
        output = tmp_path / "private"
        monkeypatch.setenv("PROOFMESH_TOKEN", keys["owner"])
        assert cli.main(["certificate", "toy", "--url", base, "--out-dir", str(output)]) == 0
        assert (output / "proof.kproof").read_bytes() == artifact
        assert (output / "proof.lean").read_bytes() == recovered["source"].encode()
        assert json.loads((output / "manifest.json").read_text())["source_sha256"] == second["source_sha256"]


@pytest.mark.skipif(os.name == "nt", reason="container certificate command uses POSIX shell")
def test_certificate_checks_frozen_statement_exports_dependencies_and_replays(tmp_path, monkeypatch):
    overlay = tmp_path / "selected"
    overlay.mkdir()
    (overlay / "Pinned.olean").touch()
    checker = tmp_path / ".lake/build/bin/checklemma"
    checker.parent.mkdir(parents=True)
    checker.write_text(
        '#!/bin/sh\nset -eu\ntest -f "${LEAN_PATH#*:}/Pinned.olean"\ncase "$1" in\n'
        ' --export-kproof) printf "KPRF\\001%s" "$2" > "$3";;\n'
        ' --check-kproof) test "$(cat "$3")" = True; test "$4" = check; '
        'test "$#" -eq 6; test -s "$5"; test -s "$6";;\n'
        f' *) test "$1" = {MODULE}; test "$(cat "$2")" = True; test "$3" = check; '
        f'test -f "${{LEAN_PATH%%:*}}/{MODULE.replace(".", "/")}.olean"; '
        f'echo "MODULES Main {MODULE}";;\nesac\n', encoding="utf-8")
    lean = tmp_path / "lean"
    lean.write_text('#!/bin/sh\nset -eu\ntest -f "$LEAN_PATH/Pinned.olean"\nwhile [ "$1" != "-o" ]; do shift; done\n'
                    'test -f "$3"; touch "$2"\n', encoding="utf-8")
    for executable in (checker, lean):
        executable.chmod(0o755)

    def sandbox(image, args, *, mounts, **kwargs):
        inputs, outputs = [host for host, _, _ in mounts]
        assert mounts[0][2] and not mounts[1][2]
        script = (args[4].replace("/proofmesh-in", str(inputs)).replace("/proofmesh-out", str(outputs))
                  .replace("/tmp/proofmesh-build", str(tmp_path / "compiled")))
        assert kwargs["overlays"] == [(overlay, "/tmp/proofmesh-overlay-0")]
        guest_args = [str(overlay) if arg == "/tmp/proofmesh-overlay-0" else arg for arg in args[5:]]
        subprocess.run(["sh", "-c", script, *guest_args], cwd=tmp_path,
                       env={**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "LEAN_PATH": ""}, check=True)

    monkeypatch.setattr(goldbach, "run_container", sandbox)
    verifier = SimpleNamespace(l1_image=IMAGE, l2_timeout=90, l1_memory_limit="8g", l1_cpus=2)
    source = f"import Main\n\ntheorem {MODULE} : True := by trivial\n"
    result = goldbach.certificate(verifier, source, MODULE, "True", ["Main"], overlays=[overlay])
    assert result["source_sha256"] == digest(source.encode())
    assert result["dependencies"] == [{"module": "Main", "sha256": digest(goldbach.KPROOF_MAGIC + b"Main")}]


def test_worker_can_open_session_while_reload_drains(pool):
    from threading import Event, Thread
    from proofmesh.server import ProofMeshHTTPServer
    from test_v23_invites_and_hot_tokens import request

    keys, tokens = roster(lead="admin", gpu="draft_verifier")
    entered, release = Event(), Event()
    svc = ProofMeshService(pool.db, pool)

    def hold(model_id):
        entered.set()
        assert release.wait(10)
        return {}

    svc.get_model_tiers = hold
    with ProofMeshHTTPServer(("127.0.0.1", 0), svc, tokens=tokens) as host:
        host.reload_configuration = lambda: None
        base = f"http://127.0.0.1:{host.server_port}"
        thread = Thread(target=host.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            with ThreadPoolExecutor(1) as clients:
                active = clients.submit(request, base, "/api/models/tiers", None, keys["lead"])
                try:
                    assert entered.wait(5)
                    assert request(base, "/api/admin/reload", {}, keys["lead"])[0] == 202
                    route = "/api/verifiers/admission"
                    assert request(base, route, token=keys["gpu"])[0] == 503
                    with pool.db.transaction() as conn:
                        conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,source,created_at)
                                        VALUES('pending','L1','lean','',?)""", (time.time(),))
                    assert request(base, route, token=keys["lead"])[0] == 403
                    assert _register(base, keys["gpu"], "gpu-box")
                finally:
                    release.set()
                assert active.result()[0] == 200
        finally:
            host.shutdown()
            thread.join()


def test_reload_retargets_queued_certificate_and_preserves_active_lease(tmp_path, monkeypatch):
    from proofmesh import server

    first, second = tmp_path / "first.json", tmp_path / "second.json"
    _policy(first)
    updated = {**BASELINE, "goldbach_commit": "e" * 40}
    _policy(second, baseline=updated)
    args_file = tmp_path / "host.args"

    def select(policy):
        args_file.write_text(f"--verifier-admission-policy\n{policy}\n" if policy else "")

    def exercise(host):
        host.service.create_task(MODULE, "True", task_id="toy", root_node_id="root")
        with host.service.db.transaction() as conn:
            conn.execute("UPDATE tasks SET merge_version=1, merged_source=? WHERE task_id='toy'", (SOURCE,))
            host.service.verifier.certificates.schedule(conn, "toy", 1, SOURCE)
        select(None)
        with pytest.raises(PermissionError, match="admission is disabled"):
            host.reload_configuration()
        select(second)
        host.reload_configuration()
        pool = host.service.verifier
        pool.record_heartbeat("advance", member_id="exporter", trusted=False, backend="lean", worker_version="2.11.0")
        session = pool.admit("exporter", "advance", tier="advanced", baseline_id=pool.policy().baseline_id,
                             image=IMAGE, probes=dict.fromkeys((*PROBES, "kproof"), True))["session"]
        job = pool.certificates.claim("advance", member_id="exporter", session=session)["job"]
        assert job["baseline"] == updated and job["source"] == SOURCE and job["merge_version"] == 1
        select(first)
        with pytest.raises(ValueError, match="previous baseline"):
            host.reload_configuration()
        assert host.service.verifier is pool
        with pool.db.transaction(write=False) as conn:
            row = conn.execute("SELECT status,lease_epoch,baseline_id FROM certificate_jobs WHERE task_id='toy'").fetchone()
            assert tuple(row) == ("CLAIMED", job["lease_epoch"], pool.policy().baseline_id)

    select(first)
    monkeypatch.setattr(server.ProofMeshHTTPServer, "serve_forever", exercise)
    server.main(["--port", "0", "--db", str(tmp_path / "board.db"), "--verifier-mode", "remote",
                 "--verifier-backend", "lean", "--host-args-file", str(args_file)])


def test_custom_policy_admits_worker_for_a_project_import(pool, monkeypatch):
    project = {**BASELINE, "project_revision": BASELINE["goldbach_commit"]}
    project.pop("goldbach_commit")
    config = dict(baseline=project, images=[IMAGE], probes={"project": ["PrivateMath"]})
    pool.admission_policy.write_text(json.dumps(config))
    keys, tokens = roster(alice="prover", bob="draft_verifier")
    events = []

    monkeypatch.setattr(Verifier, "resolve_l1_sandbox", lambda self: "docker")
    monkeypatch.setattr(verifier_environment, "verify_image_baseline",
                        lambda verifier, image, baseline: events.append((image, baseline)))
    monkeypatch.setattr(VerifierWorker, "_scan_image", lambda *_: (
        None, {"modules": ["PrivateMath"], "toolchain": project["lean_toolchain"]}))

    def verify(verifier, source, signature, **kwargs):
        assert tuple(kwargs["allowed_imports"]) == ("PrivateMath",)
        events.append(source)
        return VerifyResult(**SUCCESS)

    monkeypatch.setattr(Verifier, "verify", verify)
    with team_server(ProofMeshService(pool.db, pool), tokens) as base, ThreadPoolExecutor(1) as clients:
        route = "/api/verifiers/admission"
        policy = _json(base, route, keys["bob"])
        assert policy["probes"] == config["probes"]
        worker = VerifierWorker(base, worker_id="bob-box", token=keys["bob"], backend="lean",
                                l1_sandbox="docker", l1_image=IMAGE, admission="shared", selfcheck_interval=0)
        worker._heartbeat()
        evidence = dict(worker_id=worker.worker_id, tier="shared", image=IMAGE, baseline_id=policy["baseline_id"],
                        probes=dict.fromkeys(PROBES, True))
        rejected(400, http, base, route, evidence, keys["bob"])
        assert worker._claim_session()[1] == "shared"
        source = f"import PrivateMath\n{SOURCE}"
        job = clients.submit(_draft, pool, source, ["PrivateMath"])
        assert worker.run_once(wait_seconds=1)
        assert job.result(timeout=2).ok
        assert events == [(IMAGE, project), "import PrivateMath\ntheorem proofMeshAdmission : True := by trivial\n",
                          source]
        config["probes"] = {"renamed": ["PrivateMath"]}
        pool.admission_policy.write_text(json.dumps(config))
        assert pool.policy().baseline_id != policy["baseline_id"]
        rejected(403, http, base, "/api/verifiers/jobs/claim",
                 dict(worker_id=worker.worker_id, backend="lean", session=worker._grant), keys["bob"])


@pytest.mark.parametrize("probes", [{}, {"kproof": ["PrivateMath"]}, {"project": []},
                                   {"project": ["PrivateMath\nset_option autoImplicit true"]}])
def test_custom_policy_rejects_invalid_probes(tmp_path, probes):
    path = tmp_path / "policy.json"
    baseline = {key: BASELINE[key] for key in ("lean_toolchain", "lake_manifest_sha256")}
    path.write_text(json.dumps(dict(baseline=dict(baseline, project_revision="c" * 40), images=[IMAGE], probes=probes)))
    with pytest.raises(ValueError, match="probe"):
        AdmissionPolicy(path)
