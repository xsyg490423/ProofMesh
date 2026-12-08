"""Member-scoped verification, upgraded queues, and reuse of local verifier installations."""

import json
import os
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

import pytest

from suite_helpers import case_context, leased_mock_task

from proofmesh import cli, local_config, server
from proofmesh.db import ProofMeshDB
from proofmesh.service import ProofMeshService
from proofmesh.verifier import Verifier
from proofmesh.verifier_pool import RemoteVerifier
from proofmesh.worker import VerifierWorker
from test_mcp_and_merger import http, rpc
from test_v02_ops import team_server
from test_v03_planner_and_flex import call, success
from test_v20a_multi_planner_dispatch import task
from test_v20b_decoupled_verifier_pool import rejected


@pytest.fixture
def service(tmp_path):
    with closing(ProofMeshDB(tmp_path / "board.db")) as db:
        yield ProofMeshService(db, RemoteVerifier(db, "mock", affinity_grace_seconds=.8, l1_timeout=4))


def test_dual_role_http(service, tmp_path, capsys):
    path = tmp_path / "members.json"
    assert cli.main(["init-tokens", "--planner", "alice", "--provers", "bob", "--verifiers", "alice,bob,gpu1",
                     "--out", str(path)]) == 0
    tokens = json.loads(path.read_text())
    keys = {v["member_id"]: k for k, v in tokens.items()}
    assert len(tokens) == 3 and all(k.startswith("pm_") for k in tokens)
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    output = capsys.readouterr().out
    assert all(k not in output for k in tokens)
    for member, primary in (("alice", "planner"), ("bob", "prover")):
        assert tokens[keys[member]] == {"role": primary, "roles": [primary, "verifier"], "member_id": member}
        assert primary + "+verifier " + member in output
    assert tokens[keys["gpu1"]] == {"role": "verifier", "member_id": "gpu1"}
    del tokens[keys["bob"]]["role"]  # An explicit primary is optional.
    with team_server(service, tokens) as base, ThreadPoolExecutor(2) as clients:
        for member in ("alice", "bob"):
            token = keys[member]
            health = json.loads(http(base, "/api/health", token=token)[1])
            assert health["roles"] == tokens[token]["roles"] and health["role"] == health["roles"][0]
            tools = json.loads(http(base, "/mcp", rpc("tools/list"), token)[1])["result"]["tools"]
            assert ("create_task" in {t["name"] for t in tools}) == (member == "alice")
            worker = VerifierWorker(base, token=token, worker_id=member + "-local", backend="mock", only_own=True)
            worker._heartbeat()
        assert call(base, keys["bob"], "create_task", **task("blocked"))["error"]["code"] == -32003
        for path in ("/api/tasks", "/api/leaderboard", "/api/dispatch/queue"):
            rejected(403, http, base, path, None, keys["gpu1"])
        rejected(403, http, base, "/mcp", rpc("tools/list"), keys["gpu1"])

        local = VerifierWorker(base, token=keys["alice"], worker_id="alice-local", backend="mock", only_own=True)
        shared = VerifierWorker(base, token=keys["gpu1"], worker_id="shared-1", backend="mock")
        shared._heartbeat()
        create = clients.submit(success, base, keys["alice"], "create_task", **task("example"))
        assert shared.run_once(3) and create.result()["status"] == "ACTIVE"
        # The planner's own leased session uses the planner's draft worker.
        success(base, keys["alice"], "claim_node", node_id="exampleRoot", agent_id="alice:window", model_id="gpt-5.4")
        args = dict(node_id="exampleRoot", agent_id="alice:window", proof_body="by trivial")
        draft = clients.submit(success, base, keys["alice"], "verify_draft", **args)
        wait_queued(service.verifier)
        assert not shared.run_once() and local.run_once()
        assert draft.result()["ok"]
        workers = {w["worker_id"]: w for w in service.verifier.pool_status()["workers"]}
        assert workers["alice-local"]["jobs_completed"] == 1 and workers["shared-1"]["jobs_completed"] == 1
        assert workers["alice-local"]["capabilities"]["only_own"] and not workers["shared-1"]["capabilities"]["only_own"]

        proof = clients.submit(success, base, keys["alice"], "submit_proof", **args)
        wait_queued(service.verifier)
        assert not local.run_once()
        assert shared.run_once(3) and proof.result()["ok"]


def test_invalid_roles():
    for identity in [
        {"roles": ["prover", "planner"]}, {"roles": ["prover", "admin"]}, {"roles": ["admin", "planner"]},
        {"roles": []}, {"roles": ["other"]}, {"roles": "prover"}, {"roles": ["admin"], "role": "planner"},
    ]:
        with case_context(identity=identity), pytest.raises(ValueError):
            server.member_roles(identity)


def wait_queued(pool):
    with pool.db.verification_changed:
        assert pool.db.verification_changed.wait_for(lambda: pool.pool_status()["jobs"]["QUEUED"], timeout=2)


def finish(pool, job):
    result = Verifier("mock").verify(job["source"], job["expected_signature"])
    pool.complete_job(job["job_id"], job["worker_id"], job["lease_epoch"], asdict(result), trusted=True,
                      member_id=job["worker_member_id"])


def test_fallback(tmp_path):
    for mode in ["saturated", "stale", "wrong-kind", "wrong-backend", "hung", "disabled"]:
        with closing(ProofMeshDB(tmp_path / f"{mode}.db")) as db:
            pool = RemoteVerifier(db, "mock", affinity_grace_seconds=.8, l1_timeout=4)
            service = ProofMeshService(db, pool)
            if mode == "disabled":
                pool.affinity_grace_seconds = 0
            leased_mock_task(db, task("fallback"), "alice:editor")
            pool.record_heartbeat("alice-local", trusted=True, member_id="alice", backend="lean" if mode == "wrong-backend" else "mock",
                                  capabilities={"kinds": ["L2" if mode == "wrong-kind" else "L1"]})
            if mode == "saturated":
                with db.transaction() as conn:
                    now = time.time()
                    conn.execute("""INSERT INTO verification_jobs(job_id,kind,backend,status,source,created_at,worker_id,lease_expires_at)
                                 VALUES('busy','L1','mock','CLAIMED','',?,'alice-local',?)""", (now, now + 30))
            if mode == "stale":
                with pool.db.transaction() as conn:
                    conn.execute("UPDATE verifier_workers SET last_heartbeat_at=0")
            with ThreadPoolExecutor(2) as clients:
                # Long poll can already be asleep before the job arrives.
                shared = clients.submit(pool.claim_job, "shared-1", trusted=True, backend="mock", member_id="gpu1", wait_seconds=3)
                proof = clients.submit(service.verify_draft, "fallbackRoot", "alice:editor", "by trivial")
                job = shared.result(timeout=4)["job"]
                assert job["preferred_member_id"] == "alice"
                delay = job["affinity_until"] - job["created_at"]
                if mode == "hung":
                    assert delay == pytest.approx(.8, abs=.001)
                    assert job["affinity_until"] <= job["started_at"] < job["affinity_until"] + 1
                else:
                    assert delay == 0
                finish(pool, job)
                assert proof.result()["ok"]


def test_available_slot_and_own_priority(service):
    pool = service.verifier
    for member in ("alice", "bob"):
        leased_mock_task(service.db, task(member), member)
    pool.record_heartbeat("local", trusted=True, member_id="alice", backend="mock", capabilities={"kinds": ["L1"]})
    with ThreadPoolExecutor(3) as clients:
        bob = clients.submit(service.verify_draft, "bobRoot", "bob", "by trivial")
        wait_queued(pool)
        assert pool.claim_job("local", trusted=True, backend="mock", member_id="alice", only_own=True)["job"] is None
        alice = clients.submit(service.verify_draft, "aliceRoot", "alice", "by trivial")
        with pool.db.verification_changed:
            assert pool.db.verification_changed.wait_for(lambda: pool.pool_status()["jobs"]["QUEUED"] == 2, 2)
        own = pool.claim_job("local", trusted=True, backend="mock", member_id="alice")["job"]
        assert own["preferred_member_id"] == "alice"
        assert pool.pool_status()["workers"][0]["active_jobs"] == 1
        # Another draft arrives before the next heartbeat. The shared worker can take both jobs.
        more = clients.submit(service.verify_draft, "aliceRoot", "alice", "by trivial")
        with pool.db.verification_changed:
            assert pool.db.verification_changed.wait_for(lambda: pool.pool_status()["jobs"]["QUEUED"] == 2, 2)
        for expected in ("bob", "alice"):
            job = pool.claim_job("shared", trusted=True, backend="mock", member_id="gpu1", wait_seconds=2)["job"]
            assert job["preferred_member_id"] == expected and job["affinity_until"] == job["created_at"]
            finish(pool, job)
        finish(pool, own)
        assert all(f.result()["ok"] for f in (bob, alice, more))
        assert all(w["active_jobs"] == 0 for w in pool.pool_status()["workers"])
    for invalid in (1, None, "yes"):
        with pytest.raises(ValueError, match="boolean"):
            pool.claim_job("shared", trusted=True, backend="mock", only_own=invalid)
    with pytest.raises(ValueError, match="member-scoped"):
        pool.claim_job("shared", trusted=True, backend="mock", only_own=True)
    for invalid in (True, -1, float("inf"), float("nan")):
        with pytest.raises(ValueError, match="affinity"):
            RemoteVerifier(pool.db, affinity_grace_seconds=invalid)


def test_reclaim_releases_slot_and_affinity(service):
    pool = service.verifier
    leased_mock_task(service.db, task("retry"), "alice")
    pool.record_heartbeat("local", trusted=True, member_id="alice", backend="mock", capabilities={"kinds": ["L1"]})
    with ThreadPoolExecutor(1) as clients:
        proof = clients.submit(service.verify_draft, "retryRoot", "alice", "by trivial")
        old = pool.claim_job("local", trusted=True, backend="mock", member_id="alice", only_own=True, wait_seconds=2)["job"]
        assert pool.db.reclaim_expired_verification_jobs(now=old["lease_expires_at"]) == 1
        assert pool.pool_status()["workers"][0]["active_jobs"] == 0
        retry = pool.claim_job("shared", trusted=True, backend="mock")["job"]
        assert retry["job_id"] == old["job_id"] and retry["affinity_until"] is None
        finish(pool, retry)
        assert proof.result()["ok"]


@pytest.fixture
def layout(tmp_path, monkeypatch):
    home = tmp_path / "home"
    cwd = tmp_path / "workspace"
    project = home / "goldbach/lean"
    repo = project.parent
    toolkit = home / "goldbach-grh-circle-toolkit"
    lean_bin = home / ".elan/toolchains/leanprover--lean4---v4.36.0/bin"
    cache = project / ".lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean"
    lake_exe = lean_bin / ("lake.cmd" if sys.platform == "win32" else "lake")
    for path in (cwd / "lakefile.toml", project / "lakefile.toml", project / "lean-toolchain", cache,
                 repo / "tools/goldbach.py", repo / ".github/scripts/outside-guard.mjs",
                 toolkit / "scripts/check_guards.py", lake_exe, repo / ".git/goldbach-lease.json"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    (project / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
    if sys.platform == "win32":
        lake_exe.write_text("@echo Lean (version 4.36.0, fixture)\r\n")
    else:
        lake_exe.write_text("#!/bin/sh\necho 'Lean (version 4.36.0, fixture)'\n")
        lake_exe.chmod(0o700)
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(local_config, "DEFAULT_CONFIG_PATHS", [home / ".config/proofmesh/verifier.json"])
    for key in (*local_config.PATH_KEYS, "verifier_config", "l2_image"):
        monkeypatch.delenv("PROOFMESH_" + key.upper(), raising=False)
    monkeypatch.delenv("GOLDBACH_REPO", raising=False)
    return dict(lean_project=project, lean_bin=lean_bin, goldbach_repo=repo, toolkit_dir=toolkit, mathlib_cache=cache)


def test_discovery_and_sources(layout, monkeypatch, tmp_path, capsys):
    opened = []
    original = Path.open
    def track(path, *args, **kwargs):
        opened.append(path)
        return original(path, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", track)
        paths = local_config.discover_local_verifier_env()
    assert set(opened) <= {Path.cwd() / "lean-toolchain", layout["lean_project"] / "lean-toolchain"}
    assert paths == {**layout, "sources": dict.fromkeys(local_config.PATH_KEYS, "auto")}
    paths = local_config.discover_local_verifier_env(auto_discover=False)
    assert all(paths[k] is None for k in layout)
    env = local_config.build_lean_env(layout["lean_bin"], base_env={"PATH": "/test"})
    assert env["PATH"].split(os.pathsep)[0] == str(layout["lean_bin"])
    assert "/test" not in env["PATH"].split(os.pathsep) and local_config.CACHE_ENV.items() <= env.items()

    cfg = tmp_path / "settings.json"
    cfg.write_text(json.dumps({"project_dir": str(layout["lean_project"])}))
    monkeypatch.setenv("PROOFMESH_LEAN_PROJECT", str(tmp_path))
    def doctor(*args):
        result = cli.main(["doctor", "--json", *args])
        return result, json.loads(capsys.readouterr().out)["checks"]
    assert doctor()[1]["lean_project"]["source"] == "env"
    status, checks = doctor("--config", str(cfg))
    assert status == 0 and checks["lean_project"]["source"] == "config"
    status, checks = doctor("--config", str(cfg), "--lean-project", str(tmp_path))
    assert status == 1 and checks["lean_project"]["source"] == "cli"


def test_doctor_refuses_to_save_discovered_project_without_cache(layout, tmp_path, capsys):
    layout["mathlib_cache"].unlink()
    path = tmp_path / "verifier.json"
    assert cli.main(["doctor", "--write-config", str(path), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["checks"]["lean_project"]["source"] == "auto"
    assert not report["checks"]["mathlib_cache"]["ok"] and not report["ok"]
    assert not path.exists()


def test_doctor_refuses_to_save_missing_toolkit_from_env(layout, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROOFMESH_TOOLKIT_DIR", str(tmp_path / "missing"))
    path = tmp_path / "verifier.json"
    assert cli.main(["doctor"]) == 0
    capsys.readouterr()
    assert cli.main(["doctor", "--write-config", str(path)]) == 1
    assert "FAIL  toolkit_dir" in capsys.readouterr().out
    assert not path.exists()


@pytest.mark.skipif(os.name != "posix", reason="invite Worker command runs in a Linux shell")
@pytest.mark.parametrize("legacy_key", ["token", "token_env"])
@pytest.mark.parametrize("source", ["invite", "static"])
def test_worker_setup_isolates_team_credentials(legacy_key, source, service, layout, tmp_path, monkeypatch):
    from proofmesh.dashboard import WORKER_COMMAND

    old_token = secrets.token_urlsafe()
    docker_settings = {"l1_sandbox": "docker", "l1_image": "test-lean:fixture", "l1_memory_limit": "6g"}
    # Exercise startup with a Docker CLI and no bwrap. No compilation job or engine is needed.
    bin_dir = tmp_path / "commands"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text("#!/bin/sh\nexit 1\n")
    docker.chmod(0o700)
    (layout["lean_bin"] / "lake").chmod(0o600)
    for name, target in (("python3", sys.executable), ("sh", shutil.which("sh")), ("mktemp", shutil.which("mktemp"))):
        (bin_dir / name).symlink_to(target)
    monkeypatch.setenv("PROOFMESH_SAFE_PATH", str(bin_dir))
    for key in docker_settings:
        monkeypatch.delenv("PROOFMESH_" + key.upper(), raising=False)
    legacy = tmp_path / "previous-team.json"
    legacy_only_own = legacy_key == "token"
    legacy.write_text(json.dumps({"only_own": legacy_only_own, legacy_key: old_token if legacy_key == "token" else "OLD_TEAM_TOKEN",
                                  "lean_project": str(layout["lean_project"]), "worker_id": "previous-worker",
                                  "url": "https://old-team.example", "max_concurrency": 2, **docker_settings}))
    legacy.chmod(0o600)
    monkeypatch.setenv("PROOFMESH_VERIFIER_CONFIG", str(legacy))
    monkeypatch.setenv("OLD_TEAM_TOKEN", old_token)
    monkeypatch.setenv("PROOFMESH_TOKEN", old_token)
    monkeypatch.delenv("PROOFMESH_INVITE_TOKEN", raising=False)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1]))
    monkeypatch.setenv("PATH", str(bin_dir))
    static_tokens = {}
    if source == "invite":
        token_env = "PROOFMESH_INVITE_TOKEN"
        secret = service.redeem_invite(service.create_invite()["code"], "new-member", roles=["verifier"])["token"]
    else:
        token_env = "PROOFMESH_TOKEN"
        secret = secrets.token_urlsafe()
        static_tokens[secret] = {"role": "trusted_verifier", "member_id": "new-member"}
        monkeypatch.setenv("PROOFMESH_INVITE_TOKEN", old_token)
    monkeypatch.delenv(token_env, raising=False)
    with team_server(service, static_tokens or None, public_dashboard=False) as base:
        command = WORKER_COMMAND.replace("__HOST__", base).replace("__TOKEN_ENV__", token_env)
        scope = " --only-own" if source == "invite" else ""
        script = command + scope + " --backend lean --once"
        missing = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=20)
        assert missing.returncode != 0 and token_env in missing.stderr
        assert not service.verifier.pool_status()["workers"]
        monkeypatch.setenv(token_env, secret)
        result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=20)
        assert not any(token in result.stdout + result.stderr for token in (old_token, secret))
        assert result.returncode == 0
        status, body = http(base, "/api/health", token=secret)
        expected_role = "draft_verifier" if source == "invite" else "trusted_verifier"
        assert status == 200 and json.loads(body)["roles"] == [expected_role]
        rejected(403, http, base, "/mcp", rpc("tools/list"), secret)
        status, body = http(base, "/api/verifiers", token=secret)
        assert status == 200
        [worker] = json.loads(body)["workers"]
        assert worker["member_id"] == "new-member" and worker["worker_id"] != "previous-worker"
        assert worker["capabilities"]["only_own"] is (source == "invite" or legacy_only_own)
        assert worker["max_concurrency"] == 2
        [generated] = tmp_path.glob("*/verifier.json")
        assert json.loads(generated.read_text()) == {
            "token_env": "PROOFMESH_TOKEN", "only_own": legacy_only_own, **docker_settings,
            "lean_project": str(layout["lean_project"]), "max_concurrency": 2}
        assert stat.S_IMODE(generated.stat().st_mode) == 0o600
        if source == "static":
            if legacy_only_own:
                # The same trusted credential can opt into sharing with an explicit CLI override.
                shared = command + " --no-only-own --worker-id explicitly-shared --backend lean --once"
                subprocess.run(["sh", "-c", shared], capture_output=True, check=True, timeout=20)
            with service.db.transaction() as conn:
                conn.executemany("""INSERT INTO verification_jobs(job_id,kind,backend,source,trust_tier,preferred_member_id,created_at)
                                    VALUES(?,'L1','lean','',?,?,0)""",
                                 [("foreign-draft", "DRAFT", "other-member"), ("formal", "AUTHORITATIVE", None)])
                instances = dict(conn.execute("SELECT worker_id,instance_id FROM verifier_worker_instances"))

            def claim(worker_id):
                status, body = http(base, "/api/verifiers/jobs/claim",
                                    {"worker_id": worker_id, "backend": "lean", "kinds": ["L1"],
                                     "instance_id": instances[worker_id]}, secret)
                assert status == 200
                return json.loads(body)["job"]

            sharing_worker = "explicitly-shared" if legacy_only_own else worker["worker_id"]
            assert claim(sharing_worker) is None
            for candidate in service.verifier.pool_status()["workers"]:
                assert candidate["health_status"] == "SELFCHECK_FAILED"
                # Simulate a repaired image so the remaining assertions exercise member scope.
                probe = dict(ok=True, execution_class=None, duration_ms=12, lean_version="4.36.0",
                             image_id="sha256:" + "a" * 64)
                identity = dict(backend="lean", member_id="new-member", trusted=True,
                                worker_version=candidate["worker_version"])
                caps = {**candidate["capabilities"], "toolchain": "leanprover/lean4:v4.36.0",
                        "l1_image_id": probe["image_id"], "selfcheck_sandbox": "docker",
                        "selfcheck_instance": instances[candidate["worker_id"]],
                        "modules": ["Fixture.Support"], "selfcheck": {"interval_seconds": 1800, "result": None}}
                challenge = service.verifier.record_heartbeat(candidate["worker_id"], capabilities=caps,
                                                               **identity)["selfcheck_challenge"]
                caps["selfcheck"]["result"] = {"id": challenge["id"], "checks": {"L1": probe}}
                assert service.verifier.record_heartbeat(candidate["worker_id"], capabilities=caps,
                                                         **identity)["selfcheck_accepted"] == challenge["id"]
            if legacy_only_own:
                assert claim(worker["worker_id"]) is None
            assert claim(sharing_worker)["job_id"] == "foreign-draft"


@pytest.mark.skipif(os.name != "posix", reason="invite Worker command runs in a Linux shell")
@pytest.mark.parametrize("explicit_permission", [None, True])
def test_worker_setup_requires_explicit_private_sandbox_override(explicit_permission, service, layout, tmp_path, monkeypatch):
    from proofmesh.dashboard import WORKER_COMMAND

    settings = {"l1_sandbox": "none"}
    if explicit_permission is not None:
        settings["unsafe_host_l1"] = explicit_permission
    legacy = tmp_path / "local.json"
    legacy.write_text(json.dumps(settings))
    legacy.chmod(0o600)
    monkeypatch.setenv("PROOFMESH_VERIFIER_CONFIG", str(legacy))
    monkeypatch.setenv("PROOFMESH_UNSAFE_HOST_L1", "1")
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1]))
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    secret = secrets.token_urlsafe()
    monkeypatch.setenv("PROOFMESH_TOKEN", secret)
    with team_server(service, {secret: {"role": "verifier", "member_id": "test-member"}}) as base:
        script = WORKER_COMMAND.replace("__HOST__", base).replace("__TOKEN_ENV__", "PROOFMESH_TOKEN")
        result = subprocess.run(["sh", "-c", script + " --backend lean --once"], capture_output=True, text=True, timeout=20)
        assert secret not in result.stdout + result.stderr
        if explicit_permission:
            assert result.returncode == 0
            assert len(service.verifier.pool_status()["workers"]) == 1
        else:
            assert result.returncode and "unsandboxed L1 requires" in result.stderr
            assert not service.verifier.pool_status()["workers"]


def test_doctor_config_and_worker_roundtrip(service, layout, tmp_path, capsys, monkeypatch):
    path = tmp_path / "nested/verifier.json"
    secret = "pm_" + secrets.token_urlsafe()
    monkeypatch.setenv("PROOFMESH_TOKEN", secret)
    assert cli.main(["doctor", "--write-config", str(path)]) == 0
    output = capsys.readouterr().out
    assert "[auto]" in output and secret not in output
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert secret not in path.read_text()
    config = json.loads(path.read_text())
    assert config == {"token_env": "PROOFMESH_TOKEN", **{k: str(layout[k]) for k in local_config.PATH_KEYS}}
    with team_server(service, {secret: {"roles": ["verifier"], "member_id": "alice"}}) as base:
        config.update(url=base, worker_id="alice-local", backend="mock", only_own=True, max_concurrency=2)
        path.write_text(json.dumps(config))
        assert cli.main(["verifier-worker", "--config", str(path), "--once"]) == 0
        [worker] = service.verifier.pool_status()["workers"]
        assert (worker["worker_id"], worker["member_id"], worker["max_concurrency"]) == ("alice-local", "alice", 2)
        assert worker["capabilities"]["only_own"]
    def inspect(host):
        verifier = host.service.verifier
        assert verifier.project_dir == layout["lean_project"] and verifier.lean_bin == layout["lean_bin"]
        assert verifier.goldbach_repo == layout["goldbach_repo"] and verifier.toolkit_dir == layout["toolkit_dir"]
        assert verifier.backend == "mock" and verifier.l1_timeout == 7 and verifier.l2_timeout == 11
    monkeypatch.setattr(server.ProofMeshHTTPServer, "serve_forever", inspect)
    config.update(l1_timeout=3, l2_timeout=11)
    path.write_text(json.dumps(config))
    cli.main(["serve", "--db", str(tmp_path / "local.db"), "--port", "0", "--config", str(path), "--l1-timeout", "7"])


def test_config_resolution_and_validation(layout, tmp_path, monkeypatch):
    assert local_config.load_verifier_config() == {}
    first = Path("proofmesh-verifier.json")
    [second] = local_config.DEFAULT_CONFIG_PATHS
    second.parent.mkdir(parents=True)
    second.write_text('{"worker_id":"second"}')
    assert local_config.load_verifier_config()["worker_id"] == "second"
    first.write_text('{"worker_id":"first"}')
    assert local_config.load_verifier_config()["worker_id"] == "second"
    monkeypatch.setenv("PROOFMESH_VERIFIER_CONFIG", str(tmp_path / "absent"))
    with pytest.raises(ValueError):
        local_config.load_verifier_config()
    assert local_config.load_verifier_config(first)["worker_id"] == "first"
    secret = "pm_" + secrets.token_urlsafe()
    first.write_text(json.dumps({"token": secret}))
    if sys.platform != "win32":
        first.chmod(0o644)
        with pytest.raises(ValueError, match="private"):
            local_config.load_verifier_config(first)
        first.chmod(0o600)
    assert local_config.load_verifier_config(first)["token"] == secret
    for raw in ("oops", "[]", '{"unknown":true}', '{"only_own":1}', '{"poll_wait":90}'):
        first.write_text(raw)
        with pytest.raises(ValueError):
            local_config.load_verifier_config(first)

    cfg_path = tmp_path / "verifier.json"
    cfg_path.write_text(
        '{"backend":"lean","l1_sandbox":"docker","l1_image":"pinned:l1","l1_memory_limit":"6g","unsafe_host_l1":false}\n',
        encoding="utf-8",
    )
    if os.name != "nt":
        cfg_path.chmod(0o600)
    loaded = local_config.load_verifier_config(cfg_path, auto_discover=False)
    assert loaded["l1_sandbox"] == "docker"
    assert loaded["l1_image"] == "pinned:l1"
    assert loaded["l1_memory_limit"] == "6g"
    assert loaded["unsafe_host_l1"] is False

    for bad_json, match in (
        ('{"l1_sandbox":"invalid"}', "l1_sandbox"),
        ('{"l1_memory_limit":"0g"}', "l1_memory_limit"),
        ('{"unsafe_host_l1":"yes"}', "unsafe_host_l1"),
    ):
        cfg_path.write_text(bad_json, encoding="utf-8")
        with pytest.raises(ValueError, match=match):
            local_config.load_verifier_config(cfg_path, auto_discover=False)


def test_config_permissions_cover_unsafe_host_l1_and_parent_ownership(tmp_path, monkeypatch):
    home = tmp_path / "home"
    config = home / ".config/proofmesh/verifier.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"unsafe_host_l1": True}))
    monkeypatch.setenv("HOME", str(home))
    if os.name != "posix":
        # Windows carries no POSIX permission bits, so the loader must not reject the file.
        assert local_config.load_verifier_config(config, auto_discover=False)["unsafe_host_l1"] is True
        return
    config.chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        local_config.load_verifier_config(config, auto_discover=False)
    config.chmod(0o600)
    assert local_config.load_verifier_config(config, auto_discover=False)["unsafe_host_l1"] is True
    # A group-writable ~/.config lets an attacker replace the whole proofmesh directory.
    (home / ".config").chmod(0o770)
    with pytest.raises(ValueError, match="group/other writable"):
        local_config.load_verifier_config(config, auto_discover=False)
    (home / ".config").chmod(0o755)
    monkeypatch.setattr(local_config.os, "getuid", lambda: config.stat().st_uid + 1)
    with pytest.raises(ValueError, match="owned by the current user"):
        local_config.load_verifier_config(config, auto_discover=False)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits only")
def test_config_permissions_check_the_symlink_directory_too(tmp_path, monkeypatch):
    """A symlinked config must be checked at the link's own directory as well: that directory
    decides which target the service loads next time."""
    home = tmp_path / "home"
    target_dir = home / ".config/proofmesh"
    target_dir.mkdir(parents=True)
    target = target_dir / "verifier.json"
    target.write_text(json.dumps({"unsafe_host_l1": True}))
    target.chmod(0o600)
    link_dir = tmp_path / "links"
    link_dir.mkdir()
    link = link_dir / "verifier.json"
    link.symlink_to(target)
    for directory in (home, home / ".config", target_dir, link_dir):
        directory.chmod(0o755)
    monkeypatch.setenv("HOME", str(home))
    # Both directories private: the symlinked config still loads, so the check cannot simply
    # reject every symlink.
    assert local_config.load_verifier_config(link, auto_discover=False)["unsafe_host_l1"] is True
    # The link's directory becomes group-writable, so another user can swap the link itself.
    link_dir.chmod(0o770)
    with pytest.raises(ValueError, match="group/other writable"):
        local_config.load_verifier_config(link, auto_discover=False)


def test_upgrade_persisted_workers_and_queue(tmp_path):
    path = tmp_path / "v20.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("""CREATE TABLE verifier_workers (worker_id TEXT PRIMARY KEY, member_id TEXT, backend TEXT NOT NULL,
            max_concurrency INTEGER DEFAULT 1, active_jobs INTEGER DEFAULT 0, capabilities TEXT DEFAULT '{}',
            last_heartbeat_at REAL, jobs_completed INTEGER DEFAULT 0, jobs_failed INTEGER DEFAULT 0,
            total_compile_ms INTEGER DEFAULT 0)""")
        conn.execute("INSERT INTO verifier_workers(worker_id,backend,last_heartbeat_at) VALUES('original','mock',0)")
        conn.execute("""CREATE TABLE verification_jobs(job_id TEXT PRIMARY KEY, status TEXT, backend TEXT,
            kind TEXT, created_at REAL, lease_expires_at REAL, worker_id TEXT, worker_member_id TEXT, started_at REAL,
            lease_epoch INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0, max_attempts INTEGER DEFAULT 3,
            allowed_imports TEXT DEFAULT '[]', allow_sorry INTEGER DEFAULT 0)""")
        conn.execute("INSERT INTO verification_jobs(job_id,status,backend,kind,created_at) VALUES('old','QUEUED','mock','L1',0)")
        conn.commit()
    for _ in range(2):
        with closing(ProofMeshDB(path)) as db:
            entry, = RemoteVerifier(db).pool_status()["workers"]
            assert entry["worker_id"] == "original" and entry["worker_version"] == "unknown"
            assert not entry["update_available"]
            assert tuple(db.conn.execute("SELECT preferred_member_id,affinity_until FROM verification_jobs").fetchone()) == (None, None)
    with closing(ProofMeshDB(path)) as db:
        job = RemoteVerifier(db, "mock").claim_job("shared", trusted=True, backend="mock")["job"]
        assert job["job_id"] == "old"
