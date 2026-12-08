import json
import os
import subprocess
from pathlib import Path

import pytest

from proofmesh.module_registry import TrustedModuleRegistry, audit_and_publish, load_registry


def runner(monkeypatch, failure=None):
    from proofmesh import module_registry
    commands = []
    def run(command, **kwargs):
        commands.append(command)
        if command == ['lake', 'env']:
            return subprocess.CompletedProcess(command, 0, 'LEAN_PATH=.lake/build/lib/lean\n')
        stage = ('build' if '-o' in command else 'audit' if '--audit' in command else
                 'replay' if 'leanchecker' in command else 'signatures' if '--run' in command else 'print')
        if stage == 'build':
            Path(command[command.index('-o') + 1]).write_bytes(b'olean-' + str(len(commands)).encode())
        if stage == failure:
            return subprocess.CompletedProcess(command, 1, 'audit failure')
        if stage == 'audit':
            axioms = ['Custom.bad'] if failure == 'extra_axiom' else ['sorryAx'] if failure == 'sorry_axiom' else ['propext']
            stdout = json.dumps({'module': command[-1], 'declarations': [{'name': 'success', 'axioms': axioms}]})
        elif stage == 'signatures':
            module = 'Wrong.Module' if failure == 'ownership' else command[-1]
            name = 'unowned' if failure == 'declaration' else 'success'
            stdout = json.dumps({'revision': command[-2], 'modules': {module: [{'name': name, 'type': 'True'}]}})
            if failure == 'format':
                stdout = '{"invalid":true}'
        else:
            stdout = "'success' depends on axioms: [propext]" if stage == 'print' else ''
        return subprocess.CompletedProcess(command, 0, stdout)
    monkeypatch.setattr(module_registry, '_run', run)
    return commands


def admit(tmp_path, **kwargs):
    return audit_and_publish('Ext', project=tmp_path, baseline_id='base', registry=tmp_path/'trusted_modules.json',
                             artifact_dir=tmp_path/'artifacts', **kwargs)


def test_guard_failure_preserves_registry(tmp_path):
    (tmp_path/'Ext.lean').write_text('theorem nope : True := by sorry\n')
    registry = tmp_path/'trusted_modules.json'
    registry.write_text(json.dumps({'version': 1, 'modules': {}}))
    original = registry.read_bytes()
    with pytest.raises(ValueError, match='static guard'):
        admit(tmp_path)
    assert registry.read_bytes() == original


@pytest.mark.parametrize('failure', ['build', 'audit', 'print', 'extra_axiom', 'sorry_axiom', 'replay', 'signatures', 'ownership', 'declaration', 'format'])
def test_pipeline_failure_does_not_publish(tmp_path, monkeypatch, failure):
    (tmp_path/'Ext.lean').write_text('theorem success : True := by trivial\n')
    runner(monkeypatch)
    previous = admit(tmp_path)
    registry = tmp_path/'trusted_modules.json'
    original = registry.read_bytes()
    runner(monkeypatch, failure)
    with pytest.raises(ValueError):
        admit(tmp_path)
    assert registry.read_bytes() == original
    assert Path(previous['artifact_path']).is_file()


def test_restart_freeze_signature_and_same_artifact_pipeline(tmp_path, monkeypatch):
    (tmp_path/'Ext.lean').write_text('theorem success : True := by trivial\n')
    commands = runner(monkeypatch)
    admitted = admit(tmp_path, profile='heavy')
    registry = TrustedModuleRegistry(tmp_path/'trusted_modules.json')
    snapshot = registry.freeze(['Mathlib', 'Ext'])
    assert registry.requirements(['Ext'], snapshot) == ('base', 'heavy', ['Ext@'+admitted['build_sha256']])
    assert registry.signature_index(snapshot).modules['Ext'][0][0]['name'] == 'success'
    assert registry.validate(snapshot)
    assert Path(admitted['artifact_path']).stat().st_mode & 0o222 == 0
    paths = [next(arg for arg in c if arg.startswith('LEAN_PATH=')) for c in commands[1:]]
    assert len(set(paths)) == 1
    assert any(c[-2:] == ['leanchecker', 'Ext'] for c in commands)
    runner(monkeypatch)
    replacement = admit(tmp_path)
    assert replacement['artifact_path'] != admitted['artifact_path']
    assert registry.validate(snapshot)
    assert registry.requirements(['Ext'], snapshot)[1] == 'heavy'
    assert load_registry(tmp_path/'trusted_modules.json')['modules']['Ext']['profile'] == 'basic'


def test_missing_extension_fails_closed(tmp_path):
    registry = TrustedModuleRegistry()
    with pytest.raises(ValueError, match='trusted module unavailable'):
        registry.freeze(['Unknown.Module'])
    assert registry.requirements(['Mathlib'], registry.freeze(['Mathlib'])) == (None, 'basic', [])


def test_lean_host_enforces_audit_with_default_registry(tmp_path):
    from contextlib import closing

    from proofmesh.db import ProofMeshDB
    from proofmesh.server import build_service, host_parser

    parser = host_parser()
    db_path = tmp_path / "board.db"
    args = parser.parse_args(["--db", str(db_path), "--verifier-mode", "remote"])
    with closing(ProofMeshDB(db_path)) as db:
        service = build_service(args, db, parser, {})
        assert service.trusted_modules.path == tmp_path / "trusted_modules.json"
        with pytest.raises(ValueError, match="trusted module unavailable: Unregistered"):
            service.create_task("Conjectures.Demo.Audited", "True", allowed_imports=["Unregistered"])


def test_artifact_or_signature_loss_invalidates_frozen_version(tmp_path, monkeypatch):
    (tmp_path/'Ext.lean').write_text('theorem success : True := by trivial\n')
    runner(monkeypatch)
    admitted = admit(tmp_path)
    registry = TrustedModuleRegistry(tmp_path/'trusted_modules.json')
    snapshot = registry.freeze(['Ext'])
    path = Path(admitted['signature_index_path'])
    path.chmod(0o644)
    path.write_text('{}')
    with pytest.raises(ValueError, match='signature index unavailable'):
        registry.validate(snapshot)


def test_real_lean_audits_private_declarations_and_pins_dependency_closure(tmp_path, lean_project, monkeypatch):
    _, lake = lean_project
    monkeypatch.setenv("PATH", str(lake.parent) + os.pathsep + os.environ["PATH"])
    (tmp_path / "lakefile.toml").write_text('name = "audit_fixture"\n')
    (tmp_path / "Base.lean").write_text("private theorem secret : True := by trivial\ntheorem base : True := secret\n")
    (tmp_path / "Ext.lean").write_text("import Base\ntheorem success : True := base\n")
    registry_path = tmp_path / "trusted_modules.json"
    options = dict(project=tmp_path, baseline_id="base", registry=registry_path, artifact_dir=tmp_path / "artifacts")
    base = audit_and_publish("Base", **options)
    ext = audit_and_publish("Ext", **options)
    catalog = TrustedModuleRegistry(registry_path)
    snapshot = catalog.freeze(["Ext"])
    assert catalog.requirements(["Ext"], snapshot) == (
        "base", "basic", ["Base@" + base["build_sha256"], "Ext@" + ext["build_sha256"]])
    (tmp_path / "Base.lean").write_text("theorem base : 1 = 1 := by rfl\n")
    audit_and_publish("Base", **options)
    assert catalog.freeze(["Ext"]) == snapshot
    with pytest.raises(ValueError, match="conflicting trusted module versions"):
        catalog.freeze(["Ext", "Base"])


def test_frozen_task_requires_bound_online_worker_and_both_artifacts(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import closing
    from dataclasses import asdict

    from proofmesh.admission import fingerprint
    from proofmesh.db import ProofMeshDB
    from proofmesh.service import ProofMeshService
    from proofmesh.verifier import VerifyResult
    from proofmesh.verifier_pool import RemoteVerifier

    (tmp_path / "Ext.lean").write_text("theorem success : True := by trivial\n")
    runner(monkeypatch)
    baseline = dict(goldbach_commit="c" * 40, lean_toolchain="leanprover/lean4:v4.36.0",
                    lake_manifest_sha256="d" * 64)
    baseline_id = fingerprint(baseline)
    registry = tmp_path / "trusted_modules.json"
    entry = audit_and_publish("Ext", project=tmp_path, baseline_id=baseline_id, profile="basic",
                              registry=registry, artifact_dir=tmp_path / "artifacts")
    ref = "Ext@" + entry["build_sha256"]
    image = "example.invalid/lean@sha256:" + "a" * 64
    policy = tmp_path / "policy.json"
    configuration = dict(baseline=baseline, images=[image], image_profiles_version=1,
                         image_profiles={image: dict(profile="heavy", prewarmed_modules=[ref],
                                                     baseline_id=baseline_id)},
                         worker_bindings={"bound": dict(member_id="operator", image=image)})
    policy.write_text(json.dumps(configuration))
    caps = dict(toolchain=baseline["lean_toolchain"], modules=["Ext"], module_builds=[ref],
                modules_image=image, modules_baseline_id=baseline_id, trusted_module_profiles=True)
    task = dict(task_id="audited", root_node_id="root", module_name="Conjectures.Demo.Audited",
                frozen_statement="True", imports=["Ext"], priority=50)
    with closing(ProofMeshDB(tmp_path / "test.db")) as db:
        pool = RemoteVerifier(db, l1_timeout=5, admission_policy=policy)
        service = ProofMeshService(db, pool, trusted_module_registry=registry)

        def heartbeat(worker, inventory):
            pool.record_heartbeat(worker, member_id="operator", trusted=True, backend="lean",
                                  worker_version="2.12.0", capabilities=inventory)

        def claim(worker, wait=0):
            return pool.claim_job(worker, member_id="operator", trusted=True, backend="lean",
                                  wait_seconds=wait)["job"]

        heartbeat("unbound", caps)
        heartbeat("bound", dict(caps, module_builds=[]))
        with pytest.raises(ValueError, match="No compatible online"):
            service.create_task(**task)
        heartbeat("bound", caps)
        with ThreadPoolExecutor(1) as clients:
            pending = clients.submit(service.create_task, **task)
            job = claim("bound", 2)
            assert job["required_profile"] == "basic" and job["required_modules"] == [ref]
            assert job["trusted_image"] == image
            assert claim("unbound") is None
            verdict = asdict(VerifyResult(True, True, [], "", "", 0, None, "lean", True))
            pool.complete_job(job["job_id"], "bound", job["lease_epoch"], verdict, member_id="operator", trusted=True)
            assert pending.result()["solvability"]["ready"]

        assert service.get_dispatch_queue(model_id="gpt-5.4")["queue"]
        assert service.get_allowed_import_signatures("audited", "Ext")["signatures"]
        policy.write_text(json.dumps(dict(configuration, revoked_images=[image])))
        with pytest.raises(ValueError, match="No compatible online"):
            service.claim_node("root", "agent", model_id="gpt-5.4")
        policy.write_text(json.dumps(configuration))
        check_template = service._check_open_template

        def lose_coverage(node):
            checked = check_template(node)
            heartbeat("bound", dict(caps, module_builds=[]))
            return checked

        monkeypatch.setattr(service, "_check_open_template", lose_coverage)
        with pytest.raises(ValueError, match="No compatible online"):
            service.claim_node("root", "agent", model_id="gpt-5.4")
        heartbeat("bound", caps)
        Path(entry["signature_index_path"]).chmod(0o644)
        Path(entry["signature_index_path"]).write_text("{}")
        assert not service.get_dispatch_queue(model_id="gpt-5.4")["queue"]
        with pytest.raises(ValueError, match="signature index unavailable"):
            service.claim_node("root", "agent", model_id="gpt-5.4")
        assert db.conn.execute("SELECT lease_epoch FROM nodes").fetchone()[0] == 0
