"""Operator controlled admission of audited Lean modules.

The registry is deliberately a small, append-by-replacement JSON document.  A
module is visible to routing only after the build, kernel replay and signature
export have all succeeded.  Callers should use :func:`audit_and_publish` from
an operator process; member facing code only reads :func:`load_registry`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import uuid
from importlib.resources import files
from pathlib import Path

from .capacity import CompileLock
from .guard import check_lean_source
from .signatures import MODULE_NAME, SignatureIndex, extension_module
from .verifier_modules import module_build_digest

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
REGISTRY_VERSION = 1


class TrustedModuleRegistry:
    """Read immutable audited versions, including versions frozen by old tasks."""

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else None
        load_registry(self.path)

    def freeze(self, imports, *, catalog=None):
        catalog = load_registry(self.path) if catalog is None else catalog
        modules = {}

        def visit(name, frozen=None):
            if not extension_module(name):
                return
            entry = (catalog["modules"] if frozen is None else frozen).get(name)
            if entry is None:
                raise ValueError("trusted module unavailable: " + name)
            if frozen is None:
                frozen = entry.get("closure", {})
                entry = _version_entry(entry)
            if name in modules:
                if modules[name] != entry:
                    raise ValueError("conflicting trusted module versions: " + name)
                return
            modules[name] = dict(entry)
            for dep in entry["dependencies"]:
                visit(dep, frozen)
        for name in imports:
            visit(name)
        snapshot = {"version": REGISTRY_VERSION, "modules": modules}
        self.validate(snapshot)
        return snapshot

    @staticmethod
    def validate(snapshot):
        if not isinstance(snapshot, dict) or snapshot.get("version") != REGISTRY_VERSION:
            raise ValueError("invalid trusted module snapshot")
        for name, item in snapshot.get("modules", {}).items():
            artifact = Path(item["artifact_path"])
            if not artifact.is_file() or _build_identity(artifact) != (item["artifact_sha256"], item["build_sha256"]):
                raise ValueError("trusted artifact unavailable: " + name)
            index_path = Path(item["signature_index_path"])
            if not index_path.is_file() or _digest(index_path.read_bytes()) != item["signature_index_sha256"]:
                raise ValueError("signature index unavailable: " + name)
            index = SignatureIndex(index_path)
            if set(index.modules) != {name} or index.revision != item["signature_index_version"]:
                raise ValueError("signature index ownership mismatch: " + name)
            for dependency in item["dependencies"]:
                if extension_module(dependency) and dependency not in snapshot["modules"]:
                    raise ValueError("missing frozen dependency: " + dependency)
                if (extension_module(dependency) and item["dependency_versions"].get(dependency)
                        != snapshot["modules"][dependency]["artifact_path"]):
                    raise ValueError("frozen dependency version mismatch: " + dependency)
        return True

    @classmethod
    def requirements(cls, imports, snapshot):
        selected = {}

        def visit(name):
            if not extension_module(name) or name in selected:
                return
            item = snapshot.get("modules", {}).get(name)
            if item is None:
                raise ValueError("missing frozen trusted module: " + name)
            selected[name] = item
            for dep in item["dependencies"]:
                visit(dep)
        for name in imports:
            visit(name)
        if selected:
            cls.validate({"version": REGISTRY_VERSION, "modules": selected})
        baselines = {item["baseline_id"] for item in selected.values()}
        if len(baselines) > 1:
            raise ValueError("trusted modules use multiple baselines")
        profile = "heavy" if any(item["profile"] == "heavy" for item in selected.values()) else "basic"
        return next(iter(baselines), None), profile, sorted(f"{name}@{item['build_sha256']}" for name, item in selected.items())

    @classmethod
    def signature_index(cls, snapshot, *, base=None):
        cls.validate(snapshot)
        index = SignatureIndex()
        index.revision = _digest(_canonical([base.revision if base else None, snapshot]))
        if base is not None:
            index.modules.update((name, rows) for name, rows in base.modules.items() if not extension_module(name))
        for name, entry in snapshot["modules"].items():
            source = SignatureIndex(entry["signature_index_path"])
            index.modules[name] = source.modules[name]
        return index


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _version_entry(entry):
    return {key: value for key, value in entry.items() if key != "closure"}


def _build_identity(artifact):
    revision = _digest(artifact.read_bytes())
    hashes = [(".olean", revision)]
    for suffix in (".olean.private", ".olean.server", ".ir"):
        sidecar = artifact.with_suffix(suffix)
        if sidecar.is_file():
            hashes.append((suffix, _digest(sidecar.read_bytes())))
    return revision, module_build_digest(hashes)


def load_registry(path: str | Path | None) -> dict:
    """Read and validate a trusted module registry, returning an empty one when absent."""
    if path is None or not Path(path).exists():
        return {"version": REGISTRY_VERSION, "modules": {}}
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("version") != REGISTRY_VERSION or not isinstance(value.get("modules"), dict):
        raise ValueError("invalid trusted module registry")
    for name, entry in value["modules"].items():
        if not isinstance(name, str) or not extension_module(name) or not isinstance(entry, dict):
            raise ValueError("invalid trusted module registry entry")
        for key in ("artifact_path", "artifact_sha256", "build_sha256", "baseline_id", "profile",
                    "signature_index_path", "signature_index_version", "signature_index_sha256"):
            if key not in entry or not isinstance(entry[key], str) or not entry[key]:
                raise ValueError(f"registry entry {name} missing {key}")
        if entry["profile"] not in {"basic", "heavy"}:
            raise ValueError("invalid module profile")
        if not isinstance(entry.get("dependencies", []), list) or not all(isinstance(x, str) for x in entry.get("dependencies", [])):
            raise ValueError("invalid module dependencies")
    return value


def _atomic_write(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".trusted-modules-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _run(command, *, cwd: Path, timeout: int = 300) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"module audit command exceeded {timeout} seconds") from exc


def _axiom_reports(output):
    reports = {}
    for name, axioms in re.findall(r"^'([^']+)' (?:does not depend on any axioms|depends on axioms:\s*\[([^]]*)\])$",
                                   output, re.M):
        if name in reports:
            raise ValueError("duplicate axiom report: " + name)
        reports[name] = {axiom.strip() for axiom in axioms.split(",") if axiom.strip()}
    return reports


def audit_module(module, *, project, baseline_id, profile="basic", artifact_dir,
                 lake="lake", dependencies=None, source_text=None):
    """Audit in a fresh build directory; every tool resolves the same .olean."""
    if not isinstance(module, str) or not extension_module(module):
        raise ValueError("expected extension module name")
    if profile not in {"basic", "heavy"} or not isinstance(baseline_id, str) or not baseline_id:
        raise ValueError("invalid baseline or profile")
    project = Path(project).resolve()
    source = project / (module.replace(".", "/") + ".lean")
    if source_text is None:
        source_text = source.read_text(encoding="utf-8")
    dependencies = dependencies or {"version": REGISTRY_VERSION, "modules": {}}
    guard = check_lean_source(source_text, allowed_imports=set(dependencies["modules"]), require_theorem=False)
    if not guard.ok:
        raise ValueError("static guard failed: " + "; ".join(guard.errors))
    artifact_dir = Path(artifact_dir).resolve()
    artifact_dir.mkdir(parents=True, exist_ok=True)
    # Unique roots preserve earlier task versions even when a replacement audit fails.
    root = artifact_dir / uuid.uuid4().hex
    root.mkdir()
    artifact = root / (module.replace(".", "/") + ".olean")
    artifact.parent.mkdir(parents=True, exist_ok=True)
    settings = _run([lake, "env"], cwd=project)
    if settings.returncode:
        raise ValueError("cannot resolve Lake environment")
    lean_path = next((line.partition("=")[2] for line in settings.stdout.splitlines() if line.startswith("LEAN_PATH=")), "")
    libraries = [str((project / part).resolve()) for part in lean_path.split(os.pathsep) if part]
    dep_roots = []
    for name, entry in dependencies["modules"].items():
        dep_path = Path(entry["artifact_path"])
        dep_roots.append(str(dep_path.parents[len(name.split(".")) - 1]))
    search = os.pathsep.join([str(root), *dep_roots, *libraries])
    def run(tool, *args):
        return _run([lake, "env", "env", "LEAN_PATH=" + search, tool, *map(str, args)], cwd=project)
    with tempfile.TemporaryDirectory(prefix="proofmesh-audit-") as work:
        isolated = Path(work)
        staged = isolated / (module.replace(".", "/") + ".lean")
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_text(source_text, encoding="utf-8")
        built = run("lean", "-R", isolated, "-o", artifact, staged)
        if built.returncode or not artifact.is_file():
            raise ValueError("module build failed: " + built.stdout[-4000:])
        exporter = isolated / "ExportSignatures.lean"
        exporter.write_bytes(files("proofmesh").joinpath("export_signatures.lean").read_bytes())
        revision, build = _build_identity(artifact)
        audited = run("lean", "--run", exporter, "--audit", revision, module)
        if audited.returncode:
            raise ValueError("axiom audit failed: " + audited.stdout[-4000:])
        try:
            audit = json.loads(audited.stdout)
            declarations = audit["declarations"]
            if audit["module"] != module or not isinstance(declarations, list):
                raise ValueError("ownership mismatch")
            if any(not isinstance(row, dict) or not isinstance(row.get("name"), str) or
                   not isinstance(row.get("axioms"), list) or not all(isinstance(ax, str) for ax in row["axioms"])
                   for row in declarations):
                raise ValueError("invalid declaration audit")
            audited_axioms = {row["name"]: set(row["axioms"]) for row in declarations}
            if len(audited_axioms) != len(declarations):
                raise ValueError("duplicate declaration audit")
            extra = set().union(*audited_axioms.values()) - ALLOWED_AXIOMS
        except (ValueError, KeyError, TypeError):
            raise ValueError("invalid module axiom audit") from None
        if extra:
            raise ValueError("unapproved axioms: " + ", ".join(sorted(extra)))
        # Private names can have numeric components with no source-level identifier.
        # The environment audit above covers those declarations and other generated names.
        commands = {name: axioms for name, axioms in audited_axioms.items() if MODULE_NAME.fullmatch(name)}
        probe = isolated / "Audit.lean"
        report_commands = ["#print axioms _root_." + ".".join(f"«{part}»" for part in name.split("."))
                           for name in commands]
        probe.write_text("\n".join(["import " + module, *report_commands, ""]), encoding="utf-8")
        checked = run("lean", probe)
        if checked.returncode or _axiom_reports(checked.stdout) != commands:
            raise ValueError("axiom audit failed: " + checked.stdout[-4000:])
        replay = run("leanchecker", module)
        if replay.returncode:
            raise ValueError("kernel replay failed: " + replay.stdout[-4000:])
        exported = run("lean", "--run", exporter, revision, module)
        if exported.returncode:
            raise ValueError("signature export failed: " + exported.stdout[-4000:])
        signature_path = root / "signatures.json"
        signature_path.write_text(exported.stdout, encoding="utf-8")
        index = SignatureIndex(signature_path)
        if set(index.modules) != {module} or index.revision != revision:
            raise ValueError("signature index ownership mismatch")
        owned = {row["name"] for row in declarations}
        if any(row["name"] not in owned for row, _ in index.modules[module]):
            raise ValueError("signature declaration ownership mismatch")
    # Fail if a tool rewrote the artifact after the first audit.
    if _build_identity(artifact) != (revision, build):
        raise ValueError("audited artifact changed during pipeline")
    for file in root.rglob("*"):
        if file.is_file():
            file.chmod(0o444)
    for directory in sorted((p for p in root.rglob("*") if p.is_dir()), reverse=True):
        directory.chmod(0o555)
    root.chmod(0o555)
    entry = dict(artifact=str(artifact), artifact_path=str(artifact), artifact_sha256=revision,
                 build_sha256=build,
                 baseline_id=baseline_id, profile=profile, dependencies=sorted(set(guard.imports)),
                 dependency_versions={name: dependencies["modules"][name]["artifact_path"]
                                      for name in guard.imports if extension_module(name)},
                 closure=dependencies["modules"],
                 signature_index_path=str(signature_path), signature_index_version=revision,
                 signature_index_sha256=_digest(signature_path.read_bytes()))
    return {"module": module, "entry": entry}


def audit_and_publish(module, *, project, baseline_id, profile="basic", registry, artifact_dir, lake="lake"):
    if not extension_module(module):
        raise ValueError("expected extension module name")
    registry = Path(registry).resolve()
    catalog = TrustedModuleRegistry(registry)
    current = load_registry(registry)
    source = Path(project) / (module.replace(".", "/") + ".lean")
    source_text = source.read_text(encoding="utf-8")
    guard = check_lean_source(source_text, allowed_imports=set(current["modules"]), require_theorem=False)
    if not guard.ok:
        raise ValueError("static guard failed: " + "; ".join(guard.errors))
    dependencies = catalog.freeze(guard.imports, catalog=current)
    if module in dependencies["modules"]:
        raise ValueError("trusted module cannot transitively import itself")
    baseline, minimum, _ = catalog.requirements(guard.imports, dependencies)
    if baseline is not None and baseline != baseline_id:
        raise ValueError("dependency baseline mismatch")
    if minimum == "heavy" and profile != "heavy":
        raise ValueError("heavy dependency requires heavy profile")
    result = audit_module(module, project=project, baseline_id=baseline_id, profile=profile,
                          artifact_dir=artifact_dir, lake=lake, dependencies=dependencies, source_text=source_text)
    registry.parent.mkdir(parents=True, exist_ok=True)
    lock = CompileLock(enabled=True, path=registry.with_name(registry.name + ".lock"))
    with lock.slot():
        current = load_registry(registry)
        if any(current["modules"].get(name, {}).get("artifact_path") != path
               for name, path in result["entry"]["dependency_versions"].items()):
            raise ValueError("dependency registry changed during audit")
        current["modules"][module] = result["entry"]
        _atomic_write(registry, current)
    return result["entry"] | {"module": module}
