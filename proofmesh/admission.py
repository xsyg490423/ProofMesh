"""Host policy and short-lived grants for admitted verifier instances."""

import hashlib
import json
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from .updater import parse_semver


SHA256 = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]{0,254}@sha256:[a-f0-9]{64}")
TOOLCHAIN = re.compile(r"leanprover/lean4:v[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?")
WORKER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
MEMBER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
BASELINE_FIELDS = {"lean_toolchain": TOOLCHAIN, "lake_manifest_sha256": SHA256}
PROJECT_REVISION = "project_revision"
PROBE_MODULE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*")
PROBES = ("mathlib", "grh", "community")
MODULE_BUILD = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*@[a-f0-9]{64}")


def validate_host_url(url, *, secure_for=None):
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
        raise ValueError("expected an HTTP(S) Host URL")
    if secure_for and parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(f"{secure_for} requires an HTTPS Host or local loopback")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(baseline):
    return digest(json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode())


def _names(value, pattern, name):
    if not isinstance(value, list) or any(not isinstance(item, str) or not pattern.fullmatch(item) for item in value):
        raise ValueError(f"invalid verifier policy {name}")
    return frozenset(value)


def parse_probes(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("custom verifier probes must be a non-empty mapping of names to import lists")
    for name, imports in value.items():
        if name == "kproof" or not WORKER.fullmatch(name):
            raise ValueError("invalid custom verifier probe name")
        if not _names(imports, PROBE_MODULE, "probe imports"):
            raise ValueError("custom verifier probes require at least one import")
    return value


class AdmissionPolicy:
    def __init__(self, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if (not isinstance(data, dict) or data.keys() - {"baseline", "images", "revoked_images",
                                                        "advanced_workers", "session_seconds", "probes",
                                                        "image_profiles", "profiles", "image_profiles_version", "worker_bindings"}
                or not {"baseline", "images"} <= data.keys()):
            raise ValueError("verifier policy requires baseline and images")
        baseline = data["baseline"]
        self.goldbach = "probes" not in data
        fields = {**BASELINE_FIELDS, "goldbach_commit" if self.goldbach else PROJECT_REVISION: COMMIT}
        if (not isinstance(baseline, dict) or baseline.keys() != fields.keys()
                or any(not isinstance(baseline[key], str) or not pattern.fullmatch(baseline[key])
                       for key, pattern in fields.items())):
            raise ValueError("invalid verifier baseline")
        self.baseline = baseline
        self.probes = None if self.goldbach else parse_probes(data["probes"])
        self.baseline_id = fingerprint(baseline if self.goldbach else dict(baseline=baseline, probes=self.probes))
        self.revoked = frozenset(image.partition("@")[2] for image in
                                 _names(data.get("revoked_images", []), IMAGE, "revoked_images"))
        self.images = frozenset(image for image in _names(data["images"], IMAGE, "images")
                                if image.partition("@")[2] not in self.revoked)
        raw_profiles = data.get("image_profiles", data.get("profiles", {}))
        if not isinstance(raw_profiles, dict):
            raise ValueError("image_profiles must be a mapping")
        if raw_profiles and data.get("image_profiles_version") != 1:
            raise ValueError("image_profiles requires image_profiles_version=1")
        if "image_profiles_version" in data and type(data["image_profiles_version"]) is not int:
            raise ValueError("invalid image_profiles_version")
        if data.get("image_profiles_version", 1) != 1:
            raise ValueError("unsupported image_profiles_version")
        self.version = fingerprint(data)
        self.image_profiles = {}
        approved = _names(data["images"], IMAGE, "images")
        for image, value in raw_profiles.items():
            if (image not in approved or not isinstance(value, dict)
                    or value.keys() != {"profile", "prewarmed_modules", "baseline_id"}):
                raise ValueError("image_profiles must describe approved images")
            profile = value["profile"]
            if profile not in ("basic", "heavy"):
                raise ValueError("image profile must be basic or heavy")
            modules = _names(value["prewarmed_modules"], MODULE_BUILD, "prewarmed_modules")
            if value["baseline_id"] != self.baseline_id:
                raise ValueError("image profile baseline_id does not match policy baseline")
            if image in self.images:
                self.image_profiles[image] = dict(profile=profile, prewarmed_modules=tuple(sorted(modules)),
                                                  baseline_id=self.baseline_id)
        for image in self.images:
            self.image_profiles.setdefault(image, dict(profile="basic", prewarmed_modules=(),
                                                       baseline_id=self.baseline_id))
        bindings = data.get("worker_bindings", {})
        if not isinstance(bindings, dict):
            raise ValueError("worker_bindings must be a mapping")
        self.worker_bindings = {}
        for worker, binding in bindings.items():
            if (not isinstance(worker, str) or not WORKER.fullmatch(worker)
                    or not isinstance(binding, dict) or not {"member_id", "image"} <= binding.keys()
                    or binding.keys() - {"member_id", "image", "l2_image"}
                    or not isinstance(binding["member_id"], str) or not MEMBER.fullmatch(binding["member_id"])
                    or binding["image"] not in approved
                    or binding.get("l2_image", binding["image"]) not in approved):
                raise ValueError("invalid worker_bindings")
            self.worker_bindings[worker] = dict(binding)
        advanced = data.get("advanced_workers", {})
        if not isinstance(advanced, dict) or any(not MEMBER.fullmatch(member) for member in advanced):
            raise ValueError("invalid advanced verifier members")
        if advanced and not self.goldbach:
            raise ValueError("advanced_workers requires a Goldbach verifier policy")
        self.advanced = {member: _names(workers, WORKER, "advanced_workers") for member, workers in advanced.items()}
        self.ttl = data.get("session_seconds", 3600)
        if type(self.ttl) is not int or not 60 <= self.ttl <= 86400:
            raise ValueError("session_seconds must be between 60 and 86400")

    def describe(self, member_id, worker_id=None):
        allowed = self.advanced.get(member_id, ())
        description = dict(baseline=self.baseline, baseline_id=self.baseline_id, images=sorted(self.images),
                    advanced=worker_id in allowed if worker_id is not None else bool(allowed), session_seconds=self.ttl)
        if self.probes is not None:
            description["probes"] = self.probes
        description["image_profiles"] = {image: dict(value, prewarmed_modules=list(value["prewarmed_modules"]))
                                          for image, value in self.image_profiles.items()}
        return description

    def image_profile(self, image):
        """Return the operator-authoritative profile for an approved image."""
        if image not in self.images:
            return None
        return self.image_profiles[image]

    def authorized_environment(self, worker_id, member_id, capabilities, *, kind="L1"):
        """Derive coverage from an operator binding; live inventory only narrows it.

        Legacy policies retain basic base-only eligibility. They never gain extension
        coverage from a worker's self-reported image, profile or module list.
        """
        field = "l2_modules" if kind == "L2" else "modules"
        binding = self.worker_bindings.get(worker_id)
        if binding is None:
            return dict(profile="basic", modules=[], baseline_id=self.baseline_id, image=None)
        if binding["member_id"] != member_id:
            return None
        image = binding.get("l2_image", binding["image"]) if kind == "L2" else binding["image"]
        manifest = self.image_profile(image)
        if (manifest is None or capabilities.get(field + "_image") != image
                or capabilities.get(field + "_baseline_id") != self.baseline_id):
            return None
        live = capabilities.get("l2_module_builds" if kind == "L2" else "module_builds", [])
        names = capabilities.get(field, [])
        if not isinstance(live, list) or not isinstance(names, list):
            return None
        available = sorted(ref for ref in manifest["prewarmed_modules"]
                           if ref in live and ref.partition("@")[0] in names)
        return dict(profile=manifest["profile"], modules=available,
                    baseline_id=self.baseline_id, image=image)

    def has_current_grant(self, conn, member_id, worker_id, now):
        grants = conn.execute("""SELECT image FROM verifier_admissions
            WHERE member_id=? AND worker_id=? AND baseline_id=? AND expires_at>?""",
                              (member_id, worker_id, self.baseline_id, now))
        return any(grant["image"] in self.images for grant in grants)

    def challenge(self, conn, *, member_id, worker_id, baseline_id, image, now):
        """Issue a short-lived, one-time re-admission challenge after a member circuit cooldown."""
        circuit = conn.execute("SELECT * FROM verifier_member_circuits WHERE member_id=?", (member_id,)).fetchone()
        if not circuit or not circuit["probe_pending"] or now < (circuit["cooldown_until"] or 0):
            return None
        nonce = secrets.token_urlsafe(32)
        declaration = "proofMeshAdmission_" + digest(nonce.encode())[:16]
        imports = (["Mathlib", "Main", "Statements", "Conjectures.Demo.ProofMeshBaseline"] if self.goldbach
                   else sorted({module for modules in self.probes.values() for module in modules}))
        source = "".join(f"import {module}\n" for module in imports) + f"\ntheorem {declaration} : True := by trivial\n"
        probe = dict(source=source, source_sha256=digest(source.encode()), declaration=declaration,
                     image=image, baseline_id=baseline_id, allowed_imports=imports)
        challenge_hash = digest(json.dumps([nonce, member_id, circuit["tripped_at"], baseline_id, image]).encode())
        conn.execute("""UPDATE verifier_member_circuits SET challenge_id=?,challenge_hash=?,challenge_expires_at=?,
            challenge_probe=? WHERE member_id=?""", (nonce, challenge_hash, now + 300, json.dumps(probe), member_id))
        return dict(challenge_id=nonce, challenge_expires_at=now + 300, probe=probe)

    def issue(self, conn, *, member_id, worker_id, tier, baseline_id, image, probes, now, challenge_id=None):
        if not member_id:
            raise PermissionError("admission requires a member-scoped verifier token")
        if tier not in ("shared", "advanced") or (tier == "advanced" and worker_id not in self.advanced.get(member_id, ())):
            raise PermissionError("verifier tier is not authorized")
        if baseline_id != self.baseline_id or not isinstance(image, str) or image not in self.images:
            raise PermissionError("verifier baseline or image is not approved")
        required = set(PROBES if self.goldbach else self.probes) | ({"kproof"} if tier == "advanced" else set())
        owner = conn.execute("SELECT member_id,backend,worker_version FROM verifier_workers WHERE worker_id=?",
                             (worker_id,)).fetchone()
        if (owner is None or owner["member_id"] != member_id or owner["backend"] != "lean"
                or (parse_semver(owner["worker_version"]) or ()) < (2, 10, 0)):
            raise PermissionError("Lean worker must register before admission")
        if tier == "shared":
            circuit = conn.execute("SELECT * FROM verifier_member_circuits WHERE member_id=?", (member_id,)).fetchone()
            if circuit and circuit["cooldown_until"] is not None:
                if now < circuit["cooldown_until"]:
                    raise PermissionError("shared verifier circuit cooldown has not expired")
                if circuit["probe_pending"]:
                    expected = digest(json.dumps([challenge_id, member_id, circuit["tripped_at"], baseline_id, image]).encode())
                    if (not isinstance(challenge_id, str) or challenge_id != circuit["challenge_id"]
                            or expected != circuit["challenge_hash"]
                            or now >= (circuit["challenge_expires_at"] or 0)):
                        raise PermissionError("a valid fresh Host admission challenge is required after circuit cooldown")
                    try:
                        probe = json.loads(circuit["challenge_probe"] or "{}")
                    except (TypeError, ValueError):
                        probe = {}
                    evidence_keys = {"nonce", "source_sha256", "registry_image", "image_id", "ok", "compiler_checked",
                                     "execution_class", "diagnostic_sha256"}
                    if (not isinstance(probes, dict) or set(probes) != evidence_keys
                            or probes["nonce"] != challenge_id
                            or probes["source_sha256"] != probe.get("source_sha256")
                            or probes["registry_image"] != image
                            or not isinstance(probes["image_id"], str)
                            or not re.fullmatch(r"sha256:[a-f0-9]{64}", probes["image_id"])
                            or probes["ok"] is not True or probes["compiler_checked"] is not True
                            or probes["execution_class"] is not None
                            or probes["diagnostic_sha256"] != digest(b"")):
                        raise PermissionError("valid challenge-bound compiler probe evidence is required")
                    conn.execute("""UPDATE verifier_member_circuits SET probe_pending=0,confirmed_divergences=0,
                        cooldown_until=NULL,tripped_at=NULL,reason=NULL,attempts='[]',env_faults='[]',
                        challenge_id=NULL,challenge_hash=NULL,challenge_expires_at=NULL,challenge_probe=NULL WHERE member_id=?""", (member_id,))
                    conn.execute("""UPDATE verifier_consistency SET probe_pending=0,confirmed_divergences=0,
                        cooldown_until=NULL,tripped_at=NULL,reason=NULL,attempts='[]' WHERE member_id=?""", (member_id,))
                else:
                    if not isinstance(probes, dict) or probes.keys() != required or any(value is not True for value in probes.values()):
                        raise ValueError("required verifier probes did not pass")
            elif not isinstance(probes, dict) or probes.keys() != required or any(value is not True for value in probes.values()):
                raise ValueError("required verifier probes did not pass")
        else:
            if not isinstance(probes, dict) or probes.keys() != required or any(value is not True for value in probes.values()):
                raise ValueError("required verifier probes did not pass")
        session = secrets.token_urlsafe(32)
        expires = now + self.ttl
        conn.execute("""DELETE FROM verifier_admissions WHERE expires_at<=? OR (
            member_id=? AND worker_id=? AND NOT EXISTS (
                SELECT 1 FROM verification_jobs WHERE status='CLAIMED' AND worker_admission=verifier_admissions.token_hash
            ) AND NOT EXISTS (
                SELECT 1 FROM certificate_jobs WHERE status='CLAIMED' AND worker_admission=verifier_admissions.token_hash
            ))""", (now, member_id, worker_id))
        conn.execute("""INSERT INTO verifier_admissions(token_hash,member_id,worker_id,tier,baseline_id,image,expires_at)
                        VALUES(?,?,?,?,?,?,?)""",
                     (digest(session.encode()), member_id, worker_id, tier, baseline_id, image, expires))
        return dict(session=session, expires_at=expires, server_time=now)

    def authorize(self, conn, session, member_id, worker_id, now, *, claiming=False, advanced=False):
        if not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", session) or not member_id:
            raise PermissionError("invalid verifier admission session")
        key = digest(session.encode())
        row = conn.execute("""SELECT * FROM verifier_admissions
                             WHERE token_hash=? AND member_id=? AND worker_id=? AND expires_at>?""",
                           (key, member_id, worker_id, now)).fetchone()
        if (row is None or row["image"].partition("@")[2] in self.revoked
                or claiming and (row["baseline_id"] != self.baseline_id or row["image"] not in self.images)
                or advanced and (row["tier"] != "advanced" or worker_id not in self.advanced.get(member_id, ()))):
            raise PermissionError("verifier admission session is expired or unauthorized")
        return row
