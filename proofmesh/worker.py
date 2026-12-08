"""Run local Lean checks for a ProofMesh Host over outbound HTTP(S)."""

import argparse
import hashlib
import json
import logging
import math
import os
import random
import platform
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from functools import lru_cache, partial
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request

from . import __version__
from .http_transport import build_opener
from .admission import AdmissionPolicy, validate_host_url
from .capacity import MemoryPressure, sample_memory
from .local_config import DEFAULT_CONFIG_PATHS, add_l1_options, add_local_options, load_verifier_config, resolve_local_paths
from .import_gap import NoRedirect
from . import goldbach
from .verifier_environment import probe_custom_environment, verify_image_baseline
from .overlays import OverlayCache, cached_overlays, overlay_profile, sha256
from .updater import build_upgrade_spec, is_newer_version, normalize_version, perform_upgrade
from .verifier import (RESULT_EXECUTION_FIELDS, RESULT_TIMING_FIELDS, Verifier, VerifyResult, _sandbox_timeouts,
                       apply_execution_class, compile_lease, lean_overlays)
from .verifier_health import MAX_SELFCHECK_INTERVAL, SELFCHECK_INTERVAL, matching_lean_version, valid_interval
from .verifier_modules import (BUILD_FIELDS, BUILD_REF, IMAGE_ID_FIELDS, INVENTORY_FIELDS, MAX_INVENTORY_PARTS, image_inventory, inventory_pages,
                               local_image_id, project_inventory)
from .verifier_pool import JOB_CLASSES, worker_identity


LOG = logging.getLogger(__name__)
TRANSPORT_ERRORS = (OSError, HTTPException, ValueError)
CERTIFICATE_IO_BUDGET = 60
ADVANCED_PROBE_RETRY_SECONDS = 60
MAX_RETRY_DELAY = 15
SELFCHECK_RETRY_MIN = 15
SELFCHECK_RETRY_MAX = 300
ONCE_ADMISSION_RETRIES = 6
ONCE_CLAIM_ATTEMPTS = 4
MAX_HEARTBEAT_BYTES = 8 * 1024 * 1024
INVENTORY_HEARTBEAT_TIMEOUT = 30


class CertificateSessionTooShort(ValueError):
    def __init__(self, available, required):
        super().__init__(f"advanced verifier needs more than {required}s of admission time for certificate export "
                         f"and writeback ({available:.1f}s available). Increase Host session_seconds or lower "
                         "worker --l2-timeout.")


class VerifierWorker:
    def __init__(self, url, *, token=None, worker_id=None, backend=None, project_dir=None, l2_image=None,
                 max_concurrency=1, l1_timeout=None, l2_timeout=None, poll_wait=15, heartbeat_interval=15,
                 lean_bin=None, only_own=False, goldbach_repo=None, toolkit_dir=None, auto_update=False,
                 update_source=None, update_cooldown=300, argv=None, upgrader=None, reexec=None,
                 l1_sandbox=None, l1_image=None, l1_memory_limit=None, unsafe_host_l1=False, admission=None,
                 auto_select_image=False, classes=None, reserve_short_slot=False, build=None, baseline_policy=None, overlay_cache=None,
                 selfcheck_interval=SELFCHECK_INTERVAL, compile_lock_path=None):
        if update_source is not None:
            build_upgrade_spec("1.0.0", update_source)
        if not math.isfinite(update_cooldown) or update_cooldown < 0:
            raise ValueError("update cooldown must be finite and nonnegative")
        self.auto_update = auto_update
        self.update_source = update_source
        self.update_cooldown = update_cooldown
        self._argv = list(argv or ())
        self._upgrader = upgrader or perform_upgrade
        self._reexec = reexec or self._restart
        self._dispatch_paused = False
        self._pending_update = None
        self._pending_image = None
        self._update_cooldown_until = 0
        self._claim_cooldown_until = 0
        if type(only_own) is not bool:
            raise ValueError("only_own must be boolean")
        self.only_own = only_own
        if isinstance(classes, str):
            classes = [part.strip().upper() for part in classes.split(",") if part.strip()]
        if classes is None:
            classes = JOB_CLASSES
        if (not isinstance(classes, (list, tuple)) or not classes
                or any(c not in JOB_CLASSES for c in classes)):
            raise ValueError("job classes must be a non-empty subset of SHORT, LONG")
        self.classes = tuple(dict.fromkeys(classes))
        if type(reserve_short_slot) is not bool:
            raise ValueError("reserve_short_slot must be boolean")
        self.reserve_short_slot = reserve_short_slot
        validate_host_url(url, secure_for="verifier admission" if admission else None)
        if not 0 <= poll_wait <= 30 or not math.isfinite(heartbeat_interval) or heartbeat_interval <= 0:
            raise ValueError("invalid poll wait or heartbeat interval")
        self.verifier = Verifier(backend=backend, project_dir=project_dir, l2_image=l2_image, lean_bin=lean_bin,
                                 l1_sandbox=l1_sandbox, l1_image=l1_image, l1_memory_limit=l1_memory_limit,
                                 require_l1_sandbox=True, unsafe_host_l1=unsafe_host_l1, toolkit_dir=toolkit_dir, goldbach_repo=goldbach_repo,
                                 max_concurrency=max_concurrency, l1_timeout=l1_timeout, l2_timeout=l2_timeout,
                                 allow_unsafe_host_env=False, compile_lock_path=compile_lock_path)
        self._memory_pressure = MemoryPressure()
        self.baseline_policy = baseline_policy or os.getenv("PROOFMESH_WORKER_BASELINE_POLICY")
        if not valid_interval(selfcheck_interval) and not (type(selfcheck_interval) in (int, float) and selfcheck_interval == 0):
            raise ValueError("selfcheck_interval must be between 0 and 86400 seconds")
        self.selfcheck_interval = selfcheck_interval if self.verifier.backend == "lean" else 0
        self._selfchecking = False
        self._selfcheck_result = None
        self._selfcheck_reported = None
        self._selfcheck_challenge = None
        self._selfcheck_protocol = False
        self._selfcheck_instance = secrets.token_hex(16)
        self._selfcheck_generation = None
        self._selfcheck_retired = False
        self._selfcheck_due = 0
        self._selfcheck_retry = SELFCHECK_RETRY_MIN
        self._seen_env_cooldown = None
        self._verified_images = set()
        self.build_enabled = bool(self.baseline_policy) if build is None else build
        if type(self.build_enabled) is not bool or (self.build_enabled and not self.baseline_policy):
            raise ValueError("module builds require a worker baseline policy")
        if admission is not None and (admission not in ("auto", "shared", "advanced") or not token or only_own
                                      or self.verifier.backend != "lean" or self.verifier.active_sandbox != "docker"):
            raise ValueError("admission requires Lean Docker, a verifier token and auto, shared or advanced mode")
        self.url = url.rstrip("/")
        self.token = token
        self.worker_id = worker_id or "w-" + secrets.token_hex(4)
        worker_identity(self.worker_id, self.verifier.backend)
        self.max_concurrency = 1 if self.verifier.compile_lock.enabled else max_concurrency
        self.poll_wait = poll_wait
        self.heartbeat_interval = heartbeat_interval
        self.kinds = ["L1", "AXIOMS"] + (["L2"] if self.verifier.l2_image else [])
        self.stop_event = threading.Event()
        self._threads = []
        self._active = 0
        self._in_flight = 0  # Includes long polls that may still return a leased job.
        self._lock = threading.Condition()
        self._heartbeat_lock = threading.Lock()
        self._opener = build_opener(NoRedirect)
        self.overlay_cache = Path(overlay_cache or Path.home() / ".cache/proofmesh/overlays").absolute()
        self.admission = admission
        self.auto_select_image = auto_select_image
        self._grant_lock = threading.Lock()
        self._grant = None
        self._grant_tier = None
        self._claim_ids = threading.local()
        self._renew_grant_at = 0.0
        self._check_policy_at = 0.0
        self._retry_advanced_at = 0.0
        self._certificate_session_budget = (
            _sandbox_timeouts(self.verifier.l2_timeout)[2] + CERTIFICATE_IO_BUDGET
        )

    def _request(self, path, payload=None, timeout=10):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        data = None if payload is None else json.dumps(payload).encode()
        req = Request(self.url + "/api/verifiers/" + path, data=data, headers=headers)
        try:
            with self._opener.open(req, timeout=timeout) as response:
                return json.load(response)
        except HTTPError as exc:
            exc.close()
            raise

    def _post(self, path, payload, timeout=10):
        return self._request(path, payload, timeout)

    def _claim_session(self):
        if self.admission is None:
            return {}, None
        with self._grant_lock:
            if self._pending_image is not None:
                return None, None
            now = time.monotonic()
            if self._grant and now < self._renew_grant_at and (
                    self.admission != "auto" or now < self._check_policy_at):
                return {"session": self._grant}, self._grant_tier
            policy = self._request("admission?worker_id=" + quote(self.worker_id, safe="")
                                   + "&image=" + quote(self.verifier.l1_image or "", safe=""))
            tier = ("advanced" if policy["advanced"] else "shared") if self.admission == "auto" else self.admission
            if self.verifier.l1_image not in policy["images"]:
                if not self.auto_select_image or not policy["images"]:
                    raise ValueError("configured verifier image is not allowed by the Host")
                with self._lock:
                    self._pending_image = policy["images"][0]
                self._grant = None
                self._retry_advanced_at = 0
                return None, None
            if tier == "advanced" and not policy["advanced"]:
                raise ValueError("configured verifier tier is not allowed by the Host")
            self._check_policy_at = now + 15
            if self.admission == "auto" and now < self._retry_advanced_at:
                tier = "shared"
            budget = self._certificate_session_budget if tier == "advanced" else 0
            configured_lifetime = policy.get("session_seconds", math.inf)
            if budget and configured_lifetime <= budget and self.admission == "auto":
                tier, budget = "shared", 0
            if self._grant and tier == self._grant_tier and now < self._renew_grant_at:
                return {"session": self._grant}, self._grant_tier
            if budget and configured_lifetime <= budget:
                raise CertificateSessionTooShort(configured_lifetime, budget)
            try:
                probes = self._probe_admission(policy, tier)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                if self.admission != "auto" or tier != "advanced":
                    raise
                now = time.monotonic()
                self._retry_advanced_at = now + ADVANCED_PROBE_RETRY_SECONDS
                self._check_policy_at = now + 15
                LOG.warning("Advanced verifier probe failed (%s). Continuing shared verification.", type(exc).__name__)
                if self._grant and self._grant_tier == "shared" and now < self._renew_grant_at:
                    return {"session": self._grant}, self._grant_tier
                tier, budget = "shared", 0
                probes = self._probe_admission(policy, "shared")
            try:
                return self._issue_grant(policy, tier, budget, probes)
            except CertificateSessionTooShort as exc:
                if self.admission != "auto":
                    raise
                LOG.warning("%s. Continuing shared verification.", exc)
                probes = self._probe_admission(policy, "shared")
                return self._issue_grant(policy, "shared", 0, probes)

    def _probe_admission(self, policy, tier):
        challenge = policy.get("admission_challenge")
        if challenge:
            probe = challenge["probe"]
            result = self.verifier.verify(probe["source"], f"theorem {probe['declaration']} : True",
                                          allow_sorry=False, audit_target=probe["declaration"],
                                          allowed_imports=set(probe["allowed_imports"]))
            return dict(nonce=challenge["challenge_id"], source_sha256=probe["source_sha256"],
                        registry_image=self.verifier.l1_image, image_id=local_image_id(self.verifier.l1_image),
                        ok=result.ok, compiler_checked=result.compiler_checked, execution_class=result.execution_class,
                        diagnostic_sha256=hashlib.sha256(result.diagnostic.encode()).hexdigest())
        if "probes" in policy:
            return probe_custom_environment(self.verifier, policy["baseline"], policy["probes"])
        return goldbach.probe(self.verifier, policy["baseline"], advanced=tier == "advanced")

    def _issue_grant(self, policy, tier, budget, probes):
        self._heartbeat()
        requested_at = time.monotonic()
        challenge = policy.get("admission_challenge") or {}
        grant = self._post("admission", dict(worker_id=self.worker_id, tier=tier, image=self.verifier.l1_image,
                         baseline_id=policy["baseline_id"], probes=probes,
                         challenge_id=challenge.get("challenge_id")))
        lifetime = grant["expires_at"] - grant["server_time"]
        expiry = requested_at + lifetime
        remaining = expiry - time.monotonic()
        if budget and remaining <= budget:
            raise CertificateSessionTooShort(remaining, budget)
        self._renew_grant_at = expiry - max(budget, min(300, lifetime / 3))
        self._grant = grant["session"]
        self._grant_tier = tier
        return {"session": self._grant}, tier

    def _forget_grant(self, session):
        with self._grant_lock:
            if session and session == self._grant:
                self._grant = None

    def _heartbeat(self, *, start_selfcheck=False):
        with self._heartbeat_lock:
            self._send_heartbeat(start_selfcheck=start_selfcheck)

    @staticmethod
    def _scan_image(image):
        image_id = None
        try:
            image_id = local_image_id(image)
            return image_id, image_inventory(image_id)
        except (OSError, subprocess.SubprocessError, ValueError):
            LOG.warning("Could not discover modules for verifier image %s", image)
            return image_id, None

    def _send_heartbeat(self, *, start_selfcheck=False):
        capabilities = {"kinds": self.kinds, "only_own": self.only_own,
                        "classes": list(self.classes), "reserve_short_slot": self.reserve_short_slot,
                        "build": self.build_enabled}
        if self.selfcheck_interval:
            with self._lock:
                result = self._selfcheck_result
            if start_selfcheck:
                capabilities["selfcheck_start"] = True
            capabilities["selfcheck"] = {"interval_seconds": self.selfcheck_interval, "result": result}
            capabilities["selfcheck_sandbox"] = self.verifier.active_sandbox
            capabilities["selfcheck_instance"] = self._selfcheck_instance
        if self.verifier.backend == "lean":
            capabilities["memory_pressure"] = self._memory_pressure.status()
            capabilities["trusted_module_profiles"] = True
        images = {}
        policy = AdmissionPolicy(self.baseline_policy) if self.baseline_policy else None
        l1_image = self.verifier.l1_image if self.verifier.active_sandbox == "docker" else None
        for field, image in (("modules", l1_image), ("l2_modules", self.verifier.l2_image)):
            if not image:
                continue
            if policy and image in policy.images:
                identity = (image, policy.baseline_id)
                if identity not in self._verified_images:
                    try:
                        verify_image_baseline(self.verifier, image, policy.baseline)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        LOG.warning("Could not verify the baseline for verifier image %s", image)
                        continue
                    self._verified_images.add(identity)
                capabilities[field + "_baseline_id"] = policy.baseline_id
                capabilities[field + "_image"] = image
            if image not in images:
                images[image] = self._scan_image(self.verifier.compilation_image(image))
            image_id, inventory = images[image]
            if image_id:
                capabilities[IMAGE_ID_FIELDS[field]] = image_id
            if inventory is not None:
                if field == "modules":
                    capabilities.update(inventory)
                else:
                    if self.selfcheck_interval:
                        capabilities["selfcheck_l2_toolchain"] = inventory.get("toolchain")
                        capabilities["selfcheck_l2_mathlib_rev"] = inventory.get("mathlib_rev")
                        capabilities["selfcheck_l2_mathlib_available"] = bool(inventory.get("mathlib_available"))
                    capabilities[field] = inventory["modules"]
                    capabilities[BUILD_FIELDS[field]] = inventory.get("module_builds", [])
        if self.verifier.backend == "mock":
            capabilities["mock_static_imports"] = True
        elif not l1_image:
            try:
                capabilities.update(project_inventory(self.verifier.project_dir, verifier=self.verifier))
            except (OSError, subprocess.SubprocessError, ValueError):
                LOG.warning("Could not scan verifier project for extension modules")
        profiles = {}
        if self.verifier.backend == "lean":
            toolchain = capabilities.get("toolchain")
            profile = overlay_profile(toolchain, capabilities.get("mathlib_rev"))
            if profile and self.verifier.supports_l1_overlays():
                profiles.update(L1=profile, AXIOMS=profile)
            if self.verifier.l2_image:
                scanned = images.get(self.verifier.l2_image)
                inventory = scanned[1] if scanned else None
                if inventory and (profile := overlay_profile(inventory.get("toolchain"), inventory.get("mathlib_rev"))):
                    profiles["L2"] = profile
        if self.admission and l1_image:
            certificate_profile = profiles.get("L1")
            certificate_image_id = capabilities.get("l1_image_id")
            if self.verifier.compilation_image(l1_image) != l1_image:
                certificate_image_id, base = self._scan_image(l1_image)
                capabilities["certificate_modules"] = base["modules"] if base else []
                capabilities["certificate_module_builds"] = base.get("module_builds", []) if base else []
                certificate_profile = overlay_profile(base.get("toolchain"), base.get("mathlib_rev")) if base else None
            if self.selfcheck_interval:
                capabilities["selfcheck_certificate"] = True
                capabilities["selfcheck_certificate_image_id"] = certificate_image_id
            if certificate_profile and certificate_profile == profiles.get("L1"):
                capabilities["certificate_overlays"] = True
        capabilities["overlay_profiles"] = profiles
        if profiles:
            capabilities["cached_overlays"] = cached_overlays(self.overlay_cache)
        # Reserve room for the largest valid active count before taking the final snapshot.
        payload = dict(worker_id=self.worker_id, backend=self.verifier.backend, max_concurrency=self.max_concurrency,
                       active_jobs=self.max_concurrency, worker_version=__version__, capabilities=capabilities)
        inventories = {field: capabilities[field] for field in INVENTORY_FIELDS if field in capabilities}
        capabilities.update({field: [] for field in inventories})
        batch = dict(id=secrets.token_hex(16), index=MAX_INVENTORY_PARTS, total=MAX_INVENTORY_PARTS)
        capabilities["inventory_batch"] = batch
        budget = MAX_HEARTBEAT_BYTES - len(json.dumps(payload).encode())
        pages = list(inventory_pages(inventories, budget))
        if len(pages) > MAX_INVENTORY_PARTS:
            raise ValueError("verifier module inventory exceeds the batch limit")
        if len(pages) == 1:
            del capabilities["inventory_batch"]
        batch["total"] = len(pages)
        for index, page in enumerate(pages):
            batch["index"] = index
            capabilities.update(page)
            with self._lock:
                payload["active_jobs"] = self._active
            if len(pages) > 1:
                response = self._post("heartbeat", payload, timeout=INVENTORY_HEARTBEAT_TIMEOUT)
            else:
                response = self._post("heartbeat", payload)
            response = response or {}
            if response.get("selfcheck_retired"):
                break
            if index + 1 < len(pages) and response.get("inventory_batch") != batch["id"]:
                LOG.warning("Host needs an upgrade to receive the complete verifier module inventory")
                break
        with self._lock:
            if self.selfcheck_interval and response.get("selfcheck_retired"):
                self._selfcheck_retired = True
            elif self.selfcheck_interval and index + 1 == len(pages):
                previous = self._selfcheck_challenge
                generation = response.get("selfcheck_generation")
                if "selfcheck_confirmed" in response and self._selfcheck_reported is not None and (
                        response["selfcheck_confirmed"] != self._selfcheck_reported
                        and not response.get("selfcheck_accepted")):
                    self._selfcheck_due = 0
                self._selfcheck_generation = generation
                self._selfcheck_protocol = "selfcheck_challenge" in response
                self._selfcheck_challenge = response.get("selfcheck_challenge")
                if previous and self._selfcheck_challenge and previous["environments"] != self._selfcheck_challenge["environments"]:
                    self._selfcheck_due = 0
                if result is not None and (not self._selfcheck_protocol
                                           or response.get("selfcheck_accepted") == result["id"]):
                    self._selfcheck_reported = result["id"]
            feed = response.get("broadcasts", {})
            self._dispatch_paused = feed.get("schedule", {}).get("mode") == "pause"
            self._lock.notify_all()
        if (self.auto_update and isinstance(response, dict) and response.get("update_available") is True
                and is_newer_version(__version__, response.get("host_version"))):
            with self._lock:
                if time.monotonic() >= self._update_cooldown_until:
                    self._pending_update = normalize_version(response["host_version"])

    def _restart(self):
        command = [sys.executable, "-m", "proofmesh.cli", "verifier-worker", *self._argv]
        # Keep the original cwd for relative CLI paths, but import the verified
        # installation even if the worker was started from an older checkout.
        if os.name == "nt":
            env = dict(os.environ, PYTHONSAFEPATH="1")
            env.pop("PYTHONPATH", None)
            subprocess.Popen(command, env=env)
        else:
            os.environ["PYTHONSAFEPATH"] = "1"
            os.environ.pop("PYTHONPATH", None)
            os.execv(sys.executable, command)

    def _drain_and_upgrade(self):
        with self._lock:
            target = self._pending_update
            if not target:
                return
            # Continue regular heartbeats during long compiles.
            self._lock.wait_for(lambda: not (self._in_flight or self._selfchecking) or self.stop_event.is_set(),
                                timeout=self.heartbeat_interval)
            if self._in_flight or self._selfchecking or self.stop_event.is_set():
                return
        try:
            result = self._upgrader(target, source=self.update_source)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            result = {"ok": False, "error": str(exc)}
        if not result["ok"]:
            LOG.warning("Upgrade to %s failed: %s", target, result.get("error"))
            with self._lock:
                self._update_cooldown_until = time.monotonic() + self.update_cooldown
                self._pending_update = None
                self._lock.notify_all()
            return
        with self._lock:
            if self.stop_event.is_set():
                return
            self.stop_event.set()
            self._lock.notify_all()
        for thread in self._threads:
            if thread is not threading.current_thread():
                thread.join()
        self._reexec()

    def _keep_lease(self, done, lease_lost, path, ownership, ttl):
        while not done.wait(ttl / 3):
            try:
                self._post(path + "/heartbeat", ownership)
            except TRANSPORT_ERRORS as exc:
                if isinstance(exc, HTTPError) and exc.code in (403, 404, 409):
                    lease_lost.set()
                    return
                LOG.warning("Job heartbeat failed (%s)", type(exc).__name__)

    @lru_cache(maxsize=16)
    def _fetch_overlay(self, ref):
        headers = {"Authorization": "Bearer " + self.token} if self.token else {}
        request = Request(self.url + "/api/modules/" + quote(ref, safe="@"), headers=headers)
        with self._opener.open(request, timeout=30) as response:
            data = response.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError("overlay response is too large")
        return json.loads(data)

    def _job_overlays(self, job, stack, *, certificate=False):
        if required := job.get("required_modules"):
            image = (self.verifier.l2_image if job["kind"] == "L2" else
                     self.verifier.l1_image if self.verifier.active_sandbox == "docker" else None)
            if image != job.get("trusted_image") or not image:
                raise ValueError("verifier dependency missing: configured image differs from the audited image")
            image_id = local_image_id(image)
            if not set(required) <= set(image_inventory(image_id)["module_builds"]):
                raise ValueError("verifier dependency missing: image differs from the audited module builds")
            return [], image_id
        profile = job.get("overlay_profile")
        if profile is None:
            return [], None
        l2 = job["kind"] == "L2"
        if (l2 and not self.verifier.l2_image) or (not l2 and not self.verifier.supports_l1_overlays()):
            raise ValueError("Lean overlays require Docker or resource-limited bwrap")
        image = self.verifier.l2_image if l2 else (
            self.verifier.l1_image if self.verifier.active_sandbox == "docker" else None)
        if image and not certificate:
            image = self.verifier.compilation_image(image)
        image_id = local_image_id(image) if image else None
        required_builds = {item for item in job["required_imports"] if "@" in item}
        if any(not BUILD_REF.fullmatch(item) for item in required_builds):
            raise ValueError("invalid pinned static extension build")
        names = sorted(item.partition("@")[0] for item in required_builds)
        inventory = (image_inventory(image_id) if image_id else
                     project_inventory(self.verifier.project_dir, verifier=self.verifier, required_modules=names))
        if overlay_profile(inventory.get("toolchain"), inventory.get("mathlib_rev")) != profile:
            raise ValueError("verifier toolchain or Mathlib revision changed since the last heartbeat")
        missing = required_builds.difference(inventory.get("module_builds", ()))
        if missing:
            raise ValueError("static extension build differs from the audited build: " + ", ".join(sorted(missing)))
        refs = job["overlay_modules"]
        if not refs:
            return [], image_id
        project = Path(self.verifier.project_dir or ".").resolve()
        cache_root = self.overlay_cache.resolve()
        if cache_root.is_relative_to(project) or project.is_relative_to(cache_root):
            raise ValueError("overlay cache must be separate from the base Lean project")
        cache = OverlayCache(self.overlay_cache)
        runtime = [platform.system(), platform.machine(), image_id]
        if image_id is None:
            # Local extension artifacts can change without a new Lake manifest.
            if job["required_imports"]:
                private_build = stack.enter_context(tempfile.TemporaryDirectory(dir=cache.root))
                cache = OverlayCache(private_build)
            runtime.extend([str(project), str(self.verifier.lean_bin)])
            manifest = project / "lake-manifest.json"
            if manifest.is_file():
                runtime.append(sha256(manifest.read_bytes()))
        paths = cache.prepare(refs, profile, runtime, self._fetch_overlay,
                              partial(self.verifier.compile_overlay, l2=l2, image_id=image_id), required_builds=required_builds)
        return paths, image_id

    def _execute(self, job):
        with ExitStack() as stack:
            paths, image_id = self._job_overlays(job, stack)
            stack.enter_context(lean_overlays(paths, image_id))
            fingerprint = job.get("environment_fingerprint")
            confirmed = None
            if job["backend"] == "mock":
                confirmed = fingerprint if fingerprint == {"backend": "mock"} else None
            elif fingerprint and image_id:
                try:
                    inventory = image_inventory(image_id)
                except (OSError, ValueError, subprocess.SubprocessError):
                    inventory = None
                if inventory:
                    actual = dict(toolchain=inventory.get("toolchain"),
                                  image=self.verifier.l2_image if job["kind"] == "L2" else self.verifier.l1_image,
                                  image_id=image_id, baseline_id=job["baseline_id"],
                                  module_builds=sorted(fingerprint.get("module_builds", [])))
                    if actual != fingerprint or not set(actual["module_builds"]) <= set(inventory.get("module_builds", [])):
                        raise ValueError("verifier execution environment differs from the lease-bound fingerprint")
                    confirmed = fingerprint
            job["_environment_confirmed"] = confirmed
            return self._verify_job(job)

    def _verify_job(self, job):
        imports = job["allowed_imports"]
        if job["kind"] == "AXIOMS":
            return self.verifier.check_axioms(job["source"], job["audit_target"], allowed_imports=imports)
        kwargs = dict(target_module=job["target_module"], allowed_imports=imports)
        if job["kind"] == "L2":
            return self.verifier.preflight(job["source"], job["expected_signature"], **kwargs)
        return self.verifier.verify(job["source"], job["expected_signature"], allow_sorry=job["allow_sorry"],
                                    audit_target=job.get("audit_target"), **kwargs)

    def _check_compiler(self, path, environment):
        start = time.monotonic()
        l2 = path == "L2"
        image = (self.verifier.l2_image if l2 else self.verifier.l1_image
                 if self.verifier.active_sandbox == "docker" else None)
        image_id = None
        lean_version = None
        try:
            if image:
                reference = image if path == "CERTIFICATE" else self.verifier.compilation_image(image)
                image_id = local_image_id(reference)
            if environment and environment["image_id"] != image_id:
                raise ValueError("verifier image changed during the probe round")
            imports = environment["imports"] if environment else ["Lean"]
            errors, compiled, lean_version = self.verifier.check_environment(l2=l2, image_id=image_id, imports=imports)
            ok = compiled and not errors and lean_version is not None and (image is None or image_id is not None)
            if ok and not matching_lean_version(lean_version, environment["toolchain"] if environment else None):
                errors = ["Resolved Lean version does not match the verifier toolchain"]
                ok = False
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            errors, ok = [str(exc)], False
        execution_class = None
        if not ok:
            failure = apply_execution_class(VerifyResult.failure("docker" if l2 else "lean", "\n".join(errors)))
            execution_class = failure.execution_class
        return dict(ok=ok, execution_class=execution_class, duration_ms=round((time.monotonic()-start)*1000),
                    image_id=image_id, lean_version=lean_version)

    def _run_selfcheck(self):
        # Unhealthy auto Workers still need to discover approved replacement images.
        if self.auto_select_image and self._selfcheck_result and not self._selfcheck_passed():
            try:
                policy = self._request("admission?worker_id=" + quote(self.worker_id, safe=""))
                if policy["images"] and self.verifier.l1_image not in policy["images"]:
                    with self._lock:
                        self._pending_image = policy["images"][0]
                    return
            except TRANSPORT_ERRORS:
                LOG.warning("Could not refresh approved verifier images before self-check")
        self._heartbeat(start_selfcheck=True)
        with self._lock:
            if self._selfcheck_retired:
                return
            challenge = self._selfcheck_challenge
        if challenge:
            environments = challenge["environments"]
        else:
            environments = {"L1": None}
            if self.verifier.l2_image:
                environments["L2"] = None
        checks = {path: self._check_compiler(path, environment) for path, environment in environments.items()}
        with self._lock:
            self._selfcheck_result = dict(id=challenge["id"] if challenge else uuid.uuid4().hex, checks=checks)
        self._heartbeat()
        with self._lock:
            ok = self._selfcheck_passed() and self._selfcheck_reported == self._selfcheck_result["id"]
            delay = random.uniform(.9, 1) * self.selfcheck_interval if ok else self._selfcheck_retry
            self._selfcheck_due = time.monotonic() + delay
            self._selfcheck_retry = SELFCHECK_RETRY_MIN if ok else min(SELFCHECK_RETRY_MAX, self._selfcheck_retry * 2)
        if not ok:
            LOG.warning("Verifier self-check failed or awaiting acceptance: %s",
                        {path: check["execution_class"] for path, check in checks.items()})

    def _selfcheck_passed(self):
        return self._selfcheck_result is not None and all(
            check["ok"] for check in self._selfcheck_result["checks"].values())

    def run_once(self, wait_seconds=0):
        with self._lock:
            if (self._pending_update or self._pending_image is not None or self.stop_event.is_set()
                    or self._dispatch_paused or self._selfcheck_retired):
                return False
            due = self.selfcheck_interval and time.monotonic() >= self._selfcheck_due
            probe = due and not self._selfchecking and not self._active
            if probe:
                self._selfchecking = True
            elif self.selfcheck_interval and self._selfcheck_reported is None:
                return False
            self._in_flight += 1
        try:
            with self.verifier.compile_lock.slot(blocking=False) as available:
                if not available or (self.verifier.backend == "lean" and self._memory_pressure.status()["paused"]):
                    return False
                if probe:
                    try:
                        self._run_selfcheck()
                    finally:
                        with self._lock:
                            self._selfchecking = False
                            probe = False
                            self._lock.notify_all()
                    with self._lock:
                        if self._selfcheck_reported is None or self._pending_image is not None:
                            return False
                # Keep the shared slot available to local compilers between polls.
                if self.verifier.compile_lock.enabled:
                    wait_seconds = min(1, wait_seconds)
                return self._claim_and_execute(wait_seconds)
        finally:
            with self._lock:
                if probe:
                    self._selfchecking = False
                self._in_flight -= 1
                switch_image = self._in_flight == 0 and self._pending_image is not None
                self._lock.notify_all()
            if switch_image:
                # No new claim can start while the image is pending. Serialize with inventory heartbeats.
                with self._heartbeat_lock, self._lock:
                    self.verifier.l1_image = self._pending_image
                    self._pending_image = None
                    self._selfcheck_challenge = None
                    self._selfcheck_reported = None
                    self._selfcheck_result = None
                    self._selfcheck_due = 0
                    self._lock.notify_all()

    def _claim_and_execute(self, wait_seconds):
        with self._lock:
            if self._selfcheck_retired:
                return False
            generation = {"instance_id": self._selfcheck_instance} if self._selfcheck_generation is not None else {}
        claim_id = getattr(self._claim_ids, "value", None)
        grant, tier = self._claim_session()
        if grant is None:
            return False
        kinds = self.kinds
        certificate_allowed = True
        build_allowed = self.build_enabled
        if self.selfcheck_interval and not self._selfcheck_protocol:
            with self._lock:
                checks = self._selfcheck_result["checks"] if self._selfcheck_result else {}
            kinds = [kind for kind in kinds if checks.get("L2" if kind == "L2" else "L1", {}).get("ok")]
            certificate_allowed = checks.get("L1", {}).get("ok", False)
            build_allowed = build_allowed and certificate_allowed
        certificate_job = False
        build_job = False
        job = None
        try:
            if tier == "advanced" and claim_id is None and certificate_allowed:
                job = self._post("certificates/claim", dict(worker_id=self.worker_id, **grant, **generation))["job"]
                certificate_job = job is not None
                wait_seconds = min(wait_seconds, 5)
            if job is None and build_allowed and claim_id is None:
                job = self._post("builds/claim", dict(worker_id=self.worker_id, backend=self.verifier.backend,
                                                      wait_seconds=0, **generation), timeout=10)["build"]
                build_job = job is not None
            if job is None:
                if not kinds:
                    return False
                if claim_id is None:
                    claim_id = uuid.uuid4().hex
                    self._claim_ids.value = claim_id
                response = self._post("jobs/claim", dict(worker_id=self.worker_id, backend=self.verifier.backend,
                                      kinds=kinds, classes=list(self.classes), wait_seconds=wait_seconds,
                                      only_own=self.only_own, claim_id=claim_id, **grant, **generation),
                                      timeout=wait_seconds + 10)
                job = response["job"]
                until = response.get("cooldown_until")
                with self._lock:
                    if response.get("selfcheck_retired"):
                        self._selfcheck_retired = True
                    if response.get("health_status") in ("SELFCHECK_PENDING", "SELFCHECK_STALE"):
                        self._selfcheck_due = 0
                    if type(until) in (int, float) and math.isfinite(until) and job is None:
                        self._claim_cooldown_until = max(self._claim_cooldown_until, until)
                    elif job is not None:
                        self._claim_cooldown_until = 0
                if self.selfcheck_interval and response.get("cooldown_reason") in ("ENV_FAULT_STREAK", "ENV_FAULT_RATIO"):
                    with self._lock:
                        if until != self._seen_env_cooldown and self._selfcheck_passed():
                            self._seen_env_cooldown = until
                            self._selfcheck_due = 0
        except HTTPError as exc:
            if 400 <= exc.code < 500:
                self._claim_ids.value = None
            if exc.code == 403:
                self._forget_grant(grant.get("session"))
            raise
        self._claim_ids.value = None
        if job is None:
            return False
        ownership = dict(worker_id=self.worker_id, lease_epoch=job["lease_epoch"], **grant)
        if certificate_job:
            path = "certificates/" + quote(job["task_id"], safe="")
            ownership["merge_version"] = job["merge_version"]
        elif build_job:
            path = "builds/" + quote(job["build_key"], safe="")
            ownership.pop("session", None)
            ownership.pop("tier", None)
        else:
            path = "jobs/" + quote(job["job_id"], safe="")
        done = threading.Event()
        lease_lost = threading.Event()
        keeper = threading.Thread(target=self._keep_lease, args=(done, lease_lost, path, ownership, job["lease_ttl"]),
                                  name="proofmesh-job-lease")

        with self._lock:
            self._active += 1
        keeper.start()
        try:
            if build_job:
                completion = self._module_build_result(job)
            elif certificate_job:
                completion = self._certificate_result(job)
            else:
                with compile_lease(lease_lost, job.get("remaining_seconds")):
                    completion = self._verification_result(job)
            if lease_lost.is_set():
                return False
            for delay in (1, 2, 4):
                try:
                    self._post(path + "/complete", dict(**ownership, **completion))
                    return True
                except TRANSPORT_ERRORS as exc:
                    if isinstance(exc, HTTPError) and 400 <= exc.code < 500:
                        raise
                    if delay == 4 or self.stop_event.wait(delay):
                        raise
        finally:
            done.set()
            keeper.join()
            with self._lock:
                self._active -= 1

    def _module_build_result(self, job):
        try:
            policy = AdmissionPolicy(self.baseline_policy)
            image = self.verifier.l2_image if job["inventory_field"] == "l2_modules" else self.verifier.l1_image
            if job["baseline_id"] != policy.baseline_id or image != job["image"] or image not in policy.images:
                raise ValueError("module build does not match the configured worker image and baseline")
            self.verifier.build_module(job["module"], image, policy.baseline)
            with self._lock:
                self._selfcheck_result = None
                self._selfcheck_due = 0
            self._heartbeat()
            return {"ok": True, "diagnostic": ""}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return {"ok": False, "diagnostic": (str(exc) or type(exc).__name__).encode()[:8192].decode(errors="ignore")}

    def _verification_result(self, job):
        memory = sample_memory() if self.verifier.backend == "lean" else None
        confirmed = None
        try:
            result = self._execute(job)
            confirmed = job.get("_environment_confirmed")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            backend = "docker" if job["kind"] == "L2" else self.verifier.backend
            result = VerifyResult.failure(backend, str(exc))
        if memory is not None:
            result.resource_limits = dict(result.resource_limits or {}, memory_pressure=memory.evidence(sample_memory()))
        payload = result.receipt(provenance=job.get("supports_failure_provenance", False))
        if not job.get("supports_phase_timings"):
            # Older hosts require exactly their original VerifyResult fields.
            for field in RESULT_TIMING_FIELDS:
                del payload[field]
        if not job.get("supports_execution_classes"):
            for field in RESULT_EXECUTION_FIELDS:
                payload.pop(field, None)
        return {"result": payload, "environment_fingerprint": confirmed,
                "environment_verified": confirmed is not None}

    def _certificate_result(self, job):
        try:
            if goldbach.digest(job["source"].encode("utf-8")) != job["source_sha256"]:
                raise ValueError("certificate source digest does not match the job")
            with ExitStack() as stack:
                paths, _ = self._job_overlays({**job, "kind": "L1"}, stack, certificate=True)
                result = goldbach.certificate(self.verifier, job["source"], job["module"], job["statement"],
                                              job["allowed_imports"], overlays=paths)
            return {"result": result}
        except subprocess.TimeoutExpired:
            return {"error": "certificate export or readback exceeded its sandbox time budget"}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return {"error": (str(exc) or type(exc).__name__)[:1024]}

    def _loop(self, *, heartbeat=False):
        delay = 1
        idle_backoff = 0
        while not self.stop_event.is_set():
            try:
                if heartbeat:
                    self._heartbeat()
                    if self._pending_update:
                        self._drain_and_upgrade()
                    else:
                        self.stop_event.wait(self.heartbeat_interval)
                else:
                    started = time.monotonic()
                    if self.run_once(self.poll_wait):
                        idle_backoff = 0
                    else:
                        elapsed = time.monotonic() - started
                        with self._lock:
                            remaining = max(0, self._claim_cooldown_until - time.time())
                        if remaining:
                            sleep_for = min(remaining, max(1, self.poll_wait))
                            idle_backoff = 0
                        elif self.poll_wait and elapsed < min(1, self.poll_wait / 2):
                            # Back off when an older Host answers a long poll immediately.
                            idle_backoff = min(max(1, idle_backoff * 2), max(1, min(self.poll_wait, 15)))
                            sleep_for = idle_backoff
                        else:
                            idle_backoff = 0
                            sleep_for = max(0, 1 - elapsed)
                        if self.selfcheck_interval:
                            sleep_for = min(sleep_for, max(0, self._selfcheck_due - time.monotonic()) or 1)
                        self.stop_event.wait(sleep_for)
                delay = 1
            except (*TRANSPORT_ERRORS, subprocess.SubprocessError) as exc:
                detail = str(exc) if isinstance(exc, CertificateSessionTooShort) else type(exc).__name__
                LOG.warning("%s failed (%s), retrying in %ss", "Heartbeat" if heartbeat else "Claim or completion",
                            detail, delay)
                self.stop_event.wait(delay)
                delay = min(delay * 2, MAX_RETRY_DELAY)

    def start(self):
        if self._threads:
            return self
        self.stop_event.clear()
        self._selfcheck_due = time.monotonic() + random.uniform(0, 2)
        self._selfcheck_instance = secrets.token_hex(16)
        self._selfcheck_generation = None
        self._selfcheck_retired = False
        self._selfcheck_result = None
        self._selfcheck_reported = None
        self._threads = [threading.Thread(target=self._loop, name=f"proofmesh-slot-{i}")
                         for i in range(self.max_concurrency)]
        self._threads.append(threading.Thread(target=self._loop, kwargs={"heartbeat": True}, name="proofmesh-heartbeat"))
        for thread in self._threads:
            thread.start()
        return self

    def stop(self):
        with self._lock:
            self.stop_event.set()
            self._lock.notify_all()
        for thread in self._threads:
            thread.join()
        self._threads.clear()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


def load_auto_admission(url, token, *, once=False):
    from .cli import request_json

    args = argparse.Namespace(url=url, token=token)
    delay = 1
    retries = 0
    while True:
        try:
            return request_json(args, "/api/verifiers/admission")
        except HTTPError as exc:
            exc.close()
            if exc.code != 503:
                raise
            detail = "HTTP 503"
        except (URLError, ConnectionError, TimeoutError) as exc:
            cause = exc.reason if isinstance(exc, URLError) else exc
            if (not isinstance(cause, OSError) or isinstance(cause, ssl.SSLError)
                    or isinstance(cause, socket.gaierror) and cause.errno != socket.EAI_AGAIN):
                raise
            detail = type(cause).__name__
        if once and retries >= ONCE_ADMISSION_RETRIES:
            raise ValueError(f"Host admission still unavailable after {retries + 1} attempts ({detail})")
        LOG.warning("Host admission unavailable (%s), retrying in %ss", detail, delay)
        time.sleep(delay)
        retries += 1
        delay = min(delay * 2, MAX_RETRY_DELAY)


@contextmanager
def local_worker_id(path, member_id):
    from .cli import atomic_write

    path = path.expanduser().resolve()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.with_name(path.name + ".lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError(f"Cannot lock Worker instance file {path}. Use a separate --instance-file for each running instance.") from exc
        try:
            with path.open(encoding="ascii") as stream:
                instance = stream.read(64).strip()
        except FileNotFoundError:
            hostname = re.sub(r"[^A-Za-z0-9_.-]", "-", socket.gethostname())[:12] or "local"
            instance = hostname + "-" + secrets.token_hex(16)
            atomic_write(path, instance + "\n")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,12}-[a-f0-9]{32}", instance):
            raise ValueError(f"Invalid Worker instance file: {path}")
        yield f"{member_id}-{instance}"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="proofmesh verifier-worker", description=__doc__)
    add_local_options(parser)
    add_l1_options(parser)
    parser.add_argument("--url")
    parser.add_argument("--worker-id")
    parser.add_argument("--instance-file", type=Path, help="persistent local identity for one auto Worker instance")
    parser.add_argument("--token")
    parser.add_argument("--backend", choices=("lean", "mock"))
    parser.add_argument("--only-own", action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument("--admission", choices=("auto", "shared", "advanced"),
                        help="run Host admission probes before claiming team drafts or certificates")
    parser.add_argument("--max-concurrency", type=int)
    parser.add_argument("--classes", help="comma-separated job classes this Worker accepts (SHORT, LONG)")
    parser.add_argument("--reserve-short-slot", action=argparse.BooleanOptionalAction, default=None,
                        help="cap LONG jobs at max_concurrency-1 so one slot stays free for short checks")
    parser.add_argument("--baseline-policy", help="local admission policy for pinned module builds and quorum")
    parser.add_argument("--build", action=argparse.BooleanOptionalAction, default=None,
                        help="claim module build jobs for imports no online verifier can provide")
    parser.add_argument("--l1-timeout", type=int)
    parser.add_argument("--l2-timeout", type=int)
    parser.add_argument("--poll-wait", type=float)
    parser.add_argument("--heartbeat-interval", type=float)
    parser.add_argument("--selfcheck-interval", type=float,
                        help=f"seconds between Lean self-checks (default {SELFCHECK_INTERVAL}, max {MAX_SELFCHECK_INTERVAL}; 0 disables)")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--auto-update", action="store_true")
    parser.add_argument("--update-source", help="trusted local directory or HTTPS git repository")
    parser.add_argument("--update-cooldown", type=float, default=300)
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(argv)
    try:
        config = load_verifier_config(args.config, auto_discover=not args.no_auto_discover)
        paths = resolve_local_paths(args, config)
        keys = ("backend", "worker_id", "max_concurrency", "l1_timeout", "l2_timeout", "poll_wait",
                "heartbeat_interval", "only_own", "l1_sandbox", "l1_image", "l1_memory_limit",
                "unsafe_host_l1", "l2_image", "classes", "reserve_short_slot", "build", "baseline_policy", "selfcheck_interval")
        options = {key: config[key] for key in keys if key in config}
        for key in keys:
            value = getattr(args, key)
            if value is not None:
                options[key] = value
        url = args.url or config.get("url") or os.getenv("PROOFMESH_URL")
        if not url:
            raise ValueError("set --url, verifier config url, or PROOFMESH_URL")
        token = args.token if args.token is not None else config.get("token")
        if token is None:
            token = os.getenv(config.get("token_env", "PROOFMESH_TOKEN"))
        with ExitStack() as instance:
            auto_select_image = False
            if args.admission == "auto":
                validate_host_url(url, secure_for="verifier admission")
                try:
                    policy = load_auto_admission(url, token, once=args.once)
                except KeyboardInterrupt:
                    return 130
                selected_image = options.get("l1_image") or os.getenv("PROOFMESH_L1_IMAGE")
                if not selected_image and not policy["images"]:
                    raise ValueError("the Host has no approved verifier images")
                auto_select_image = not selected_image
                options["l1_image"] = selected_image or policy["images"][0]
                options.setdefault("l1_sandbox", "docker")
                options.setdefault("backend", "lean")
                if not options.get("worker_id"):
                    config_path = args.config or os.getenv("PROOFMESH_VERIFIER_CONFIG") or DEFAULT_CONFIG_PATHS[0]
                    config_path = Path(config_path)
                    identity_path = args.instance_file or config_path.with_suffix(".instance-id")
                    options["worker_id"] = instance.enter_context(local_worker_id(identity_path, policy["member_id"]))
                    print(f"ProofMesh Worker ID: {options['worker_id']}", file=sys.stderr)

            def restart():
                instance.close()
                worker._restart()

            worker = VerifierWorker(url, token=token, project_dir=paths["lean_project"],
                                    lean_bin=paths["lean_bin"], toolkit_dir=paths["toolkit_dir"],
                                    goldbach_repo=paths["goldbach_repo"], auto_update=args.auto_update,
                                    update_source=args.update_source, update_cooldown=args.update_cooldown,
                                    argv=argv, admission=args.admission, auto_select_image=auto_select_image,
                                    reexec=restart, **options)
            if args.once:
                worker._heartbeat()
                worker._drain_and_upgrade()
                for _ in range(ONCE_CLAIM_ATTEMPTS):
                    image = worker.verifier.l1_image
                    # An image switch skips the claim. Retry with the newly approved image.
                    if worker.run_once() or worker.verifier.l1_image == image:
                        break
                else:
                    raise ValueError("Host kept changing the approved verifier image before the Worker could claim a job")
            else:
                try:
                    with worker:
                        worker.stop_event.wait()
                except KeyboardInterrupt:
                    pass
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
