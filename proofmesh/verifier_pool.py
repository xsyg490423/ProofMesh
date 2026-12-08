"""Durable compiler queue for a single HTTP coordinator and outbound workers."""

import hashlib
import json
import math
import os
import re
import random
import sys
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from . import broadcasts
from . import __version__
from .admission import AdmissionPolicy, SHA256, WORKER
from .certificates import CertificateQueue
from .module_registry import TrustedModuleRegistry
from .overlays import MODULE_REF, latest_pins, overlay_plan, overlay_profile, sha256, module_manifest, version_hash
from .updater import is_newer_version, parse_semver
from .db import DEFERRED_VERIFICATION, VERIFICATION_RETRY_BUDGET, ProofMeshDB, finish_verification_failure
from .submissions import mark_job_submission
from .verifier import (EXECUTION_CLASSES, FAILURE_ORIGINS, NO_VERIFIER_CAPACITY, RESULT_EXECUTION_FIELDS, RESULT_FAILURE_FIELDS,
                       RESULT_TIMING_FIELDS, VerificationChecks,
                       VerifyResult, apply_execution_class, configured_timeout, prepare_source, resolve_audit_target)
from .verifier_health import (COOLDOWN_FLOOR_SECONDS, HealthPolicy, assess_completions, assess_identity_churn,
                              capability_status, cooldown_deadline, dispatch_health, dispatch_probe_path, health_status,
                              instance_claim_denial,
                              legacy_handoff, log_event, member_cooldown_scope, probe_plan,
                              record_event, record_selfcheck, register_worker_instance, validate_selfcheck,
                              worker_generation, worker_instance_can_claim)
from .verifier_modules import (BUILD_FIELDS, BUILD_REF, INVENTORY_FIELDS, IMAGE_ID, IMAGE_ID_FIELDS, MAX_INVENTORY_PARTS, MAX_MODULE_COUNT, MAX_MODULE_NAME_LENGTH,
                               MAX_STAGED_BYTES, MODULE_NAME, extension_imports, mathlib_import, valid_module_metadata,
                               worker_supports_imports, worker_supports_profile)


KINDS = ("L1", "L2", "AXIOMS")
JOB_CLASSES = ("SHORT", "LONG")
STATUSES = ("QUEUED", "CLAIMED", "DONE", "FAILED", "FAILED_ENV", "FAILED_RESOURCE",
            "FAILED_TRANSPORT", "EXPIRED")
BASE_KINDS = ("L1", "AXIOMS")
JOB_RECLAIM_GRACE = 60
ENV_RETRY_DELAY = 5
IDLE_WORKER_RETENTION_SECONDS = 24 * 60 * 60
STALE_IDLE_WORKERS_PER_MEMBER = 4
CACHED_OVERLAY_PREVIEW_LIMIT = 8
INVENTORY_COUNTS = {field: field.removesuffix("s") + "_count" for field in INVENTORY_FIELDS}
DECLARED_KINDS = """CASE WHEN json_type(capabilities,'$.kinds')='array'
                         THEN json_extract(capabilities,'$.kinds') END AS kinds"""
LONG_RESERVE = "COALESCE(json_extract(worker.capabilities,'$.reserve_short_slot'),0)"
WORKER_LEASE_COUNT = """(
    (SELECT count(*) FROM verification_jobs AS job WHERE job.status='CLAIMED'
     AND job.worker_id=worker.worker_id AND job.lease_expires_at>{now}) +
    (SELECT count(*) FROM certificate_jobs AS job JOIN verifier_admissions AS grant
     ON grant.token_hash=job.worker_admission WHERE job.status='CLAIMED'
     AND job.worker_id=worker.worker_id AND job.lease_expires_at>{now} AND grant.expires_at>{now})
    + (SELECT count(*) FROM module_build_jobs b WHERE b.worker_id=worker.worker_id AND b.status='CLAIMED'
       AND b.lease_expires_at>{now})
)"""
WORKER_HAS_SLOT = "max(worker.active_jobs, " + WORKER_LEASE_COUNT + ") < worker.max_concurrency - ({reserve})"


def worker_has_shared_inventory(kind_expression="kind"):
    """Lean workers must report a toolchain and at least one relevant module to share work."""
    inventory = (f"CASE WHEN {kind_expression}='L2' THEN json_extract(worker.capabilities,'$.l2_modules') "
                 "ELSE json_extract(worker.capabilities,'$.modules') END")
    return ("(json_type(worker.capabilities,'$.toolchain')='text' "
            "AND length(trim(json_extract(worker.capabilities,'$.toolchain')))>0 "
            f"AND json_type({inventory})='array' AND json_array_length({inventory})>0)")


_verification_task = ContextVar("verification_task", default=None)
_trusted_versions = ContextVar("verification_trusted_versions", default=None)


@contextmanager
def verification_trusted_versions(versions):
    token = _trusted_versions.set(versions)
    try:
        yield
    finally:
        _trusted_versions.reset(token)


@contextmanager
def verification_task(task_id):
    token = _verification_task.set(task_id)
    try:
        yield
    finally:
        _verification_task.reset(token)


_requester = ContextVar("verification_requester", default=(None, None))
_overlay_pins = ContextVar("verification_overlay_pins", default=None)
_priority = ContextVar("verification_priority", default=0)
_verification_submission = ContextVar("verification_submission", default=None)


@contextmanager
def verification_requester(member_id, *, authenticated=True):
    token = _requester.set((member_id, member_id if authenticated else None))
    try:
        yield
    finally:
        _requester.reset(token)


@contextmanager
def verification_submission(submission):
    token = _verification_submission.set(None if submission is None else dict(submission))
    try:
        yield
    finally:
        _verification_submission.reset(token)


@contextmanager
def verification_overlays(pins):
    token = _overlay_pins.set(pins)
    try:
        yield
    finally:
        _overlay_pins.reset(token)


@contextmanager
def verification_priority(priority):
    """Carry the owning task's priority into queued verifier jobs (0 is unclassified)."""
    if type(priority) is not int or not 0 <= priority <= 100:
        raise ValueError("priority must be an integer from 0 to 100")
    token = _priority.set(priority)
    try:
        yield
    finally:
        _priority.reset(token)


class LeaseConflict(ValueError):
    pass


def unavailable_capacity(result):
    result.environment_unavailable = True
    result.verification_pending = True
    result.suggested_action = NO_VERIFIER_CAPACITY + ". Verification remains queued for a healthy worker."
    return result


def job_class_for(kind, source="", imports=(), *, long_source_bytes=0, long_import_count=0):
    if (kind == "L2" or (long_source_bytes and len(source.encode()) >= long_source_bytes)
            or (long_import_count and len(imports) >= long_import_count)):
        return "LONG"
    return "SHORT"


def module_build_key(backend, module, *environment):
    return hashlib.sha256(json.dumps([backend, module, *environment]).encode()).hexdigest()[:32]


def verdict_key(result):
    """Fields two independent replicas must agree on; timings naturally differ."""
    return (bool(result.ok), bool(result.guard_ok), tuple(result.errors), result.lean_error_digest,
            result.verifiable_fact, result.diagnostic, result.backend, bool(result.compiler_checked),
            result.execution_class, result.retryable, result.counts_toward_job_outcome,
            json.dumps(result.resource_limits or {}, sort_keys=True))


class JobAdmissionRejected(ValueError):
    """The Host rejected a verification request before creating a queue entry."""


def worker_identity(worker_id, backend):
    if not isinstance(worker_id, str) or not WORKER.fullmatch(worker_id):
        raise ValueError("invalid worker_id")
    if backend not in ("mock", "lean"):
        raise ValueError("backend must be lean or mock")


def worker_kinds(backend, version, declared):
    kinds = [kind for kind in KINDS if kind in (declared if isinstance(declared, list) else BASE_KINDS)]
    if backend == "lean" and (parse_semver(version) or ()) < (2, 10, 0):
        return [kind for kind in kinds if kind == "L2"]
    return kinds


def module_capabilities(capabilities):
    capabilities = dict(capabilities or {})
    for field in BUILD_FIELDS:
        if field not in capabilities:
            continue
        modules = capabilities[field]
        if (not isinstance(modules, list) or len(modules) > MAX_MODULE_COUNT
                or any(not isinstance(name, str) or len(name) > MAX_MODULE_NAME_LENGTH or not MODULE_NAME.fullmatch(name)
                       for name in modules)):
            raise ValueError(f"invalid verifier {field}")
        capabilities[field] = extension_imports(modules)
    for field in BUILD_FIELDS.values():
        if field in capabilities:
            builds = capabilities[field]
            if (not isinstance(builds, list) or len(builds) > MAX_MODULE_COUNT or
                    any(not isinstance(ref, str) or len(ref) > MAX_MODULE_NAME_LENGTH + 65
                        or not BUILD_REF.fullmatch(ref) for ref in builds)):
                raise ValueError(f"invalid verifier {field}")
            capabilities[field] = sorted(set(builds))
    for field in ("toolchain", "mathlib_rev"):
        if not valid_module_metadata(capabilities.get(field)):
            raise ValueError(f"invalid verifier {field}")
    for field in IMAGE_ID_FIELDS.values():
        if field in capabilities and (not isinstance(capabilities[field], str) or not IMAGE_ID.fullmatch(capabilities[field])):
            raise ValueError(f"invalid verifier {field}")
    return capabilities


def _restore_unscanned_images(conn, capabilities, worker_id, member_id, backend):
    missing = [field for field, id_field in IMAGE_ID_FIELDS.items() if field not in capabilities and id_field in capabilities]
    if not missing:
        return
    row = conn.execute("""SELECT capabilities FROM verifier_workers WHERE worker_id=? AND member_id IS ?
        AND backend=?""", (worker_id, member_id, backend)).fetchone()
    if row is None:
        return
    previous = json.loads(row["capabilities"])
    for field in missing:
        id_field = IMAGE_ID_FIELDS[field]
        if previous.get(id_field) == capabilities[id_field] and isinstance(previous.get(field), list):
            capabilities[field] = previous[field]
            if BUILD_FIELDS[field] in previous:
                capabilities[BUILD_FIELDS[field]] = previous[BUILD_FIELDS[field]]
            if field == "modules":
                capabilities.update({key: previous[key] for key in ("toolchain", "mathlib_rev", "mathlib_available") if key in previous})


def _clear_inventory_parts(conn, worker_id, offset):
    conn.execute("DELETE FROM verifier_inventory_parts WHERE worker_id=? AND part>=? AND part<?",
                 (worker_id, offset, offset + MAX_INVENTORY_PARTS))


def _stage_inventory(conn, batch, capabilities, worker_id, member_id, backend, trusted, now, offset):
    if (not isinstance(batch, dict) or not isinstance(batch.get("id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", batch["id"])
            or type(batch.get("index")) is not int or type(batch.get("total")) is not int
            or not 0 <= batch["index"] < batch["total"] <= MAX_INVENTORY_PARTS):
        raise ValueError("invalid verifier inventory batch")
    index, total = batch["index"], batch["total"]
    if index == 0:
        # Bind the upload to its owner without advertising a partial inventory.
        conn.execute("""INSERT INTO verifier_workers(worker_id,member_id,backend,last_heartbeat_at)
            VALUES(?,?,?,0) ON CONFLICT(worker_id) DO NOTHING""", (worker_id, member_id, backend))
    owner = conn.execute("SELECT member_id FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()
    if owner is None or owner["member_id"] != member_id:
        raise ValueError("inventory batch requires a matching worker")
    if index == 0:
        _clear_inventory_parts(conn, worker_id, offset)
    count, size = conn.execute("""SELECT count(*), coalesce(sum(length(inventory)),0) FROM verifier_inventory_parts
        WHERE worker_id=? AND batch_id=? AND total=? AND backend=? AND trusted=? AND part>=? AND part<?""",
                               (worker_id, batch["id"], total, backend, trusted, offset, offset + MAX_INVENTORY_PARTS)).fetchone()
    if count != index:
        raise ValueError("incomplete or superseded verifier inventory batch")
    inventory = {field: capabilities[field] for field in INVENTORY_FIELDS if field in capabilities}
    encoded = json.dumps(inventory).encode()
    if size + len(encoded) > MAX_STAGED_BYTES:
        raise ValueError("verifier inventory batch exceeds storage limit")
    conn.execute("""INSERT INTO verifier_inventory_parts(worker_id,batch_id,part,total,backend,trusted,inventory,expires_at)
        VALUES(?,?,?,?,?,?,?,?)""", (worker_id, batch["id"], offset + index, total, backend, trusted, encoded, now + 300))
    if index + 1 < total:
        return False
    for field in inventory:
        # SQLite sorts and deduplicates one field at a time across the completed batch.
        rows = conn.execute("""SELECT DISTINCT module.value FROM verifier_inventory_parts AS part,
            json_each(CAST(part.inventory AS TEXT),?) AS module WHERE part.worker_id=? AND part.batch_id=?
                AND part.part>=? AND part.part<? ORDER BY module.value""",
                            ("$." + field, worker_id, batch["id"], offset, offset + MAX_INVENTORY_PARTS))
        capabilities[field] = [row[0] for row in rows]
    _clear_inventory_parts(conn, worker_id, offset)
    return True


def claim_filters(kinds=BASE_KINDS, classes=None):
    if not isinstance(kinds, (list, tuple)) or not kinds or any(k not in KINDS for k in kinds):
        raise ValueError("invalid job kinds")
    if classes is None:
        classes = JOB_CLASSES
    if (not isinstance(classes, (list, tuple)) or not classes
            or any(c not in JOB_CLASSES for c in classes)):
        raise ValueError("invalid job classes")
    return tuple(kinds), tuple(dict.fromkeys(classes))


def eligible_jobs(worker_id, member_id, backend, kinds, classes, now, personal, baseline_id=None, policy=None, *, task_id=None, job_id=None, retry_after=None,
                  environments=(), require_audit=False):
    """Claim ranking shared by the Worker and the read-only pilot."""
    slots = ",".join("?" for _ in kinds)
    class_slots = ",".join("?" for _ in classes)
    subset = worker_supports_imports("kind", "required_imports")
    fault_scope = """a.job_id=verification_jobs.job_id AND a.execution_class='ENV_FAULT' AND a.worker_id=worker.worker_id"""
    fault_filter = f"NOT EXISTS(SELECT 1 FROM verification_attempts a WHERE {fault_scope})"
    if retry_after is not None:
        path = dispatch_probe_path("verification_jobs.kind", "verification_jobs.requires_mathlib")
        probe = f"'$.' || {path}"
        fault_filter = f"""(SELECT MAX(a.finished_at) FROM verification_attempts a WHERE {fault_scope})<=?
            AND (NOT ({DEFERRED_VERIFICATION}) OR NOT EXISTS(SELECT 1 FROM verification_attempts a
                WHERE {fault_scope} AND a.finished_at>=max(
                    COALESCE(CASE WHEN json_extract(worker.selfcheck_state,{probe} || '.last.ok')=1
                        THEN json_extract(worker.selfcheck_state,{probe} || '.at') END,0),
                    COALESCE(worker.health_reset_at,0))
                AND NOT EXISTS(SELECT 1 FROM verification_attempts recovered
                    WHERE recovered.worker_id=worker.worker_id AND recovered.finished_at>a.finished_at
                    AND recovered.completion_digest IS NOT NULL AND recovered.execution_class IS NULL
                    AND recovered.counts_toward_job_outcome=1)))"""
    query = f"""FROM verification_jobs WHERE status='QUEUED' AND backend=? AND kind IN ({slots})
        AND job_class IN ({class_slots})
        AND required_profile IS NOT NULL
        AND (NOT ? OR backend='mock' OR required_modules!='[]' OR NOT EXISTS (
            SELECT 1 FROM json_each(required_imports) legacy
            WHERE legacy.value NOT IN ('Main','Statements','Init','Lean','Std','Lake','Mathlib')
              AND legacy.value NOT GLOB 'Init.*' AND legacy.value NOT GLOB 'Lean.*'
              AND legacy.value NOT GLOB 'Std.*' AND legacy.value NOT GLOB 'Lake.*'
              AND legacy.value NOT GLOB 'Mathlib.*' AND legacy.value NOT GLOB 'Lib.*'
              AND legacy.value NOT GLOB 'New.*'))
        AND (backend='mock' OR (required_profile='basic' AND required_modules='[]') OR EXISTS (
            SELECT 1 FROM json_each(?) env WHERE json_extract(env.value,'$.kind')=kind
              AND json_extract(env.value,'$.baseline_id')=verification_jobs.baseline_id
              AND (json_extract(env.value,'$.profile')=required_profile OR json_extract(env.value,'$.profile')='heavy')
              AND NOT EXISTS (SELECT 1 FROM json_each(required_modules) needed WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(env.value,'$.modules') available WHERE available.value=needed.value))))
        AND EXISTS(SELECT 1 FROM verifier_workers AS worker WHERE worker.worker_id=?
                   AND COALESCE(json_extract(worker.capabilities,'$.memory_pressure.paused'),0)=0
                   AND {WORKER_HAS_SLOT.format(now='?', reserve="(job_class='LONG') * " + LONG_RESERVE)} AND {subset}
                   AND {worker_supports_profile('kind', 'overlay_profile')}
                   AND {dispatch_health('?', 'verification_jobs.kind', 'verification_jobs.requires_mathlib')}
                   AND {fault_filter}
                   AND (worker.selfcheck_interval IS NOT NULL OR worker.jobs_completed>0
                        OR NOT EXISTS(SELECT 1 FROM verification_attempts a
                            WHERE a.job_id=verification_jobs.job_id AND a.execution_class='ENV_FAULT'
                            AND a.member_id=worker.member_id AND a.worker_id<>worker.worker_id))
                   AND (verification_jobs.backend!='lean' OR {worker_has_shared_inventory('kind')}
                        OR (verification_jobs.trust_tier='DRAFT'
                            AND verification_jobs.preferred_member_id=worker.member_id))
                   AND (sample_of_job_id IS NULL OR (worker.worker_id<>sampled_worker_id
                        AND (worker.member_id IS NULL OR worker.member_id<>sampled_member_id)))
                   AND (sample_of_job_id IS NULL OR backend='mock' OR (
                        json_extract(worker.capabilities,'$.toolchain')=json_extract(environment_pin,'$.toolchain')
                        AND json_extract(worker.capabilities,'$.l1_image_id')=json_extract(environment_pin,'$.image_id')
                        AND json_extract(worker.capabilities,'$.modules_image')=json_extract(environment_pin,'$.image')
                        AND json_extract(worker.capabilities,'$.modules_baseline_id')=json_extract(environment_pin,'$.baseline_id')
                        AND NOT EXISTS (
                            SELECT 1 FROM json_each(required_modules) needed
                            WHERE NOT EXISTS (SELECT 1 FROM json_each(json_extract(worker.capabilities,'$.module_builds')) built
                                              WHERE built.value=needed.value))
                        AND NOT EXISTS (
                            SELECT 1 FROM json_each(overlay_modules) needed
                            WHERE NOT EXISTS (SELECT 1 FROM json_each(json_extract(worker.capabilities,'$.module_builds')) built
                                              WHERE built.value=needed.value))
                        AND NOT EXISTS (
                            SELECT 1 FROM json_each(required_imports) needed WHERE instr(needed.value,'@')>0
                            AND NOT EXISTS (SELECT 1 FROM json_each(json_extract(worker.capabilities,'$.module_builds')) built
                                            WHERE built.value=needed.value))))
                   AND (verification_jobs.backend='mock' OR (required_replicas<=1 AND blocked_on='[]') OR
                      (verification_jobs.baseline_id=? AND verification_jobs.baseline_id=json_extract(worker.capabilities, CASE WHEN kind='L2'
                       THEN '$.l2_modules_baseline_id' ELSE '$.modules_baseline_id' END) AND
                       json_extract(worker.capabilities,CASE WHEN kind='L2' THEN '$.l2_modules_image'
                       ELSE '$.modules_image' END) IN (SELECT value FROM json_each(?)))))
        AND NOT EXISTS (SELECT 1 FROM json_each(blocked_on) d JOIN module_build_jobs b
                        ON b.build_key=d.value WHERE b.status!='DONE')
        AND (required_replicas<=1 OR (? IS NOT NULL AND NOT EXISTS (SELECT 1 FROM
             json_each(verification_jobs.replica_members) AS replica WHERE replica.value=?)))"""
    params = [backend, *kinds, *classes, require_audit, json.dumps(environments), worker_id, now, now, now, now, now, now]
    if retry_after is not None:
        params.append(retry_after)
    params.extend((policy.baseline_id if policy else None, json.dumps(sorted(policy.images)) if policy else "[]",
                   member_id, member_id or "", now))
    query += " AND (expires_at IS NULL OR expires_at>?)"
    if task_id is not None:
        query += " AND task_id=?"
        params.append(task_id)
    if job_id is not None:
        query += " AND job_id=?"
        params.append(job_id)
    if baseline_id is not None:
        query += " AND trust_tier='DRAFT' AND baseline_id=?"
        params.append(baseline_id)
    if personal:
        query += " AND trust_tier='DRAFT' AND preferred_member_id=? ORDER BY priority DESC,created_at,rowid"
        params.append(member_id)
    else:
        query += """ AND (preferred_member_id IS NULL OR preferred_member_id=? OR
            affinity_until IS NULL OR affinity_until<=?)
            ORDER BY CASE WHEN preferred_member_id=? THEN 0 ELSE 1 END,priority DESC,created_at,rowid"""
        params.extend((member_id, now, member_id))
    return query, params


def matching_workers(conn, *, backend, kind, required, requester, now, stale_seconds, policy, profile=None, mathlib=False):
    subset = worker_supports_imports(":kind", ":required")
    rows = conn.execute(f"""SELECT worker_id, member_id, trusted, worker_version, capabilities, {DECLARED_KINDS},
        json_type(capabilities,'$.only_own')='true' AS only_own FROM verifier_workers AS worker
        WHERE backend=:backend AND last_heartbeat_at>=:cutoff AND {dispatch_health(kind=':kind', mathlib=':mathlib')} AND {subset}
        AND {worker_supports_profile(':kind', ':profile')}""",
                        dict(backend=backend, cutoff=now - stale_seconds, now=now, kind=kind, required=required, profile=profile, mathlib=mathlib))
    for worker in rows:
        if kind not in worker_kinds(backend, worker["worker_version"], json.loads(worker["kinds"] or "null")):
            continue
        if requester is not None and worker["member_id"] == requester:
            yield worker
        elif (backend != "lean" or shared_inventory_ready(kind, json.loads(worker["capabilities"] or "{}"))) \
                and not worker["only_own"] and (
                worker["trusted"] or (backend == "lean" and policy
                                      and policy.has_current_grant(conn, worker["member_id"], worker["worker_id"], now))):
            yield worker


def shared_inventory_ready(kind, capabilities):
    field = "l2_modules" if kind == "L2" else "modules"
    toolchain = capabilities.get("toolchain")
    modules = capabilities.get(field)
    return (isinstance(toolchain, str) and bool(toolchain.strip()) and isinstance(modules, list) and bool(modules))


def available_own_worker(conn, *, backend, kind, requester, now, stale_seconds, required, profile=None, mathlib=False):
    subset = "AND " + worker_supports_imports(":kind", ":required") if required is not None else ""
    slot = WORKER_HAS_SLOT.format(now=":now", reserve="0")
    rows = conn.execute(f"""SELECT worker_version, {DECLARED_KINDS}
        FROM verifier_workers AS worker WHERE backend=:backend AND member_id=:requester AND last_heartbeat_at>=:cutoff
        AND {dispatch_health(kind=':kind', mathlib=':mathlib')} AND worker.active_jobs < worker.max_concurrency AND {slot} {subset}
        AND {worker_supports_profile(':kind', ':profile')}""",
                        dict(backend=backend, requester=requester, cutoff=now - stale_seconds, now=now, kind=kind,
                             required=required, profile=profile, mathlib=mathlib))
    return any(kind in worker_kinds(backend, row["worker_version"], json.loads(row["kinds"] or "null"))
               for row in rows)


def validated_result(payload):
    fields = set(VerifyResult.__dataclass_fields__)
    optional = set(RESULT_TIMING_FIELDS + RESULT_EXECUTION_FIELDS + RESULT_FAILURE_FIELDS + ("cache_hit",))
    if not isinstance(payload, dict) or not fields.difference(optional) <= payload.keys() <= fields:
        raise ValueError("expected VerifyResult fields")
    result = VerifyResult(**payload)
    if (any(type(v) is not bool for v in (result.ok, result.guard_ok, result.compiler_checked, result.cache_hit))
            or any(not isinstance(v, str) for v in (result.backend, result.diagnostic, result.verifiable_fact,
                                                     result.lean_error_digest))
            or not isinstance(result.errors, list) or any(not isinstance(e, str) for e in result.errors)
            or type(result.duration_ms) is not int):
        raise ValueError("invalid VerifyResult")
    for field in RESULT_TIMING_FIELDS:
        value = getattr(result, field)
        if value is not None and (type(value) is not int or not 0 <= value < 2**63):
            raise ValueError(f"invalid {field}")
    peak = result.peak_rss_mb
    if peak is not None and (type(peak) not in (int, float) or not 0 <= peak <= sys.float_info.max):
        raise ValueError("invalid peak_rss_mb")
    if result.execution_class is not None and result.execution_class not in EXECUTION_CLASSES:
        raise ValueError("invalid execution_class")
    if (result.failure_stage not in (None, *FAILURE_ORIGINS)
            or result.failure_source != FAILURE_ORIGINS.get(result.failure_stage)):
        raise ValueError("invalid failure provenance")
    if type(result.retryable) is not bool or type(result.counts_toward_job_outcome) is not bool:
        raise ValueError("invalid execution classification flags")
    if not isinstance(result.suggested_action, str) or len(result.suggested_action) > 1024:
        raise ValueError("invalid suggested_action")
    if result.resource_limits is not None:
        if not isinstance(result.resource_limits, dict) or len(result.resource_limits) > 16:
            raise ValueError("invalid resource_limits")
        try:
            encoded = json.dumps(result.resource_limits, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid resource_limits") from exc
        if len(encoded) > 2048:
            raise ValueError("invalid resource_limits")
    result.ok = result.ok and result.guard_ok and not result.errors
    return result


def _record_worker_result(conn, worker_id, now, result):
    normal = result.ok or result.execution_class == "LEAN_DIAG"
    conn.execute("""UPDATE verifier_workers SET jobs_completed=jobs_completed+?,jobs_failed=jobs_failed+?,
        jobs_failed_env=jobs_failed_env+?,jobs_failed_resource=jobs_failed_resource+?,
        jobs_failed_transport=jobs_failed_transport+?,total_compile_ms=total_compile_ms+?,
        last_heartbeat_at=?,env_streak=CASE WHEN ? THEN env_streak+1 ELSE 0 END
        WHERE worker_id=?""",
                 (int(result.ok), int(result.execution_class == "LEAN_DIAG"),
                  int(result.execution_class == "ENV_FAULT"), int(result.execution_class == "RESOURCE_LIMIT"),
                  int(result.execution_class == "TRANSPORT"), result.duration_ms, now,
                  result.execution_class == "ENV_FAULT", worker_id))
    if normal:
        # A completion from an earlier claim cannot lift an active cooldown.
        conn.execute("""UPDATE verifier_workers SET expired_leases=0,cooldown_until=NULL,cooldown_reason=NULL,cooldown_note=NULL,
            cooldown_level=0,health_reset_at=CASE WHEN cooldown_until IS NOT NULL THEN ? ELSE health_reset_at END
            WHERE worker_id=? AND max(COALESCE(cooldown_until,0),COALESCE(manual_cooldown_until,0))<=?""",
                     (now, worker_id, now))


def pool_status(db, mode, backend, worker_stale_seconds=90, *, include_inventory=False):
    with db.transaction(write=False) as conn:
        return pool_snapshot(conn, mode, backend, worker_stale_seconds, time.time(),
                             include_inventory=include_inventory)


def _bind_worker_owner(conn, worker_id, member_id, now):
    # Keep the identity binding when the worker's inventory is pruned.
    conn.execute("""INSERT INTO verifier_worker_owners(worker_id,member_id,first_seen_at) VALUES(?,?,?)
        ON CONFLICT(worker_id) DO NOTHING""", (worker_id, member_id, now))
    if conn.execute("SELECT 1 FROM verifier_worker_owners WHERE worker_id=? AND member_id IS ?",
                    (worker_id, member_id)).fetchone() is None:
        raise ValueError("worker_id registered to another member")


def prune_stale_idle_workers(conn, now, stale_seconds):
    # Heartbeats report active_jobs themselves. Also protect leases tracked by the Host
    # and workers with an inventory upload still in progress.
    leases = WORKER_LEASE_COUNT.format(now=":now")
    conn.execute(f"""WITH stale_idle AS (
        SELECT worker_id, last_heartbeat_at, row_number() OVER (
            PARTITION BY member_id ORDER BY last_heartbeat_at DESC, worker_id
        ) AS recency
        FROM verifier_workers AS worker
        WHERE last_heartbeat_at < :stale_before
          AND jobs_completed = 0 AND jobs_failed = 0 AND jobs_failed_env = 0
          AND jobs_failed_resource = 0 AND jobs_failed_transport = 0 AND active_jobs = 0
          AND COALESCE(expired_leases,0) = 0
          AND COALESCE(cooldown_until,0) <= :now AND COALESCE(manual_cooldown_until,0) <= :now AND selfcheck_interval IS NULL
          AND {leases} = 0
          AND NOT EXISTS (SELECT 1 FROM verifier_inventory_parts AS part
                          WHERE part.worker_id = worker.worker_id AND part.expires_at > :now)
          AND NOT EXISTS (SELECT 1 FROM module_build_jobs AS build
                          WHERE build.assigned_worker = worker.worker_id
                            AND build.status IN ('QUEUED', 'CLAIMED'))
    )
    DELETE FROM verifier_workers WHERE worker_id IN (
        SELECT worker_id FROM stale_idle WHERE recency > :cap OR last_heartbeat_at < :retain_since
    )""", dict(now=now, stale_before=now - stale_seconds,
               cap=STALE_IDLE_WORKERS_PER_MEMBER, retain_since=now - IDLE_WORKER_RETENTION_SECONDS))


def queue_metrics(conn):
    groups = {"by_class": {}, "by_worker": {}, "by_member": {}}
    for row in conn.execute("""SELECT j.job_class,a.worker_id,a.member_id,a.wait_seconds,a.expired,a.retry
            FROM verification_attempts a JOIN verification_jobs j USING(job_id)"""):
        for dimension, value in zip(groups, row[:3]):
            if value is None:
                continue
            waits, counts = groups[dimension].setdefault(value, ([], [0, 0, 0]))
            if row[3] >= 0:
                waits.append(row[3])
            counts[2] += 1
            counts[0] += row[4]
            counts[1] += row[5]
    for dimension in groups.values():
        for key, (waits, counts) in dimension.items():
            waits.sort()
            n = len(waits)
            attempts = counts[2]
            dimension[key] = dict(samples=attempts, p50_wait_seconds=round(waits[math.ceil(.5*n)-1], 3) if n else None,
                                  p95_wait_seconds=round(waits[math.ceil(.95*n)-1], 3) if n else None,
                                  expired_rate=round(counts[0]/attempts, 4), retry_rate=round(counts[1]/attempts, 4))
    return groups


def pool_snapshot(conn, mode, backend, worker_stale_seconds, now, *, include_inventory=False):
    jobs = dict.fromkeys(STATUSES, 0)
    leases = WORKER_LEASE_COUNT.format(now=":now")
    workers = [dict(row) for row in conn.execute(f"""SELECT worker.*, {cooldown_deadline()} AS principal_cooldown_until,
        max(0, worker.max_concurrency - max(worker.active_jobs, {leases})) AS free_slots
        FROM verifier_workers worker ORDER BY worker_id""", dict(now=now))]
    capacity = {kind: dict(workers=0, free_slots=0, queued=0) for kind in (
        *KINDS, "L1_MATHLIB", "BUILD_L1", "BUILD_L2", "CERTIFICATE")}
    for kind, count in conn.execute("""SELECT CASE WHEN requires_mathlib=1 AND kind IN ('L1','AXIOMS')
            THEN 'L1_MATHLIB' ELSE kind END AS lane, count(*) FROM verification_jobs
            WHERE status='QUEUED' GROUP BY lane"""):
        capacity[kind]["queued"] = count
    for field, count in conn.execute("SELECT inventory_field,count(*) FROM module_build_jobs WHERE status='QUEUED' GROUP BY inventory_field"):
        capacity["BUILD_L2" if field == "l2_modules" else "BUILD_L1"]["queued"] += count
    capacity["CERTIFICATE"]["queued"] = conn.execute("SELECT count(*) FROM certificate_jobs WHERE status='QUEUED'").fetchone()[0]
    advanced = {row[0] for row in conn.execute("""SELECT worker_id FROM verifier_admissions
        WHERE tier='advanced' AND expires_at>?""", (now,))}
    jobs.update(conn.execute("SELECT status, count(*) FROM verification_jobs GROUP BY status"))
    operational = dict(conn.execute("""SELECT execution_class,count(*) FROM verification_jobs
        WHERE status='FAILED' AND execution_class IN ('ENV_FAULT','RESOURCE_LIMIT','TRANSPORT')
        GROUP BY execution_class"""))
    for execution_class, column in (("ENV_FAULT", "FAILED_ENV"), ("RESOURCE_LIMIT", "FAILED_RESOURCE"),
                                    ("TRANSPORT", "FAILED_TRANSPORT")):
        jobs[column] = operational.get(execution_class, 0)
        jobs["FAILED"] -= jobs[column]
    waits = sorted(row[0] for row in conn.execute(
        "SELECT (first_claimed_at-created_at)*1000 FROM verification_jobs WHERE first_claimed_at >= created_at"))

    def percentile(values, fraction):
        if not values:
            return None
        index = min(len(values) - 1, max(0, int(round(fraction * (len(values) - 1)))))
        return round(values[index], 1)

    # Keep queue delay separate from the duration of the final worker attempt.
    attempt_times = sorted(row[0] for row in conn.execute(
        """SELECT (completed_at-started_at)*1000 FROM verification_jobs
           WHERE status='DONE' AND completed_at >= started_at"""))
    waiting_count, waiting_max = conn.execute(
        "SELECT count(*),MAX(CASE WHEN created_at <= ?1 THEN (?1-created_at)*1000 END) FROM verification_jobs WHERE status='QUEUED'", (now,)).fetchone()
    for worker in workers:
        worker["trusted"] = bool(worker["trusted"])
        capabilities = json.loads(worker["capabilities"])
        capabilities.setdefault("only_own", False)
        if not worker["trusted"]:
            capabilities["only_own"] = True
        worker["health_status"] = health_status(worker, now)
        declared = worker_kinds(worker["backend"], worker["worker_version"], capabilities.get("kinds"))
        probe_paths = {"L2" if kind == "L2" else "L1" for kind in declared}
        probe_state = json.loads(worker["selfcheck_state"] or "{}")
        if "L1_MATHLIB" in probe_state:
            probe_paths.add("L1_MATHLIB")
        if worker["worker_id"] in advanced or capabilities.get("selfcheck_certificate"):
            probe_paths.add("CERTIFICATE")
        worker["capability_health"] = {path: capability_status(worker, path, now) for path in sorted(probe_paths)}
        challenge = json.loads(worker.pop("selfcheck_challenge", None) or "null")
        worker["probe_pending"] = bool(challenge and challenge["expires_at"] > now
                                       and (challenge.get("running") or "SELFCHECK_PENDING" in worker["capability_health"].values()))
        free = worker.pop("free_slots")
        worker.pop("selfcheck_state", None)
        effective_cooldown = worker.pop("principal_cooldown_until")
        manual = worker.pop("manual_cooldown_until") or 0
        if effective_cooldown > now:
            if manual == effective_cooldown:
                worker["cooldown_reason"] = "MANUAL"
            elif effective_cooldown > (worker["cooldown_until"] or 0):
                worker["cooldown_reason"] = "PRINCIPAL"
                worker["cooldown_note"] = None
            worker["cooldown_until"] = effective_cooldown
        online = now - worker["last_heartbeat_at"] <= worker_stale_seconds
        if online and worker["health_status"] != "COOLDOWN" and worker["backend"] == backend:
            for kind in declared:
                path = "L2" if kind == "L2" else "L1"
                if worker["capability_health"][path] in ("HEALTHY", "LEGACY"):
                    if backend == "mock" or capabilities["only_own"] or shared_inventory_ready(kind, capabilities):
                        capacity[kind]["workers"] += 1
                        capacity[kind]["free_slots"] += free
                    field = "l2_modules" if kind == "L2" else "modules"
                    if (kind != "AXIOMS" and capabilities.get("build") is True and worker["trusted"]
                            and not capabilities["only_own"] and capabilities.get(field + "_baseline_id")
                            and "LONG" in capabilities.get("classes", JOB_CLASSES)):
                        capacity["BUILD_" + path]["workers"] += 1
                        capacity["BUILD_" + path]["free_slots"] += max(0, free - bool(capabilities.get("reserve_short_slot")))
            if worker["worker_id"] in advanced and worker["capability_health"]["CERTIFICATE"] in ("HEALTHY", "LEGACY"):
                capacity["CERTIFICATE"]["workers"] += 1
                capacity["CERTIFICATE"]["free_slots"] += max(0, free - bool(capabilities.get("reserve_short_slot")))
            if backend == "lean" and "L1" in probe_paths and (
                    worker["capability_health"].get("L1_MATHLIB") == "HEALTHY"
                    or (worker["selfcheck_interval"] is None
                        and (capabilities.get("mathlib_available") or capabilities.get("mathlib_rev")))):
                if capabilities["only_own"] or shared_inventory_ready("L1", capabilities):
                    capacity["L1_MATHLIB"]["workers"] += 1
                    capacity["L1_MATHLIB"]["free_slots"] += free
        if not include_inventory:
            for field, count in INVENTORY_COUNTS.items():
                inventory = capabilities.pop(field, None)
                expected_type = list if field in BUILD_FIELDS else (list, dict)
                capabilities[count] = len(inventory) if isinstance(inventory, expected_type) else 0
            overlays = capabilities.get("cached_overlays")
            overlays = overlays if isinstance(overlays, list) else []
            capabilities["cached_overlay_count"] = len(overlays)
            capabilities["cached_overlays"] = overlays[:CACHED_OVERLAY_PREVIEW_LIMIT]
        worker["capabilities"] = capabilities
        worker["update_available"] = is_newer_version(worker["worker_version"], __version__)
        worker["status"] = "ONLINE" if online else "STALE"
        checks = worker.pop("selfcheck_result", None)
        checked_at = worker.pop("selfcheck_at", None)
        worker["last_selfcheck"] = dict(at=checked_at, checks=json.loads(checks)) if checks else None
        for field in ("selfcheck_certificate_image_id", "selfcheck_sandbox", "selfcheck_l2_toolchain",
                      "selfcheck_l2_mathlib_rev", "selfcheck_l2_mathlib_available", "selfcheck_certificate", "selfcheck_instance"):
            capabilities.pop(field, None)
        worker.setdefault("selfcheck_due_at", None)
        worker.setdefault("cooldown_note", None)
        worker["cooldown_reason"] = worker.get("cooldown_reason") or (
            "LEASE_EXPIRY" if worker.get("cooldown_until") else None)
        for field in ("selfcheck_id", "selfcheck_ok", "health_reset_at", "cooldown_level"):
            worker.pop(field, None)
    build_counts = dict(conn.execute("SELECT status,count(*) FROM module_build_jobs GROUP BY status"))
    conflicts = conn.execute("SELECT count(*) FROM verification_jobs WHERE quorum_conflict=1").fetchone()[0]
    attempt_classes = dict(conn.execute("""SELECT execution_class,count(*) FROM verification_attempts
        WHERE execution_class IS NOT NULL GROUP BY execution_class"""))
    alerts = [dict(capability=kind, queued=lane["queued"], reason="NO_DISPATCH_CAPACITY")
              for kind, lane in capacity.items() if lane["queued"] and not lane["free_slots"]]
    alerts.extend(dict(capability=kind, queued=count, reason="ENV_FAULT_RETRY_DEFERRED")
                  for kind, count in conn.execute(f"""SELECT CASE WHEN requires_mathlib=1 AND kind IN ('L1','AXIOMS')
                    THEN 'L1_MATHLIB' ELSE kind END AS lane,count(*) FROM verification_jobs
                    WHERE status='QUEUED' AND {DEFERRED_VERIFICATION} GROUP BY lane"""))
    return dict(verifier_mode=mode, backend=backend, jobs=jobs, workers=workers, queue_metrics=queue_metrics(conn),
                capacity=capacity, capacity_alerts=alerts, attempt_classes=attempt_classes,
                module_builds=build_counts, quorum_conflicts=conflicts,
                online_workers=sum(w["status"] == "ONLINE" for w in workers),
                queue_wait_ms=dict(p50=percentile(waits, .5), p95=percentile(waits, .95),
                                   max=round(waits[-1], 1) if waits else None),
                worker_attempt_ms=dict(samples=len(attempt_times), p50=percentile(attempt_times, .5),
                                       p95=percentile(attempt_times, .95)),
                queued=dict(count=waiting_count,
                            max_wait_ms=None if waiting_max is None else round(waiting_max, 1)))


def _positive_int_setting(name, default, minimum=1, maximum=None):
    value = int(os.getenv(name, str(default)))
    if value < minimum or maximum is not None and value > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum or 'infinity'}")
    return value


def _sampling_settings(sampling_rate=None):
    rate = float(os.getenv("PROOFMESH_SHARED_SAMPLE_RATE", "0.02") if sampling_rate is None else sampling_rate)
    if not math.isfinite(rate) or not 0 <= rate <= 1:
        raise ValueError("shared sampling rate must be between 0 and 1")
    divergence_limit = _positive_int_setting("PROOFMESH_SAMPLE_DIVERGENCE_LIMIT", 3)
    fault_limit = _positive_int_setting("PROOFMESH_WORKER_ENV_FAULT_LIMIT", 5)
    fault_window = _positive_int_setting("PROOFMESH_WORKER_ENV_FAULT_WINDOW", 20)
    cooldown = float(os.getenv("PROOFMESH_WORKER_CIRCUIT_COOLDOWN_SECONDS", "3600"))
    if not math.isfinite(cooldown) or cooldown < 0:
        raise ValueError("worker circuit cooldown must be finite and nonnegative")
    return rate, divergence_limit, fault_limit, fault_window, cooldown


def _cache_put(conn, baseline_id, options, source_hash, result, max_entries):
    conn.execute("""INSERT INTO verification_result_cache(baseline_id,canonical_lean_options,source_sha256,
        result_json,created_at,last_access_at) VALUES(?,?,?,?,?,?)
        ON CONFLICT(baseline_id,canonical_lean_options,source_sha256) DO UPDATE SET
        result_json=excluded.result_json,created_at=excluded.created_at,last_access_at=excluded.last_access_at""",
        (baseline_id or "", options, source_hash, json.dumps(result.receipt()), time.time(), time.time()))
    excess = conn.execute("SELECT COUNT(*) FROM verification_result_cache").fetchone()[0] - max_entries
    if excess > 0:
        conn.execute("""DELETE FROM verification_result_cache WHERE rowid IN (
            SELECT rowid FROM verification_result_cache ORDER BY last_access_at,rowid LIMIT ?)""", (excess,))


def _worker_environment_pin(worker, job):
    """Return the actual compiler environment identity, never worker-reported authority."""
    if job["backend"] == "mock":
        return json.dumps(dict(backend="mock"), sort_keys=True)
    caps = json.loads(worker["capabilities"] or "{}")
    field = "l2_" if job["kind"] == "L2" else ""
    toolchain = caps.get("toolchain")
    image = caps.get(field + "modules_image") or caps.get("modules_image")
    image_id = caps.get("l2_image_id" if job["kind"] == "L2" else "l1_image_id")
    baseline = caps.get(field + "modules_baseline_id") or caps.get("modules_baseline_id")
    if not toolchain or not image or not image_id or not baseline or baseline != job["baseline_id"]:
        return None
    builds = set(caps.get(field + "module_builds", caps.get("module_builds", [])))
    imports = json.loads(job["required_imports"] or "[]")
    needed = {item for item in imports if "@" in item}
    needed.update(json.loads(job["required_modules"] or "[]"))
    needed.update(json.loads(job["overlay_modules"] or "[]"))
    if not needed <= builds:
        return None
    return json.dumps(dict(toolchain=toolchain, image=image, image_id=image_id, baseline_id=baseline,
                           module_builds=sorted(needed)), sort_keys=True)


def _member_circuit(conn, member_id):
    return conn.execute("SELECT * FROM verifier_member_circuits WHERE member_id=?", (member_id,)).fetchone()


def _circuit_check(conn, worker_id, member_id, now, cooldown=None, *, admission_enabled=True):
    row = _member_circuit(conn, member_id) if member_id else None
    if row is None:
        row = conn.execute("SELECT cooldown_until,probe_pending FROM verifier_consistency WHERE worker_id=?",
                           (worker_id,)).fetchone()
    if row is None or row["cooldown_until"] is None:
        return None
    until = row["cooldown_until"]
    if now < until:
        return PermissionError(f"shared verifier circuit is open until {until:.3f}; admission probe required after cooldown")
    if row["probe_pending"] and admission_enabled:
        return PermissionError("shared verifier requires a fresh Host admission challenge after circuit cooldown")
    return None


def _trip_member_circuit(conn, worker_id, member_id, now, divergences, env_faults, cooldown, probe_gated):
    probe_pending = int(probe_gated)
    conn.execute("""INSERT INTO verifier_member_circuits(member_id,confirmed_divergences,tripped_at,cooldown_until,
        probe_pending,reason) VALUES(?,?,?,?,?,'confirmed divergence or environment faults')
        ON CONFLICT(member_id) DO UPDATE SET confirmed_divergences=excluded.confirmed_divergences,
        tripped_at=COALESCE(verifier_member_circuits.tripped_at,excluded.tripped_at),
        cooldown_until=excluded.cooldown_until,probe_pending=excluded.probe_pending,reason=excluded.reason,
        challenge_id=NULL,challenge_hash=NULL,challenge_expires_at=NULL,challenge_probe=NULL""",
        (member_id, divergences, now, now + cooldown, probe_pending))
    conn.execute("""UPDATE verifier_consistency SET tripped_at=?,cooldown_until=?,probe_pending=?,reason=?
        WHERE worker_id=?""", (now, now + cooldown, probe_pending, "member circuit", worker_id))
    conn.execute("DELETE FROM verifier_admissions WHERE member_id=? AND tier='shared'", (member_id,))
    # Expire rather than merely erase ownership; the normal reclaim pass terminates attempts,
    # marks submissions QUEUED again, releases slots, and cleans expired certificate leases.
    conn.execute("""UPDATE verification_jobs SET lease_expires_at=? WHERE status='CLAIMED'
        AND (worker_member_id=? OR worker_id IN (SELECT worker_id FROM verifier_workers WHERE member_id=?))""",
        (now, member_id, member_id))
    conn.execute("""UPDATE certificate_jobs SET lease_expires_at=? WHERE status='CLAIMED'
        AND worker_id IN (SELECT worker_id FROM verifier_workers WHERE member_id=?)""", (now, member_id))
    record_event(conn, worker_id, now, "WORKER_CIRCUIT_OPEN", "member shared-verifier circuit tripped",
                 member_id=member_id, divergences=divergences, env_faults=env_faults, until=now + cooldown)
    return True


def _record_shared_fault(conn, worker_id, member_id, now, *, divergence=False, env_fault=False, settings=None,
                         record_attempt=True, probe_gated=True):
    if not worker_id or not member_id:
        return False
    rate, divergence_limit, fault_limit, fault_window, cooldown = settings or _sampling_settings()
    circuit = _member_circuit(conn, member_id)
    if (circuit and circuit["cooldown_until"] is not None and now >= circuit["cooldown_until"]
            and (not circuit["probe_pending"] or not probe_gated)):
        conn.execute("""UPDATE verifier_member_circuits SET cooldown_until=NULL,tripped_at=NULL,probe_pending=0,
            confirmed_divergences=0,attempts='[]',env_faults='[]' WHERE member_id=?""", (member_id,))
        conn.execute("""UPDATE verifier_consistency SET tripped_at=NULL,cooldown_until=NULL,probe_pending=0,
            confirmed_divergences=0,attempts='[]',env_faults='[]' WHERE member_id=?""", (member_id,))
        circuit = None
    row = conn.execute("SELECT * FROM verifier_consistency WHERE worker_id=?", (worker_id,)).fetchone()
    faults = json.loads(row["env_faults"]) if row else []
    attempts = json.loads(row["attempts"]) if row else []
    if record_attempt:
        attempts.append(now)
    if env_fault:
        faults.append(now)
    faults = faults[-1024:]
    attempts = attempts[-max(fault_window, 128):]
    divergences = row["confirmed_divergences"] if row else 0
    if divergence:
        divergences += 1
    conn.execute("""INSERT INTO verifier_consistency(worker_id,member_id,total_sampled,confirmed_divergences,
        env_faults,attempts,tripped_at,cooldown_until,probe_pending,reason) VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(worker_id) DO UPDATE SET member_id=excluded.member_id,
        total_sampled=total_sampled,confirmed_divergences=excluded.confirmed_divergences,
        env_faults=excluded.env_faults,attempts=excluded.attempts,
        tripped_at=COALESCE(verifier_consistency.tripped_at,excluded.tripped_at),
        cooldown_until=excluded.cooldown_until,probe_pending=excluded.probe_pending,reason=excluded.reason""",
        (worker_id, member_id, int(divergence), divergences, json.dumps(faults), json.dumps(attempts),
         None, None, 0, None))
    member_divergences = 0
    member_attempts, member_faults = [], set()
    for other in conn.execute("SELECT * FROM verifier_consistency WHERE member_id=?", (member_id,)):
        member_divergences += other["confirmed_divergences"]
        member_attempts.extend(json.loads(other["attempts"]))
        member_faults.update(json.loads(other["env_faults"]))
    member_attempts.sort()
    window = member_attempts[-fault_window:]
    circuit = _member_circuit(conn, member_id)
    if circuit is None or circuit["cooldown_until"] is None:
        total_divergences = member_divergences
        total_faults = sum(at in member_faults for at in window)
        conn.execute("""INSERT INTO verifier_member_circuits(member_id,confirmed_divergences,attempts,env_faults)
            VALUES(?,?,?,?) ON CONFLICT(member_id) DO UPDATE SET confirmed_divergences=excluded.confirmed_divergences,
            attempts=excluded.attempts,env_faults=excluded.env_faults""",
            (member_id, total_divergences, json.dumps(window), json.dumps(sorted(member_faults))))
        if total_divergences >= divergence_limit or total_faults >= fault_limit:
            return _trip_member_circuit(conn, worker_id, member_id, now, total_divergences, total_faults, cooldown,
                                        probe_gated)
    return False


def _sample_shared_completion(conn, job, result, worker_id, member_id, trusted, now, settings, rng, pin=None,
                              force=False, timeout=180):
    if trusted or job["trust_tier"] != "DRAFT" or job["sample_of_job_id"] is not None or not job["source"]:
        return False
    if not result.counts_toward_job_outcome or result.execution_class not in (None, "LEAN_DIAG"):
        return False
    if not pin or (not force and rng.random() >= settings[0]):
        return False
    pending = conn.execute("""SELECT COUNT(*) FROM verification_jobs WHERE sample_of_job_id IS NOT NULL
        AND status IN ('QUEUED','CLAIMED')""").fetchone()[0]
    if pending >= _positive_int_setting("PROOFMESH_MAX_PENDING_SAMPLES", 64):
        return False
    replay_id = "sample~" + uuid.uuid4().hex
    expires = now + timeout + JOB_RECLAIM_GRACE
    conn.execute("""INSERT INTO verification_jobs(job_id,kind,job_class,backend,source,expected_signature,allow_sorry,
        target_module,allowed_imports,required_imports,required_profile,required_modules,overlay_modules,overlay_profile,
        created_at,trust_tier,baseline_id,task_id,required_replicas,sample_of_job_id,sampled_worker_id,sampled_member_id,
        shared_verdict,requires_mathlib,expires_at,environment_pin)
        VALUES(?,'L1',?,?,?,?,?,?,?,?,?,?,?,?,?,'AUTHORITATIVE',?,?,1,?,?,?,?,?,?,?)""",
        (replay_id, job["job_class"], job["backend"], job["source"], job["expected_signature"], job["allow_sorry"],
         job["target_module"], job["allowed_imports"], job["required_imports"], job["required_profile"],
         job["required_modules"], job["overlay_modules"], job["overlay_profile"], now, job["baseline_id"],
         job["task_id"], job["job_id"], worker_id, member_id, json.dumps(verdict_key(result)),
         job["requires_mathlib"], expires, pin))
    conn.execute("""INSERT INTO verifier_consistency(worker_id,member_id,total_sampled) VALUES(?,?,1)
        ON CONFLICT(worker_id) DO UPDATE SET total_sampled=total_sampled+1""", (worker_id, member_id))
    return True


class RemoteVerifier(VerificationChecks):
    mode = "remote"

    def __init__(self, db: ProofMeshDB, backend="lean", *, l1_timeout=None, l2_timeout=None, job_lease_ttl=60,
                 worker_stale_seconds=90, l2_enabled=False, affinity_grace_seconds=3.0,
                 max_in_flight_jobs_per_member=None, admission_policy=None, authoritative_replicas=None,
                 lease_cooldown_seconds=None, long_source_bytes=None, long_import_count=None, health_policy=None,
                 result_cache_entries=None, shared_sampling_rate=None, sampling_seed=None):
        if backend not in ("lean", "mock"):
            raise ValueError("backend must be lean or mock")
        for value in (job_lease_ttl, worker_stale_seconds):
            if type(value) not in (float, int) or not math.isfinite(value) or value <= 0:
                raise ValueError("worker and lease timeouts must be positive")
        if (type(affinity_grace_seconds) not in (int, float) or not math.isfinite(affinity_grace_seconds)
                or affinity_grace_seconds < 0):
            raise ValueError("affinity grace must be finite and nonnegative")
        self.affinity_grace_seconds = affinity_grace_seconds
        self.db = db
        self.backend = backend
        self.l1_timeout = configured_timeout(l1_timeout, "l1_timeout", 180)
        self.l2_timeout = configured_timeout(l2_timeout, "l2_timeout", 930)
        self.job_lease_ttl = job_lease_ttl
        self.build_lease_ttl = configured_timeout(None, "build_lease_ttl", 3600)
        self.authoritative_replicas = configured_timeout(authoritative_replicas, "authoritative_replicas", 1)
        if self.authoritative_replicas > 2:
            raise ValueError("authoritative_replicas must be 1 or 2")
        if lease_cooldown_seconds is None:
            lease_cooldown_seconds = float(os.getenv("PROOFMESH_LEASE_COOLDOWN_SECONDS", "0") or 0)
        if (type(lease_cooldown_seconds) not in (int, float) or not math.isfinite(lease_cooldown_seconds)
                or lease_cooldown_seconds < 0):
            raise ValueError("lease_cooldown_seconds must be finite and nonnegative")
        self.lease_cooldown_seconds = db.lease_cooldown_seconds = lease_cooldown_seconds
        self.health_policy = health_policy or HealthPolicy.from_environment()
        self.result_cache_entries = _positive_int_setting("PROOFMESH_VERIFICATION_CACHE_ENTRIES", 4096, minimum=0)
        if result_cache_entries is not None:
            if type(result_cache_entries) is not int or result_cache_entries < 0:
                raise ValueError("result_cache_entries must be a nonnegative integer")
            self.result_cache_entries = result_cache_entries
        self.shared_sampling_settings = _sampling_settings(shared_sampling_rate)
        self._sampling_rng = random.Random(sampling_seed)
        self._cache_hits = self._cache_misses = 0
        for name, value in (("long_source_bytes", long_source_bytes), ("long_import_count", long_import_count)):
            if value is None:
                value = int(os.getenv("PROOFMESH_" + name.upper(), "0"))
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
            setattr(self, name, value)
        self.worker_stale_seconds = worker_stale_seconds
        self.l2_image = "remote" if l2_enabled else None
        self._cond = db.verification_changed
        self._closed = False
        self.max_in_flight_jobs_per_member = configured_timeout(
            max_in_flight_jobs_per_member, "max_inflight_jobs_per_member", 4)
        self.admission_policy = admission_policy
        self.trusted_modules = None
        self._coverage_cache = {}
        self.advanced_worker_overrides = {}
        self.certificates = CertificateQueue(self) if admission_policy else None
        if admission_policy:
            if backend != "lean":
                raise ValueError("verifier admission requires the Lean backend")
            self.policy()

    def policy(self):
        if not self.admission_policy:
            raise PermissionError("verifier admission is disabled")
        try:
            policy = AdmissionPolicy(self.admission_policy)
        except (OSError, ValueError) as exc:
            raise ValueError("verifier admission policy is invalid or unreadable") from exc
        if not policy.goldbach:
            return policy
        for pair, enabled in self.advanced_worker_overrides.items():
            member, _, worker = pair.partition(":")
            workers = policy.advanced.get(member, frozenset())
            policy.advanced[member] = workers | {worker} if enabled else workers - {worker}
        return policy

    def advanced_worker_status(self):
        try:
            policy = self.policy()
        except ValueError:
            return {}
        with self.db.transaction(write=False) as conn:
            rows = conn.execute("""SELECT w.worker_id,w.member_id,EXISTS(
                    SELECT 1 FROM verifier_admissions a WHERE a.worker_id=w.worker_id
                    AND a.member_id=w.member_id AND a.tier='advanced'
                    AND a.expires_at>? AND a.baseline_id=? AND a.image IN (SELECT value FROM json_each(?))
                ) AS admitted FROM verifier_workers w WHERE w.member_id IS NOT NULL AND w.backend='lean'""",
                                (time.time(), policy.baseline_id, json.dumps(sorted(policy.images))))
            return {row["worker_id"]: dict(member_id=row["member_id"], advanced_authorized=authorized,
                                            advanced_admitted=authorized and bool(row["admitted"]))
                    for row in rows
                    for authorized in [row["worker_id"] in policy.advanced.get(row["member_id"], ())]}

    def admission_challenge(self, member_id, worker_id, *, baseline_id, image):
        worker_identity(worker_id, "lean")
        with self.db.transaction() as conn:
            return self.policy().challenge(conn, member_id=member_id, worker_id=worker_id,
                                           baseline_id=baseline_id, image=image, now=time.time())

    def admit(self, member_id, worker_id, **evidence):
        worker_identity(worker_id, "lean")
        with self._cond, self.db.transaction() as conn:
            grant = self.policy().issue(conn, member_id=member_id, worker_id=worker_id, now=time.time(), **evidence)
            self._cond.notify_all()
        return grant

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def pool_status(self, db=None, *, include_inventory=False):
        return pool_status(db or self.db, self.mode, self.backend, self.worker_stale_seconds,
                           include_inventory=include_inventory)

    def has_online_coverage(self, conn, *, kind, baseline_id, profile, modules, fresh=False, authoritative=False,
                            mathlib=False):
        """Check operator-authorized capability, with cache entries fenced by live state."""
        if self._closed:
            return False
        now = time.time()
        policy = self.policy() if self.admission_policy else None
        workers = conn.execute(f"""SELECT * FROM verifier_workers AS worker WHERE backend=:backend
            AND last_heartbeat_at>=:cutoff AND {dispatch_health(kind=':kind', mathlib=':mathlib')}
            AND COALESCE(json_extract(capabilities,'$.memory_pressure.paused'),0)=0
            AND (NOT :versioned OR json_extract(capabilities,'$.profile_inventory_at')>=:cutoff)
            ORDER BY worker_id""", dict(backend=self.backend, cutoff=now - self.worker_stale_seconds,
                                        now=now, kind=kind, versioned=bool(modules), mathlib=mathlib)).fetchall()
        grants = conn.execute("SELECT * FROM verifier_admissions WHERE expires_at>?", (now,)).fetchall()
        key = (kind, baseline_id, profile, tuple(sorted(modules)), authoritative, mathlib,
               policy.version if policy else None, tuple(tuple(row) for row in workers),
               tuple(tuple(row) for row in grants))
        cached = self._coverage_cache.get(key)
        if not fresh and cached and cached[0] > now:
            return cached[1]
        covered = False
        for worker in workers:
            caps = json.loads(worker["capabilities"])
            if caps.get("only_own") or kind not in worker_kinds(self.backend, worker["worker_version"], caps.get("kinds")):
                continue
            if not worker["trusted"] and (authoritative or not (policy and policy.has_current_grant(
                    conn, worker["member_id"], worker["worker_id"], now))):
                continue
            if self.backend == "mock":
                covered = True
            elif modules or profile == "heavy" or baseline_id:
                environment = policy.authorized_environment(worker["worker_id"], worker["member_id"], caps, kind=kind) if policy else None
                covered = bool(environment and caps.get("profile_inventory_at", 0) >= now - self.worker_stale_seconds
                               and environment["baseline_id"] == baseline_id
                               and (environment["profile"] == profile or environment["profile"] == "heavy")
                               and set(modules) <= set(environment["modules"]))
            else:
                covered = True
            if covered:
                break
        self._coverage_cache = {key: (now + 5, covered)}
        return covered

    def trusted_requirements(self, conn, imports):
        if self.backend != "lean":
            return None, "basic", []
        versions = _trusted_versions.get()
        if versions is None:
            task = conn.execute("SELECT trusted_module_versions FROM tasks WHERE task_id=?", (_verification_task.get(),)).fetchone()
            versions = json.loads(task[0]) if task else None
        if versions is None and self.trusted_modules is not None:
            versions = self.trusted_modules.freeze(imports)
        if not versions and self.trusted_modules is None:
            return None, "basic", []
        return TrustedModuleRegistry.requirements(imports, versions)

    def module_pins(self, conn, allowed_imports):
        if self.backend != "lean":
            return {}
        return latest_pins(conn, allowed_imports)

    def module_source(self, ref):
        with self.db.transaction(write=False) as conn:
            return module_manifest(conn, ref)

    def _pin_audit_environment(self, conn, plan):
        refs, required, profile = plan
        if not required:
            return plan
        # Constrain the audit before dispatch, so a subsequent heartbeat or a different
        # quorum member cannot silently substitute another build with the same name.
        candidates = matching_workers(conn, backend=self.backend, kind="AXIOMS", required=json.dumps(required),
                                      requester=None, now=time.time(), stale_seconds=self.worker_stale_seconds,
                                      policy=None, profile=profile)
        for worker in candidates:
            inventory = conn.execute("""SELECT json_extract(capabilities,'$.module_builds')
                                        FROM verifier_workers WHERE worker_id=?""", (worker["worker_id"],)).fetchone()[0]
            builds = dict(ref.split("@") for ref in json.loads(inventory or "[]"))
            if all(item.partition("@")[0] in builds for item in required):
                pinned = [item if "@" in item else f"{item}@{builds[item]}" for item in required]
                return refs, pinned, profile
        raise ValueError("no compatible audit worker reports the required static extension build identities")

    def publish_module(self, task_id, *, toolchain, mathlib_rev=None):
        if self.backend != "lean":
            raise ValueError("publishing overlay modules requires a remote Lean verifier")
        profile = overlay_profile(toolchain, mathlib_rev)
        if profile is None:
            raise ValueError("expected a Lean toolchain and optional Mathlib commit SHA")
        with self.db.transaction(write=False) as conn:
            task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None:
                raise KeyError(task_id)
            if (task["backend"] != "lean" or task["status"] not in ("MERGED", "PREFLIGHT_PASSED")
                    or not task["merged_source"] or len(task["module_name"]) > 180):
                raise ValueError("expected a merged Lean task with a publishable module name")
            source, name = task["merged_source"], task["module_name"]
            allowed = json.loads(task["allowed_imports"])
            _, guard, errors = prepare_source(source, None, False, name, allowed, False, name)
            if errors:
                raise ValueError("overlay source failed the static verifier")
            imports = extension_imports(guard.imports)
            pins = json.loads(task["overlay_pins"] or "{}")
            plan = self._pin_audit_environment(conn, overlay_plan(conn, imports, pins, profile))
        if any(dependency.partition("@")[0] == name for dependency in plan[0]):
            raise ValueError("an overlay module cannot transitively import itself")
        result = self._check(source, None, False, name, allowed, False, name, overlay=plan)
        if not result.ok or not result.compiler_checked:
            raise ValueError("overlay axiom audit failed: " + result.lean_error_digest)
        with self.db.transaction() as conn:
            current = conn.execute("SELECT status,merged_source,merge_version FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if (current is None or current["status"] not in ("MERGED", "PREFLIGHT_PASSED")
                    or current["merged_source"] != source or current["merge_version"] != task["merge_version"]):
                raise ValueError("merged source changed during overlay audit")
            static_builds = dict(item.split("@") for item in plan[1]) or []
            digest = version_hash(name, sha256(source.encode("utf-8")), toolchain, mathlib_rev, plan[0], static_builds)
            ref = f"{name}@{digest}"
            dependencies = json.dumps(plan[0])
            static = json.dumps(static_builds, sort_keys=True)
            row = conn.execute("""SELECT toolchain,mathlib_rev,dependencies,static_imports
                                  FROM verifier_modules WHERE module_name=? AND version_sha256=?""",
                               (name, digest)).fetchone()
            if row is None:
                conn.execute("""INSERT INTO verifier_modules(module_name,version_sha256,source,toolchain,mathlib_rev,
                                dependencies,static_imports) VALUES(?,?,?,?,?,?,?)""",
                             (name, digest, source, toolchain, mathlib_rev, dependencies, static))
            elif tuple(row) != (toolchain, mathlib_rev, dependencies, static):
                raise FileExistsError("overlay content already registered with different build dependencies")
        return dict(module_ref=ref, toolchain=toolchain, mathlib_rev=mathlib_rev, dependencies=plan[0])

    def template_environment_error(self, conn, imports):
        try:
            baseline, required_profile, modules = self.trusted_requirements(conn, imports)
        except (OSError, ValueError) as exc:
            return str(exc)
        if modules:
            if self.has_online_coverage(conn, kind="L1", baseline_id=baseline, profile=required_profile,
                                        modules=modules, authoritative=True, mathlib=any(map(mathlib_import, imports))):
                return None
            return "No compatible online authoritative L1 verifier for audited modules: " + ", ".join(modules)
        required = extension_imports(imports)
        profile = None
        try:
            if self.backend == "lean" and required:
                pins = _overlay_pins.get()
                _, required, profile = overlay_plan(conn, required, latest_pins(conn, required) if pins is None else pins)
        except ValueError as exc:
            return str(exc)
        if not self._closed and any(matching_workers(
                conn, backend=self.backend, kind="L1", required=json.dumps(required), requester=None,
                now=time.time(), stale_seconds=self.worker_stale_seconds, policy=None, profile=profile,
                mathlib=any(map(mathlib_import, imports)))):
            return None
        if (required and self.admission_policy and not self._closed
                and self._build_candidate(conn, self.policy(), "L1", required, time.time(), profile=profile,
                                          mathlib=any(map(mathlib_import, imports)))):
            return None
        suffix = " for required imports: " + ", ".join(required) if required else ""
        return "No compatible online authoritative L1 verifier" + suffix

    def verify_template(self, source, signature, *, target_module, allowed_imports):
        return self._check(source, signature, True, target_module, allowed_imports, l2=False, template=True)

    def _check(self, source, signature, allow_sorry, target_module, allowed_imports, l2, audit_target=None,
               template=False, overlay=None):
        kind = "L2" if l2 else ("AXIOMS" if audit_target and signature is None else "L1")
        backend = "docker" if l2 else self.backend
        allowed_imports = sorted(allowed_imports or ())
        source, guard, errors = prepare_source(source, signature, allow_sorry, target_module, allowed_imports,
                                              l2, target_module if l2 else audit_target)
        audit_target, target_errors = resolve_audit_target(
            source, signature, backend=backend, l2=l2, allow_sorry=allow_sorry,
            target_module=target_module, audit_target=target_module if l2 else audit_target)
        errors.extend(target_errors)
        if errors:
            return VerifyResult(False, guard.ok, errors, " ".join(" ".join(errors).split())[:300], "",
                                0, None, backend, False, "\n".join(errors)[:4096], execution_class="LEAN_DIAG")
        if l2 and not self.l2_image:
            return VerifyResult.failure(backend, "remote L2 is disabled")
        imports = extension_imports(guard.imports)
        mathlib = any(map(mathlib_import, guard.imports))
        timeout = self.l2_timeout if l2 else self.l1_timeout
        job_id = uuid.uuid4().hex
        requester, member = _requester.get()
        submission = _verification_submission.get()
        draft = allow_sorry and kind == "L1" and not template
        replicas = self.authoritative_replicas if not draft and not template else 1
        budget = timeout * replicas
        environment = self.policy() if self.admission_policy else None
        policy = environment if draft and member else None
        if replicas > 1 and self.backend == "lean" and environment is None:
            return VerifyResult.failure(backend, "replica checks require a configured admission baseline")
        baseline_id = environment.baseline_id if environment else None
        with self._cond:
            if self._closed:
                return VerifyResult.failure(backend, "remote verifier closed")
            with self.db.transaction() as conn:
                requester = requester if draft else None
                tier = "DRAFT" if draft else "AUTHORITATIVE"
                now = time.time()
                try:
                    trusted_baseline, required_profile, required_modules = self.trusted_requirements(conn, guard.imports)
                except (OSError, ValueError) as exc:
                    result = VerifyResult.failure(backend, str(exc))
                    result.environment_unavailable = True
                    return result
                pins = _overlay_pins.get()
                if required_modules:
                    refs, imports, profile = [], required_modules, None
                    baseline_id = trusted_baseline
                    if not self.has_online_coverage(conn, kind=kind, baseline_id=trusted_baseline,
                                                    profile=required_profile, modules=required_modules,
                                                    fresh=True, authoritative=not draft, mathlib=mathlib):
                        result = VerifyResult.failure(backend, "No compatible online trusted verifier for audited modules: " + ", ".join(required_modules))
                        result.environment_unavailable = True
                        return result
                elif overlay is not None:
                    refs, imports, profile = overlay
                elif self.backend == "lean" and imports:
                    try:
                        refs, imports, profile = overlay_plan(conn, imports, latest_pins(conn, imports) if pins is None else pins)
                    except ValueError as exc:
                        return VerifyResult.failure(backend, str(exc))
                else:
                    refs, profile = [], None
                required = json.dumps(imports)
                source_hash = sha256(source.encode("utf-8"))
                frozen = conn.execute("SELECT trusted_module_versions FROM tasks WHERE task_id=?",
                                      (_verification_task.get(),)).fetchone()
                options = json.dumps(dict(allow_sorry=bool(allow_sorry), kind=kind, backend=backend,
                    template=template, target_module=target_module, allowed_imports=allowed_imports,
                    audit_target=audit_target, required_imports=imports, overlay_modules=refs, profile=profile,
                    required_replicas=replicas, trust_tier=tier,
                    baseline_id=baseline_id, required_profile=required_profile,
                    required_modules=required_modules, frozen_versions=json.loads(frozen[0] or "{}") if frozen else {},
                    guard_version=sha256(Path(__file__).with_name("guard.py").read_bytes()),
                    policy_version=environment.version if environment else None), sort_keys=True, separators=(",", ":"))
                cacheable_environment = backend == "mock" or bool(baseline_id or refs)
                if not l2 and not template and cacheable_environment and self.result_cache_entries:
                    if backend == "mock":
                        pins = {json.dumps(dict(backend="mock"), sort_keys=True)}
                    else:
                        candidates = matching_workers(conn, backend=self.backend, kind=kind, required=required,
                                                      policy=environment, profile=profile, requester=requester, now=now,
                                                      stale_seconds=self.worker_stale_seconds, mathlib=mathlib)
                        pins = {pin for worker in candidates if worker["trusted"]
                                if (pin := _worker_environment_pin(worker, dict(backend=self.backend,
                                    baseline_id=baseline_id, kind=kind, required_imports=required,
                                    required_modules=json.dumps(required_modules), overlay_modules=json.dumps(refs))))}
                    # A request that can still route to different images is not content-addressed.
                    if len(pins) == 1:
                        pin = next(iter(pins))
                        pinned_options = json.dumps({**json.loads(options), "environment_pin": json.loads(pin)},
                                                    sort_keys=True, separators=(",", ":"))
                        cached = conn.execute("""SELECT result_json FROM verification_result_cache
                            WHERE baseline_id=? AND canonical_lean_options=? AND source_sha256=?""",
                            (baseline_id or "", pinned_options, source_hash)).fetchone()
                        if cached:
                            self._cache_hits += 1
                            conn.execute("""UPDATE verification_result_cache SET last_access_at=?
                                WHERE baseline_id=? AND canonical_lean_options=? AND source_sha256=?""",
                                (time.time(), baseline_id or "", pinned_options, source_hash))
                            result = VerifyResult(**json.loads(cached["result_json"]))
                            result.cache_hit = True
                            result.duration_ms = result.queue_wait_ms = result.container_startup_ms = result.lean_compile_ms = 0
                            self._cond.notify_all()
                            return result
                        self._cache_misses += 1
                prefix = member + "~" if member is not None else None
                request_key = sha256(json.dumps([
                    source, signature, kind, self.backend, template, allow_sorry, target_module, allowed_imports,
                    required, audit_target, requester, member, refs, profile, replicas, baseline_id,
                    _verification_task.get(), submission,
                ], sort_keys=True).encode())
                existing = None
                if submission:
                    existing = conn.execute("""SELECT job_id,expires_at,blocked_on,status,
                            CASE WHEN json_valid(result_json) THEN json_extract(result_json,'$.retryable') END AS retryable
                        FROM verification_jobs
                        WHERE submission_operation=? AND submission_member_id=? AND submission_agent_id=?
                          AND node_id=? AND submission_lease_epoch=? AND submission_id=?
                          AND submission_request_digest=?
                        ORDER BY rowid DESC LIMIT 1""",
                        (submission["operation"], submission["member_id"], submission["agent_id"],
                         submission["node_id"], submission["lease_epoch"], submission["submission_id"],
                         submission["request_digest"])).fetchone()
                    if existing and (existing["status"] == "EXPIRED" or existing["retryable"]):
                        existing = None
                if not existing:
                    existing = conn.execute("""SELECT job_id,expires_at,blocked_on FROM verification_jobs
                        WHERE expires_at IS NULL AND capacity_request_key=? AND status IN ('QUEUED','CLAIMED','DONE')
                        ORDER BY rowid DESC LIMIT 1""", (request_key,)).fetchone()
                if not submission and prefix and environment:
                    existing = conn.execute("""SELECT job_id,expires_at,blocked_on FROM verification_jobs
                        WHERE instr(job_id,?)=1 AND status IN ('QUEUED','CLAIMED') AND blocked_on!='[]'
                        AND source=? AND kind=? AND backend=? AND expected_signature IS ? AND target_module IS ?
                        AND allowed_imports=? AND required_imports=? AND audit_target IS ? AND priority=?
                        AND trust_tier=? AND allow_sorry=? AND preferred_member_id IS ?
                        AND overlay_modules=? AND overlay_profile IS ? AND required_replicas=? AND baseline_id=?
                        AND task_id IS ? ORDER BY created_at LIMIT 1""",
                        (prefix, source, kind, self.backend, signature, target_module, json.dumps(allowed_imports),
                         required, audit_target, _priority.get(), tier, allow_sorry, requester, json.dumps(refs), profile, replicas,
                         environment.baseline_id, _verification_task.get())).fetchone()
                if existing:
                    job_id, expires_at, blocked = existing[:3]
                    builds = json.loads(blocked)
                    if expires_at is not None:
                        budget = max(0, expires_at - JOB_RECLAIM_GRACE - now)
                else:
                    if member is not None:
                        # A URL-safe namespace keeps ownership durable without changing worker affinity.
                        active = conn.execute("""SELECT count(*) FROM verification_jobs
                            WHERE status IN ('QUEUED','CLAIMED') AND (instr(job_id, ?)=1 OR preferred_member_id=?)""",
                            (prefix, member)).fetchone()[0]
                        if active >= self.max_in_flight_jobs_per_member:
                            raise JobAdmissionRejected("in-flight verification job limit reached for member")
                        job_id = prefix + job_id
                    affinity_until = now if requester is not None else None
                    match = dict(backend=self.backend, kind=kind, requester=requester, now=now,
                                 stale_seconds=self.worker_stale_seconds, mathlib=mathlib)
                    builds = []
                    if not required_modules and (imports or profile is not None) and not any(matching_workers(
                            conn, required=required, policy=policy, profile=profile, **match)):
                        builds = self.queue_module_builds(conn, environment, kind, imports, now, profile=profile, mathlib=mathlib)
                        if not builds:
                            message = (self.template_environment_error(conn, guard.imports) if template else None)
                            result = VerifyResult.failure(backend, message or "No online verifier supports required imports: "
                                                        + ", ".join([*imports, *refs])
                                                        + (f" (overlay toolchain and Mathlib revision {profile})" if profile else ""))
                            result.environment_unavailable = True
                            return result
                        budget += self.build_lease_ttl
                        baseline_id = environment.baseline_id
                    elif template and (error := self.template_environment_error(conn, guard.imports)):
                        return VerifyResult.failure(backend, error)
                    if (requester is not None and self.affinity_grace_seconds > 0
                            and available_own_worker(conn, required=required if imports else None, profile=profile, **match)):
                        affinity_until = now + self.affinity_grace_seconds
                    job_class = job_class_for(kind, source, guard.imports, long_source_bytes=self.long_source_bytes,
                                              long_import_count=self.long_import_count)
                    conn.execute("""INSERT INTO verification_jobs(job_id,kind,job_class,backend,source,expected_signature,
                        allow_sorry,target_module,allowed_imports,required_imports,audit_target,priority,required_replicas,
                        created_at,preferred_member_id,affinity_until,trust_tier,expires_at,baseline_id,blocked_on,
                        overlay_modules,overlay_profile,task_id,node_id,submission_operation,submission_member_id,requires_mathlib,
                        submission_agent_id,submission_lease_epoch,submission_id,submission_request_digest,capacity_request_key,
                        required_profile,required_modules,cache_options,source_sha256)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (job_id, kind, job_class, self.backend, source, signature, allow_sorry, target_module,
                         json.dumps(allowed_imports), required, audit_target, _priority.get(), replicas, now, requester,
                         affinity_until, tier, now + budget + JOB_RECLAIM_GRACE,
                         baseline_id, json.dumps(builds), json.dumps(refs), profile, _verification_task.get(),
                         submission["node_id"] if submission else None,
                         submission["operation"] if submission else None,
                         submission["member_id"] if submission else None, int(mathlib),
                         submission["agent_id"] if submission else None,
                         submission["lease_epoch"] if submission else None,
                         submission["submission_id"] if submission else None,
                         submission["request_digest"] if submission else None, request_key, required_profile,
                         json.dumps(required_modules), options, source_hash))
            deadline = time.monotonic() + budget
            self._cond.notify_all()
            while True:
                with self.db.transaction() as conn:
                    job = conn.execute("SELECT status,result_json,lease_expires_at,expires_at FROM verification_jobs WHERE job_id=?",
                                       (job_id,)).fetchone()
                    if job["status"] in ("DONE", "FAILED", "EXPIRED"):
                        return VerifyResult(**json.loads(job["result_json"]))
                    remaining = deadline - time.monotonic()
                    if job["expires_at"] is None and job["result_json"] is not None and (
                            job["status"] == "QUEUED" or self._closed or remaining <= 0):
                        attempt = conn.execute("""SELECT env_result_json FROM verification_attempts
                            WHERE job_id=? AND execution_class='ENV_FAULT' AND env_result_json IS NOT NULL
                            ORDER BY epoch DESC LIMIT 1""", (job_id,)).fetchone()
                        return unavailable_capacity(VerifyResult(**json.loads(attempt[0])))
                    if builds and job["status"] == "QUEUED":
                        failed = conn.execute("""SELECT module,diagnostic FROM module_build_jobs
                            WHERE build_key IN (SELECT value FROM json_each(?)) AND status='FAILED' LIMIT 1""",
                                              (json.dumps(builds),)).fetchone()
                        if failed:
                            result = apply_execution_class(
                                VerifyResult.failure(backend, f"Module build failed for {failed[0]}: {failed[1]}"))
                            conn.execute("""UPDATE verification_jobs SET status='FAILED',source='',completed_at=?,
                                result_json=?,execution_class=? WHERE job_id=?""",
                                         (time.time(), json.dumps(result.receipt()), result.execution_class, job_id))
                            return result
                    if self._closed or remaining <= 0:
                        msg = ("remote verifier closed" if self._closed else
                               "remote verification timed out (no verifier completed job in time)")
                        result = finish_verification_failure(conn, job_id, time.time(), backend, msg)
                        self._cond.notify_all()
                        return unavailable_capacity(result) if result.execution_class == "ENV_FAULT" else result
                if job["lease_expires_at"] is not None:
                    remaining = min(remaining, job["lease_expires_at"] - time.time())
                if remaining <= 0:
                    self.db.reclaim_expired_verification_jobs(cooldown_seconds=self.lease_cooldown_seconds)
                # Recovered submissions can be completed by a Host with its own
                # SQLite connection and condition variable.
                if submission:
                    remaining = min(remaining, 1)
                self._cond.wait(max(0.05, remaining))

    def record_heartbeat(self, worker_id, *, member_id=None, trusted: bool, backend, max_concurrency=1, active_jobs=0,
                         capabilities=None, worker_version="unknown"):
        if not isinstance(worker_version, str) or len(worker_version.encode()) > 40:
            raise ValueError("worker_version must be a string of at most 40 bytes")
        worker_version = worker_version.strip() or "unknown"
        if not worker_version.isprintable():
            raise ValueError("invalid worker_version")
        worker_identity(worker_id, backend)
        # The version is self-reported, so this only rejects values that cannot be a release at all.
        # A version above the Host's is accepted on purpose: nothing trusts a higher worker_version,
        # while rejecting it would strand canary workers during a rolling upgrade.
        if backend == "lean" and worker_version != "unknown" and parse_semver(worker_version) is None:
            raise ValueError("lean worker_version must be a release version such as 2.11.0")
        if (type(max_concurrency) is not int or type(active_jobs) is not int
                or not 1 <= max_concurrency < 2**63 or not 0 <= active_jobs <= max_concurrency
                or (capabilities is not None and not isinstance(capabilities, dict))):
            raise ValueError("invalid worker capacity or capabilities")
        capabilities = module_capabilities(capabilities)
        selfcheck = validate_selfcheck(capabilities.pop("selfcheck")) if "selfcheck" in capabilities else None
        if capabilities.get("selfcheck_sandbox", "none") not in ("none", "bwrap", "docker"):
            raise ValueError("invalid self-check sandbox")
        for field in ("selfcheck_l2_toolchain", "selfcheck_l2_mathlib_rev"):
            if not valid_module_metadata(capabilities.get(field)):
                raise ValueError(f"invalid {field}")
        running_probe = capabilities.pop("selfcheck_running", None)
        starting_probe = capabilities.pop("selfcheck_start", False)
        if type(starting_probe) is not bool or (starting_probe and selfcheck is None):
            raise ValueError("invalid self-check start")
        for value in (running_probe, capabilities.get("selfcheck_instance")):
            if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value)):
                raise ValueError("invalid self-check round or instance ID")
        certificate_image_id = capabilities.get("selfcheck_certificate_image_id")
        if certificate_image_id is not None and (not isinstance(certificate_image_id, str)
                                                  or not IMAGE_ID.fullmatch(certificate_image_id)):
            raise ValueError("invalid self-check certificate image ID")
        profiles = capabilities.get("overlay_profiles", {})
        if (not isinstance(profiles, dict) or not profiles.keys() <= set(KINDS)
                or any(not isinstance(profile, str) or len(profile) > 1024 for profile in profiles.values())):
            raise ValueError("invalid overlay profiles")
        cached = capabilities.get("cached_overlays", [])
        if (not isinstance(cached, list) or len(cached) > 256
                or any(not isinstance(ref, str) or len(ref) > 245 or not MODULE_REF.fullmatch(ref)
                       for ref in cached)):
            raise ValueError("invalid cached overlays")
        declared_classes = capabilities.get("classes")
        if declared_classes is not None and (not isinstance(declared_classes, list) or not declared_classes
                                             or any(c not in JOB_CLASSES for c in declared_classes)):
            raise ValueError("invalid verifier job classes")
        if "reserve_short_slot" in capabilities and type(capabilities["reserve_short_slot"]) is not bool:
            raise ValueError("reserve_short_slot must be boolean")
        # basic/heavy authorization is independent of overlay toolchain profiles.
        # Never persist worker-supplied Host authorization fields.
        capabilities.pop("profile_inventory_at", None)
        pressure = capabilities.get("memory_pressure")
        if "memory_pressure" in capabilities and (not isinstance(pressure, dict) or type(pressure.get("paused")) is not bool):
            raise ValueError("invalid verifier memory pressure")
        if "profile" in capabilities:
            if capabilities["profile"] not in ("basic", "heavy"):
                raise ValueError("invalid verifier profile")
            if backend == "lean" and self.admission_policy:
                environment = self.policy().authorized_environment(
                    worker_id, member_id, capabilities, kind="L1")
                if environment is None or capabilities["profile"] != environment["profile"]:
                    raise PermissionError("worker profile does not match operator authorization")
            elif capabilities["profile"] != "basic":
                raise PermissionError("extended profiles require an operator policy")
        batch = capabilities.pop("inventory_batch", None)
        if not trusted and not member_id:
            raise PermissionError("draft verifier requires a member identity")
        with self._cond, self.db.transaction() as conn:
            now = time.time()
            conn.execute("DELETE FROM verifier_inventory_parts WHERE expires_at<=?", (now,))
            _bind_worker_owner(conn, worker_id, member_id, now)
            instance = capabilities.get("selfcheck_instance") if selfcheck else None
            prior = conn.execute("""SELECT selfcheck_interval,last_heartbeat_at,worker_version,backend,capabilities FROM verifier_workers
                WHERE worker_id=?""", (worker_id,)).fetchone()
            current = worker_generation(conn, worker_id)
            response = dict(ok=True, worker_id=worker_id, server_time=now, host_version=__version__,
                            update_available=is_newer_version(worker_version, __version__), target_tag=f"v{__version__}")
            if current and ((instance is None and prior and prior["selfcheck_interval"] is not None)
                            or conn.execute("""SELECT 1 FROM verifier_worker_instances
                                WHERE worker_id=? AND instance_id=? AND generation<?""",
                                            (worker_id, instance, current["generation"])).fetchone()):
                return dict(response, selfcheck_generation=current["generation"], selfcheck_retired=True)
            # Keep the incumbent and replacement uploads independent.
            offset = MAX_INVENTORY_PARTS if instance is not None else 0
            if batch is None:
                _clear_inventory_parts(conn, worker_id, offset)
            elif not _stage_inventory(conn, batch, capabilities, worker_id, member_id, backend, trusted, now, offset):
                return dict(ok=True, worker_id=worker_id, server_time=now, inventory_batch=batch["id"])
            _restore_unscanned_images(conn, capabilities, worker_id, member_id, backend)
            policy = self.policy() if selfcheck and self.admission_policy else None
            plan = probe_plan(capabilities, backend, policy)
            handoff_challenge = None
            if (instance and prior and prior["selfcheck_interval"] is None
                    and prior["backend"] == backend and prior["worker_version"] != "unknown"
                    and (prior["last_heartbeat_at"] > now - self.worker_stale_seconds
                         or conn.execute("SELECT 1 FROM verifier_legacy_handoffs WHERE worker_id=?", (worker_id,)).fetchone())):
                legacy_caps = json.loads(prior["capabilities"])
                required_paths = {"L1"}
                if "L1_MATHLIB" in plan and (legacy_caps.get("mathlib_available") or legacy_caps.get("mathlib_rev")):
                    required_paths.add("L1_MATHLIB")
                if "L2" in plan and "L2" in worker_kinds(backend, prior["worker_version"], legacy_caps.get("kinds")):
                    required_paths.add("L2")
                handoff_challenge, pending = legacy_handoff(conn, worker_id, now, selfcheck[1], plan,
                                                            running_probe, starting_probe, required_paths)
                if pending:
                    return dict(response, **pending)
            generation, retired = register_worker_instance(conn, worker_id, instance, selfcheck[0] if selfcheck else None)
            if retired:
                return dict(response, selfcheck_generation=generation, selfcheck_retired=True)
            if capabilities.get("trusted_module_profiles") is True:
                capabilities["profile_inventory_at"] = now
            self._coverage_cache.clear()
            updated = conn.execute("""INSERT INTO verifier_workers(worker_id,member_id,backend,max_concurrency,
                active_jobs,capabilities,last_heartbeat_at,worker_version,trusted) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(worker_id)
                DO UPDATE SET trusted=excluded.trusted,backend=excluded.backend,max_concurrency=excluded.max_concurrency,
                active_jobs=excluded.active_jobs,capabilities=excluded.capabilities,worker_version=excluded.worker_version,
                last_heartbeat_at=excluded.last_heartbeat_at WHERE member_id IS excluded.member_id""",
                (worker_id, member_id, backend, max_concurrency, active_jobs, json.dumps(capabilities or {}), now, worker_version, trusted))
            if not updated.rowcount:
                raise ValueError("worker_id registered to another member")
            if handoff_challenge:
                conn.execute("UPDATE verifier_workers SET selfcheck_challenge=? WHERE worker_id=?",
                             (json.dumps(handoff_challenge), worker_id))
            if instance:
                conn.execute("DELETE FROM verifier_legacy_handoffs WHERE worker_id=?", (worker_id,))
            probe, events = record_selfcheck(conn, worker_id, now, selfcheck, self.health_policy,
                                             plan, running_probe, starting_probe)
            if generation is not None:
                probe["selfcheck_generation"] = generation
            prune_stale_idle_workers(conn, now, self.worker_stale_seconds)
            self._cond.notify_all()
        for event in events:
            log_event(event)
        return dict(response, **probe)

    def set_worker_cooldown(self, worker_id, duration_seconds, reason, *, actor, scope="worker"):
        worker_identity(worker_id, self.backend)
        if scope not in ("worker", "member"):
            raise ValueError("cooldown scope must be worker or member")
        if duration_seconds is not None and (type(duration_seconds) is not int or not 1 <= duration_seconds <= 86400):
            raise ValueError("cooldown duration must be 1 to 86400 seconds or null")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 240 or not reason.isprintable():
            raise ValueError("cooldown reason must be 1 to 240 printable characters")
        with self._cond, self.db.transaction() as conn:
            now = time.time()
            worker = conn.execute("SELECT cooldown_until,member_id FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()
            if worker is None:
                raise KeyError(worker_id)
            until = now + duration_seconds if duration_seconds is not None else None
            previous = worker["cooldown_until"]
            details = {}
            if scope == "member":
                member_id = worker["member_id"]
                if member_id is None:
                    raise ValueError("member cooldown requires a member-scoped worker")
                row = conn.execute("SELECT until FROM verifier_member_cooldowns WHERE member_id=?", (member_id,)).fetchone()
                previous = row[0] if row else None
                conn.execute("""INSERT INTO verifier_member_cooldowns(member_id,until,reason,reset_at) VALUES(?,?,?,?)
                    ON CONFLICT(member_id) DO UPDATE SET until=excluded.until,reason=excluded.reason,reset_at=excluded.reset_at""",
                             (member_id, until, "MANUAL" if until else None, now))
                details = dict(scope=scope, member_id=member_id)
            else:
                conn.execute("""UPDATE verifier_workers SET cooldown_until=?,manual_cooldown_until=?,cooldown_reason=?,cooldown_note=?,env_streak=0,
                    cooldown_level=0,health_reset_at=?,expired_leases=0 WHERE worker_id=?""",
                             (until, until, "MANUAL" if until is not None else None, reason.strip() if until else None, now, worker_id))
            event = record_event(conn, worker_id, now, "MANUAL_COOLDOWN" if until else "MANUAL_RELEASE", reason.strip(),
                                 actor=actor, until=until, previous_until=previous, **details)
            self._cond.notify_all()
        log_event(event)
        return event

    def allow_legacy_worker(self, worker_id, reason, *, actor):
        worker_identity(worker_id, self.backend)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 240 or not reason.isprintable():
            raise ValueError("legacy fallback reason must be 1 to 240 printable characters")
        with self._cond, self.db.transaction() as conn:
            updated = conn.execute("""UPDATE verifier_workers SET selfcheck_interval=NULL,selfcheck_state=NULL,
                selfcheck_challenge=NULL,selfcheck_id=NULL,selfcheck_at=NULL,selfcheck_due_at=NULL,
                selfcheck_ok=NULL,selfcheck_result=NULL WHERE worker_id=?""", (worker_id,))
            if not updated.rowcount:
                raise KeyError(worker_id)
            event = record_event(conn, worker_id, time.time(), "SELFCHECK_LEGACY_ALLOWED", reason.strip(), actor=actor)
            self._cond.notify_all()
        log_event(event)
        return event

    def worker_health_events(self, after=None):
        with self.db.transaction(write=False) as conn:
            if after is None:
                rows = conn.execute("SELECT id,payload FROM verifier_health_events ORDER BY id DESC LIMIT 100")
            else:
                rows = conn.execute("SELECT id,payload FROM verifier_health_events WHERE id>? ORDER BY id LIMIT 100", (after,))
            return [dict(json.loads(row["payload"]), id=row["id"]) for row in rows]

    def _build_candidate(self, conn, policy, kind, imports, now, *, profile=None, mathlib=False):
        if policy is None:
            return None
        field = "l2_modules" if kind == "L2" else "modules"
        candidates = []
        for worker in conn.execute(f"""SELECT * FROM verifier_workers AS worker WHERE backend=:backend AND trusted=1
                AND last_heartbeat_at>=:cutoff AND {dispatch_health(kind=':kind', mathlib=':mathlib')} ORDER BY worker_id""",
                                   dict(backend=self.backend, cutoff=now - self.worker_stale_seconds, now=now, kind=kind, mathlib=mathlib)):
            caps = json.loads(worker["capabilities"])
            image = caps.get(field + "_image")
            if (caps.get("build") is not True or caps.get("only_own") or image not in policy.images
                    or caps.get(field + "_baseline_id") != policy.baseline_id or field not in caps
                    or (profile is not None and caps.get("overlay_profiles", {}).get(kind) != profile)
                    or kind not in worker_kinds(self.backend, worker["worker_version"], caps.get("kinds"))
                    or "LONG" not in caps.get("classes", JOB_CLASSES)
                    or (caps.get("reserve_short_slot") and worker["max_concurrency"] < 2)):
                continue
            available = set(caps[field])
            built = set(caps.get(BUILD_FIELDS[field], ()))
            if any("@" in item and item.partition("@")[0] in available and item not in built for item in imports):
                continue
            missing = sorted({item.partition("@")[0] for item in imports} - available)
            if missing:
                candidates.append((len(missing), worker["worker_id"], image, missing))
        return min(candidates) if candidates else None

    def queue_module_builds(self, conn, policy, kind, imports, now, *, profile=None, mathlib=False):
        candidate = self._build_candidate(conn, policy, kind, imports, now, profile=profile, mathlib=mathlib)
        if candidate is None:
            return []
        field = "l2_modules" if kind == "L2" else "modules"
        _, worker, image, missing = candidate
        keys = []
        for module in missing:
            key = module_build_key(self.backend, module, worker, image, policy.baseline_id, field)
            conn.execute("""INSERT INTO module_build_jobs(build_key,module,backend,assigned_worker,image,baseline_id,
                        inventory_field,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(build_key)
                        DO UPDATE SET status='QUEUED',attempts=0,updated_at=excluded.updated_at
                        WHERE module_build_jobs.status='DONE'""",
                         (key, module, self.backend, worker, image, policy.baseline_id, field, now, now))
            keys.append(key)
        return keys

    def _can_take_long(self, conn, worker_id, now, kind='L1'):
        return conn.execute(f"""SELECT 1 FROM verifier_workers AS worker WHERE worker_id=:worker
            AND {dispatch_health(kind=':kind')} AND {WORKER_HAS_SLOT.format(now=':now', reserve=LONG_RESERVE)}""",
                            dict(worker=worker_id, now=now, kind=kind)).fetchone() is not None

    def claim_module_build(self, worker_id, *, backend, member_id=None, trusted, wait_seconds=0, instance_id=None):
        worker_identity(worker_id, backend)
        if not trusted:
            raise PermissionError("trusted module builder required")
        if type(wait_seconds) not in (float, int) or not 0 <= wait_seconds <= 30:
            raise ValueError("invalid build claim wait")
        deadline = time.monotonic() + wait_seconds
        with self._cond:
            while not self._closed:
                self.db.reclaim_expired_module_builds()
                build = self._claim_build_once(worker_id, member_id, backend, instance_id)
                remaining = deadline - time.monotonic()
                if build["build"] or remaining <= 0:
                    return build
                self._cond.wait(min(remaining, self.build_lease_ttl))
        return {"build": None}

    def _reassign_blocked_builds(self, conn, worker_id, caps, policy, kind, now):
        if not self._can_take_long(conn, worker_id, now, kind):
            return
        field = "l2_modules" if kind == "L2" else "modules"
        image = caps.get(field + "_image")
        if (not isinstance(image, str) or image not in policy.images or field not in caps
                or caps.get(field + "_baseline_id") != policy.baseline_id):
            return
        modules = set(caps[field])
        builds = set(caps.get(BUILD_FIELDS[field], ()))
        pending = conn.execute(f"""SELECT b.* FROM module_build_jobs b
            WHERE b.status='QUEUED' AND b.assigned_worker<>:worker AND b.attempts<3 AND b.backend=:backend
            AND b.inventory_field=:field AND b.image=:image AND b.baseline_id=:baseline
            AND (NOT EXISTS(SELECT 1 FROM verifier_workers worker WHERE worker.worker_id=b.assigned_worker
                           AND worker.last_heartbeat_at>=:cutoff AND {dispatch_health(kind=':kind')})
                 OR b.diagnostic!='')
            ORDER BY b.created_at,b.build_key""",
            dict(worker=worker_id, backend=self.backend, field=field, image=image, baseline=policy.baseline_id,
                 cutoff=now-self.worker_stale_seconds, now=now, kind=kind)).fetchall()
        for build in pending:
            if build["diagnostic"]:
                failed = VerifyResult.failure(self.backend, build["diagnostic"])
                failed.compiler_checked = True
                runtime_fault = apply_execution_class(failed).execution_class == "ENV_FAULT"
                if not runtime_fault and conn.execute(f"""SELECT 1 FROM verifier_workers worker
                        WHERE worker.worker_id=:worker AND worker.last_heartbeat_at>=:cutoff
                        AND {dispatch_health(kind=':kind')}""",
                        dict(worker=build["assigned_worker"], cutoff=now-self.worker_stale_seconds,
                             now=now, kind=kind)).fetchone():
                    continue
            move = {build["build_key"]}
            parents = conn.execute("""SELECT required_imports,blocked_on,overlay_profile FROM verification_jobs
                WHERE status='QUEUED' AND ? IN (SELECT value FROM json_each(blocked_on))""",
                (build["build_key"],)).fetchall()
            for parent in parents:
                if parent["overlay_profile"] is not None and caps.get("overlay_profiles", {}).get(kind) != parent["overlay_profile"]:
                    break
                siblings = dict(conn.execute("""SELECT module,build_key FROM module_build_jobs WHERE
                    status='QUEUED' AND assigned_worker=? AND inventory_field=? AND image=? AND baseline_id=?
                    AND build_key IN (SELECT value FROM json_each(?))""",
                    (build["assigned_worker"], field, image, policy.baseline_id, parent["blocked_on"])))
                for required in json.loads(parent["required_imports"]):
                    module, pin, _ = required.partition("@")
                    if module in modules and (not pin or required in builds):
                        continue
                    if module not in siblings:
                        break
                    move.add(siblings[module])
                else:
                    continue
                break
            else:
                # The key and all parent references stay stable across the handoff.
                conn.execute("""UPDATE module_build_jobs SET assigned_worker=?,updated_at=? WHERE status='QUEUED'
                    AND assigned_worker=? AND build_key IN (SELECT value FROM json_each(?))""",
                    (worker_id, now, build["assigned_worker"], json.dumps(sorted(move))))

    def _claim_build_once(self, worker_id, member_id, backend, instance_id):
        with self.db.transaction() as conn:
            if not worker_instance_can_claim(conn, worker_id, instance_id):
                return {"build": None}
            now = time.time()
            worker = conn.execute("""SELECT capabilities,worker_version FROM verifier_workers WHERE worker_id=? AND trusted=1
                                 AND member_id IS ? AND backend=?""", (worker_id, member_id, backend)).fetchone()
            caps = json.loads(worker[0]) if worker else {}
            if caps.get("build") is not True or caps.get("only_own"):
                raise ValueError("worker did not declare module build support")
            if "LONG" not in caps.get("classes", JOB_CLASSES) or not self.admission_policy:
                return {"build": None}
            schedule = broadcasts.policy(conn)
            if schedule["mode"] == "pause":
                return {"build": None}
            policy = self.policy()
            kinds = worker_kinds(backend, worker["worker_version"], caps.get("kinds"))
            for kind in ("L1", "L2"):
                if kind in kinds:
                    self._reassign_blocked_builds(conn, worker_id, caps, policy, kind, now)
            row = conn.execute(f"""UPDATE module_build_jobs SET status='CLAIMED',worker_id=?,lease_epoch=lease_epoch+1,
                lease_expires_at=?,attempts=attempts+1,updated_at=? WHERE build_key=(SELECT build_key FROM
                module_build_jobs WHERE status='QUEUED' AND assigned_worker=? AND backend=? AND baseline_id=?
                AND (? IS NULL OR EXISTS(SELECT 1 FROM verification_jobs j,json_each(j.blocked_on) dep
                    WHERE j.task_id=? AND j.status='QUEUED' AND dep.value=module_build_jobs.build_key))
                AND (CASE WHEN inventory_field='l2_modules' THEN 'L2' ELSE 'L1' END) IN (SELECT value FROM json_each(?))
                AND image IN (SELECT value FROM json_each(?)) AND image=json_extract(?, '$.' || inventory_field || '_image')
                AND baseline_id=json_extract(?, '$.' || inventory_field || '_baseline_id')
                AND EXISTS(SELECT 1 FROM verifier_workers worker WHERE worker.worker_id=?
                    AND {dispatch_health('?', "CASE WHEN inventory_field='l2_modules' THEN 'L2' ELSE 'L1' END")}
                    AND {WORKER_HAS_SLOT.format(now='?', reserve=LONG_RESERVE)})
                ORDER BY created_at,rowid LIMIT 1) RETURNING *""", (worker_id, now+self.build_lease_ttl, now, worker_id,
                backend, policy.baseline_id, schedule["task_id"], schedule["task_id"],
                json.dumps(kinds), json.dumps(sorted(policy.images)), worker[0], worker[0], worker_id, *([now] * 6))).fetchone()
            if row:
                conn.execute("UPDATE verifier_workers SET active_jobs=MIN(max_concurrency,active_jobs+1) WHERE worker_id=?",
                             (worker_id,))
            return {"build": dict(row, lease_ttl=self.build_lease_ttl) if row else None}

    def _active_build(self, conn, build_key, worker_id, epoch, member, trusted, now):
        if not trusted:
            raise PermissionError("trusted module builder required")
        row = conn.execute("""SELECT b.*,w.capabilities FROM module_build_jobs b JOIN verifier_workers w
            ON b.worker_id=w.worker_id WHERE b.build_key=? AND b.status='CLAIMED' AND b.worker_id=?
            AND b.lease_epoch=? AND b.lease_expires_at>? AND w.trusted=1 AND w.member_id IS ?""",
                           (build_key, worker_id, epoch, now, member)).fetchone()
        if row is None:
            raise LeaseConflict("active module build lease required")
        policy = self.policy()
        if row["baseline_id"] != policy.baseline_id or row["image"] not in policy.images:
            raise PermissionError("module build baseline is no longer approved")
        return row

    def heartbeat_module_build(self, build_key, *, worker_id, lease_epoch, member_id=None, trusted):
        with self.db.transaction() as conn:
            now = time.time()
            self._active_build(conn, build_key, worker_id, lease_epoch, member_id, trusted, now)
            conn.execute("UPDATE module_build_jobs SET lease_expires_at=? WHERE build_key=?",
                         (now + self.build_lease_ttl, build_key))
        return {"ok": True}

    def complete_module_build(self, build_key, *, worker_id, lease_epoch, ok, diagnostic="", member_id=None, trusted):
        if type(ok) is not bool or not isinstance(diagnostic, str) or len(diagnostic.encode()) > 8192:
            raise ValueError("invalid module build result")
        with self._cond, self.db.transaction() as conn:
            now = time.time()
            row = self._active_build(conn, build_key, worker_id, lease_epoch, member_id, trusted, now)
            if ok:
                caps = json.loads(row["capabilities"])
                field = row["inventory_field"]
                if (row["module"] not in caps.get(field, ()) or row["image"] != caps.get(field + "_image")
                        or row["baseline_id"] != caps.get(field + "_baseline_id")):
                    ok, diagnostic = False, "updated baseline inventory does not contain the built module"
            if ok:
                # One by-name build can serve multiple waiting jobs with different pins.
                builds = set(caps.get(BUILD_FIELDS[field], ()))
                for job in conn.execute("""SELECT job_id,required_imports,kind FROM verification_jobs
                        WHERE status='QUEUED' AND ? IN (SELECT value FROM json_each(blocked_on))""", (build_key,)):
                    required = json.loads(job["required_imports"])
                    if any(ref.startswith(row["module"] + "@") and ref not in builds for ref in required):
                        backend = "docker" if job["kind"] == "L2" else self.backend
                        result = VerifyResult.failure(backend, f"Built {row['module']} differs from its audited static build")
                        conn.execute("""UPDATE verification_jobs SET status='FAILED',source='',completed_at=?,result_json=?
                                        WHERE job_id=?""", (now, json.dumps(result.receipt()), job["job_id"]))
            status = "DONE" if ok else ("QUEUED" if row["attempts"] < 3 else "FAILED")
            conn.execute("""UPDATE module_build_jobs SET status=?,worker_id=NULL,lease_expires_at=NULL,
                diagnostic=?,updated_at=? WHERE build_key=?""", (status, diagnostic[:4096], now, build_key))
            self._cond.notify_all()
        return {"ok": True}

    def _wait_for_cooldown(self, worker_id, member_id, claim_id, started, deadline,
                           stop_waiting, stop_cooldown_waiting):
        response = {"job": None}
        while not self._closed:
            if stop_waiting is not None and stop_waiting():
                return response
            with self.db.transaction(write=False) as conn:
                now = time.time()
                circuit = _circuit_check(conn, worker_id, member_id, now, self.shared_sampling_settings[4],
                                         admission_enabled=bool(self.admission_policy))
                if circuit is not None:
                    row = _member_circuit(conn, member_id) or conn.execute(
                        "SELECT cooldown_until FROM verifier_consistency WHERE worker_id=?", (worker_id,)).fetchone()
                    return {"job": None, "cooldown_until": row["cooldown_until"], "cooldown_reason": "WORKER_CIRCUIT_OPEN"}
                # An idempotent claim can renew only its original active lease.
                if claim_id is not None and conn.execute("""SELECT 1 FROM verification_jobs WHERE worker_id=?
                        AND worker_member_id IS ? AND claim_id=? AND status='CLAIMED' AND lease_expires_at>?""",
                        (worker_id, member_id, claim_id, time.time())).fetchone():
                    return None
                effective = "max(COALESCE(cooldown_until,0), COALESCE(manual_cooldown_until,0))"
                cooling = conn.execute(f"""SELECT {effective} AS until,cooldown_reason FROM verifier_workers
                    WHERE worker_id=? AND member_id IS ?
                    UNION ALL SELECT until,reason FROM verifier_member_cooldowns
                    WHERE {member_cooldown_scope('?', '?')}
                    ORDER BY until DESC LIMIT 1""", (worker_id, member_id, member_id, worker_id)).fetchone()
            if cooling is None or (cooling["until"] or 0) <= time.time():
                return None
            response = {"job": None, "cooldown_until": cooling["until"]}
            reason = cooling["cooldown_reason"] or ""
            if reason.startswith("ENV_FAULT_"):
                response["cooldown_reason"] = reason
            if stop_cooldown_waiting is not None and stop_cooldown_waiting():
                return response
            # HTTP callers with a short poll still back off, including released clients.
            end = max(deadline, started + COOLDOWN_FLOOR_SECONDS) if stop_waiting is not None else deadline
            remaining = end - time.monotonic()
            if remaining <= 0:
                return response
            self._cond.wait(min(remaining, max(0, cooling["until"] - time.time())))
        return response

    def _claim_environments(self, policy, worker, kinds, now):
        caps = json.loads(worker["capabilities"])
        if not policy or caps.get("profile_inventory_at", 0) < now - self.worker_stale_seconds:
            return []
        return [dict(environment, kind=kind) for kind in kinds if (environment :=
                policy.authorized_environment(worker["worker_id"], worker["member_id"], caps, kind=kind)) is not None]

    def _has_fresh_alternative(self, conn, job, worker_id, now, policy):
        for worker in matching_workers(conn, backend=job["backend"], kind=job["kind"],
                                       required=job["required_imports"], requester=job["preferred_member_id"],
                                       now=now, stale_seconds=self.worker_stale_seconds, policy=policy,
                                       profile=job["overlay_profile"], mathlib=job["requires_mathlib"]):
            other, owner = worker["worker_id"], worker["member_id"]
            if other == worker_id:
                continue
            if job["job_class"] not in self._declared_classes(conn, other):
                continue
            personal = bool(worker["only_own"] or not worker["trusted"])
            baseline = None
            if personal and not worker["only_own"] and policy and policy.has_current_grant(conn, owner, other, now):
                baseline = policy.baseline_id
                personal = False
            if personal and not owner:
                continue
            query, params = eligible_jobs(other, owner, job["backend"], [job["kind"]], [job["job_class"]],
                                          now, personal, baseline, policy, job_id=job["job_id"],
                                          require_audit=self.trusted_modules is not None,
                                          environments=self._claim_environments(policy, worker, [job["kind"]], now))
            if conn.execute("SELECT 1 " + query, params).fetchone():
                return True
        return False

    def _replay_claim(self, conn, worker_id, member_id, claim_id, backend, kinds, classes, only_own, trusted, session, now):
        if claim_id is None:
            return None
        previous = conn.execute("""SELECT * FROM verification_jobs WHERE worker_id=? AND claim_id=?
            AND status='CLAIMED' AND lease_expires_at>?""", (worker_id, claim_id, now)).fetchone()
        if previous is None:
            return None
        self._active_job(conn, previous["job_id"], worker_id, previous["lease_epoch"],
                         member_id, now, trusted, session)
        if (previous["backend"] != backend or previous["kind"] not in kinds or previous["job_class"] not in classes
                or (only_own and (previous["trust_tier"] != "DRAFT" or previous["preferred_member_id"] != member_id))):
            raise LeaseConflict("claim request changed")
        conn.execute("UPDATE verification_jobs SET lease_expires_at=? WHERE job_id=?",
                     (now + self.job_lease_ttl, previous["job_id"]))
        mark_job_submission(conn, previous["job_id"], "RUNNING")
        lease_pin = conn.execute("""SELECT environment_pin FROM verification_attempts
            WHERE job_id=? AND epoch=?""", (previous["job_id"], previous["lease_epoch"])).fetchone()[0]
        return self._claim_response(previous, now, lease_pin)

    def claim_job(self, worker_id, *, member_id=None, trusted: bool, backend, kinds=BASE_KINDS, wait_seconds=0,
                  only_own=False, session=None, claim_id=None, stop_waiting=None, stop_cooldown_waiting=None, classes=None,
                  instance_id=None):
        worker_identity(worker_id, backend)
        kinds, classes = claim_filters(kinds, classes)
        if type(wait_seconds) not in (float, int) or not 0 <= wait_seconds <= 30:
            raise ValueError("wait_seconds must be between 0 and 30")
        if type(only_own) is not bool:
            raise ValueError("only_own must be boolean")
        if claim_id is not None and (not isinstance(claim_id, str) or not 1 <= len(claim_id) <= 128
                                     or not claim_id.isprintable()):
            raise ValueError("claim_id must be a printable string of at most 128 characters")
        only_own = only_own or (not trusted and session is None)
        if session is not None and backend != "lean":
            raise ValueError("admitted workers use the Lean backend")
        if only_own and not member_id:
            raise ValueError("only_own requires a member-scoped token")
        requested_kinds = kinds
        started = time.monotonic()
        deadline = started + wait_seconds
        with self._cond:
            blocked = self._wait_for_cooldown(worker_id, member_id, claim_id, started, deadline,
                                                  stop_waiting, stop_cooldown_waiting)
            if blocked is not None:
                return blocked
            with self.db.transaction() as conn:
                now = time.time()
                if not trusted and _circuit_check(conn, worker_id, member_id, now, admission_enabled=bool(self.admission_policy)) is not None:
                    raise PermissionError("shared verifier member circuit is open")
                if session is not None:
                    self.policy().authorize(conn, session, member_id, worker_id, now, claiming=True)
                _bind_worker_owner(conn, worker_id, member_id, now)
                denied = instance_claim_denial(conn, worker_id, instance_id)
                replay = self._replay_claim(conn, worker_id, member_id, claim_id, backend, requested_kinds, classes,
                                            only_own, trusted, session, now)
                if replay is not None:
                    return replay
                if denied is not None:
                    return denied
                touched = conn.execute("""INSERT INTO verifier_workers(worker_id,member_id,backend,last_heartbeat_at,trusted)
                    VALUES(?,?,?,?,?) ON CONFLICT(worker_id) DO UPDATE SET last_heartbeat_at=excluded.last_heartbeat_at,
                    trusted=excluded.trusted,backend=excluded.backend,
                    capabilities=CASE WHEN verifier_workers.backend=excluded.backend THEN verifier_workers.capabilities
                                      ELSE '{}' END,
                    worker_version=CASE WHEN verifier_workers.backend=excluded.backend THEN verifier_workers.worker_version
                                        ELSE 'unknown' END
                    WHERE member_id IS excluded.member_id RETURNING worker_id""",
                    (worker_id, member_id, backend, time.time(), trusted))
                if touched.fetchone() is None:
                    raise ValueError("worker_id registered to another member")
                self._claim_capabilities(conn, worker_id, backend, requested_kinds)
            while not self._closed:
                blocked = self._wait_for_cooldown(worker_id, member_id, claim_id, started, deadline,
                                                  stop_waiting, stop_cooldown_waiting)
                if blocked is not None:
                    return blocked
                self.db.reclaim_expired_verification_jobs(cooldown_seconds=self.lease_cooldown_seconds)
                with self.db.transaction() as conn:
                    now = time.time()
                    if not trusted and _circuit_check(conn, worker_id, member_id, now, admission_enabled=bool(self.admission_policy)) is not None:
                        raise PermissionError("shared verifier member circuit is open")
                    grant = (self.policy().authorize(conn, session, member_id, worker_id, now, claiming=True)
                             if session is not None else None)
                    denied = instance_claim_denial(conn, worker_id, instance_id)
                    replay = self._replay_claim(conn, worker_id, member_id, claim_id, backend, requested_kinds, classes,
                                                only_own, trusted, session, now)
                    if replay is not None:
                        return replay
                    if denied is not None:
                        return denied
                    kinds, heartbeat_own, heartbeat_trusted = self._claim_capabilities(conn, worker_id, backend, requested_kinds)
                    effective_classes = [c for c in classes if c in self._declared_classes(conn, worker_id)]
                    if not effective_classes:
                        return {"job": None}
                    personal = only_own or heartbeat_own or (grant is None and not heartbeat_trusted)
                    if personal and not member_id:
                        raise ValueError("only_own requires a member-scoped token")
                    worker = dict(conn.execute("SELECT * FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone())
                    statuses = [capability_status(worker, "L2" if kind == "L2" else "L1", now) for kind in kinds]
                    if any(kind in ("L1", "AXIOMS") for kind in kinds) and capability_status(
                            worker, "L1_MATHLIB", now) == "HEALTHY":
                        statuses.append("HEALTHY")
                    if all(status.startswith("SELFCHECK_") for status in statuses):
                        return {"job": None, "health_status": statuses[0]}
                    schedule = broadcasts.policy(conn, now)
                    if schedule["mode"] == "pause":
                        return {"job": None}
                    current_policy = self.policy() if self.admission_policy else None
                    claim_args = (worker_id, member_id, backend, kinds, effective_classes, now, personal,
                                  grant['baseline_id'] if grant else None, current_policy)
                    options = dict(task_id=schedule["task_id"], require_audit=self.trusted_modules is not None,
                                   environments=self._claim_environments(current_policy, worker, kinds, now))
                    query, params = eligible_jobs(*claim_args, **options)
                    update = """UPDATE verification_jobs SET status='CLAIMED',worker_id=?,worker_member_id=?,
                        worker_admission=?,claim_id=?,started_at=?,lease_expires_at=?,attempts=attempts+1,lease_epoch=lease_epoch+1,
                        first_claimed_at=COALESCE(first_claimed_at,?)"""
                    bindings = (worker_id, member_id, grant["token_hash"] if grant else None, claim_id,
                                now, now + self.job_lease_ttl, now)
                    job = conn.execute(f"{update} WHERE job_id=(SELECT job_id {query} LIMIT 1) RETURNING *",
                                       (*bindings, *params)).fetchone()
                    if job is None:
                        query, params = eligible_jobs(*claim_args, **options, retry_after=now - ENV_RETRY_DELAY)
                        candidate = next((row for row in conn.execute("SELECT * " + query, params)
                                          if not self._has_fresh_alternative(conn, row, worker_id, now, current_policy)), None)
                        if candidate is not None:
                            job = conn.execute(f"{update} WHERE job_id=? AND status='QUEUED' RETURNING *",
                                               (*bindings, candidate["job_id"])).fetchone()
                    if job:
                        previous = conn.execute("""SELECT finished_at,expired,counts_toward_job_outcome
                            FROM verification_attempts WHERE job_id=? ORDER BY epoch DESC LIMIT 1""",
                                                (job["job_id"],)).fetchone()
                        ready_at = previous["finished_at"] if previous and previous["finished_at"] else job["created_at"]
                        retry = previous is not None and (previous["expired"] or previous["counts_toward_job_outcome"] == 0)
                        lease_pin = _worker_environment_pin(worker, job)
                        conn.execute("""INSERT INTO verification_attempts(job_id,epoch,worker_id,member_id,wait_seconds,retry,environment_pin)
                            VALUES(?,?,?,?,?,?,?)""", (job["job_id"], job["lease_epoch"], worker_id, member_id,
                                                    now-ready_at, int(retry), lease_pin))
                        conn.execute("""UPDATE verifier_workers SET active_jobs=MIN(max_concurrency,active_jobs+1)
                                        WHERE worker_id=?""", (worker_id,))
                        mark_job_submission(conn, job["job_id"], "RUNNING")
                        self._cond.notify_all()
                        return self._claim_response(job, now, lease_pin)
                    expiry = conn.execute("""SELECT MIN(lease_expires_at) FROM verification_jobs
                                             WHERE status='CLAIMED'""").fetchone()[0]
                    retry_at = conn.execute("""SELECT MIN(a.finished_at + ?) FROM verification_attempts a
                        JOIN verification_jobs j USING(job_id) WHERE j.status='QUEUED' AND a.execution_class='ENV_FAULT'
                        AND a.worker_id=? AND a.finished_at>?""",
                        (ENV_RETRY_DELAY, worker_id, now - ENV_RETRY_DELAY)).fetchone()[0]
                    affinity = None
                    if wait_seconds and not personal:
                        slots = ",".join("?" for _ in kinds)
                        subset = worker_supports_imports("kind", "required_imports")
                        affinity = conn.execute(f"""SELECT MIN(affinity_until) FROM verification_jobs
                            WHERE status='QUEUED' AND backend=? AND kind IN ({slots}) AND affinity_until>?
                            AND EXISTS(SELECT 1 FROM verifier_workers AS worker WHERE worker.worker_id=? AND {subset}
                                       AND {worker_supports_profile('kind', 'overlay_profile')})""", (backend, *kinds, now, worker_id)).fetchone()[0]
                remaining = deadline - time.monotonic()
                if remaining <= 0 or (stop_waiting is not None and stop_waiting()):
                    break
                for wake_at in (expiry, affinity, retry_at):
                    if wake_at is not None:
                        remaining = min(remaining, wake_at - time.time())
                self._cond.wait(max(0.05, remaining))
        return {"job": None}

    @staticmethod
    def _declared_classes(conn, worker_id):
        """Class lanes declared by the worker heartbeat; legacy workers accept every lane."""
        row = conn.execute("SELECT capabilities FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()
        if row is None:
            return frozenset(JOB_CLASSES)
        declared = json.loads(row["capabilities"] or "{}").get("classes")
        if not isinstance(declared, list):
            return frozenset(JOB_CLASSES)
        return frozenset(c for c in declared if c in JOB_CLASSES)

    @staticmethod
    def _claim_capabilities(conn, worker_id, backend, requested):
        worker = conn.execute(f"""SELECT backend, worker_version, trusted, {DECLARED_KINDS},
            json_type(capabilities,'$.only_own')='true' AS only_own FROM verifier_workers WHERE worker_id=?""",
                              (worker_id,)).fetchone()
        declared = json.loads(worker["kinds"] or "null")
        if not any(kind in (declared if isinstance(declared, list) else BASE_KINDS) for kind in requested):
            raise ValueError("worker has not registered support for the requested job kinds")
        kinds = [kind for kind in requested if kind in worker_kinds(backend, worker["worker_version"], declared)
                 and worker["backend"] == backend]
        if not kinds:
            raise ValueError("Lean L1 requires a heartbeat from a v2.10.0 or newer worker")
        return kinds, worker["only_own"], worker["trusted"]

    def _claim_response(self, job, now, environment_pin=None):
        claimed = dict(job)
        for field in ("worker_admission", "completion_digest", "replicas", "replica_members", "task_id",
                      "execution_class", "attempt_class_history", "result_json",
                      "node_id", "submission_operation", "submission_member_id", "submission_agent_id",
                      "submission_lease_epoch", "submission_id", "submission_request_digest", "capacity_request_key"):
            claimed.pop(field)
        claimed.update(supports_phase_timings=True, supports_execution_classes=True, supports_failure_provenance=True,
                       allowed_imports=json.loads(job["allowed_imports"]),
                       required_imports=json.loads(job["required_imports"]),
                       required_modules=json.loads(job["required_modules"]),
                       overlay_modules=json.loads(job["overlay_modules"]),
                       allow_sorry=bool(job["allow_sorry"]), lease_ttl=self.job_lease_ttl,
                       lease_expires_at=now + self.job_lease_ttl,
                       environment_fingerprint=json.loads(environment_pin) if environment_pin else None)
        if claimed["required_modules"]:
            binding = self.policy().worker_bindings[job["worker_id"]]
            claimed["trusted_image"] = (binding.get("l2_image", binding["image"])
                                        if job["kind"] == "L2" else binding["image"])
        if job["expires_at"] is not None:
            claimed["remaining_seconds"] = max(0, job["expires_at"] - JOB_RECLAIM_GRACE - now)
        return {"job": claimed}

    def _active_job(self, conn, job_id, worker_id, lease_epoch, member_id, now, trusted, session, *, allow_done=False):
        if type(lease_epoch) is not int or lease_epoch < 0 or not isinstance(worker_id, str):
            raise ValueError("invalid lease epoch or worker_id")
        job = conn.execute("""SELECT job_id,job_class,requires_mathlib,status,lease_expires_at,lease_epoch,worker_id,worker_member_id,kind,backend,
                              trust_tier,preferred_member_id,started_at,worker_admission,baseline_id,expires_at,created_at,first_claimed_at,
                              required_replicas,replicas,replica_members,completion_digest,blocked_on,attempts,
                      attempt_class_history,max_attempts,source,required_profile,required_modules,
                      cache_options,source_sha256,sample_of_job_id,sampled_worker_id,shared_verdict,
                      target_module,allowed_imports,required_imports,overlay_modules,overlay_profile,task_id,
                      expected_signature,allow_sorry,audit_target,environment_pin,sampled_member_id,replica_pins
                              FROM verification_jobs WHERE job_id=?""", (job_id,)).fetchone()
        if job is None:
            raise KeyError(job_id)
        if job["sample_of_job_id"] is not None:
            if not trusted or worker_id == job["sampled_worker_id"] or member_id == job["sampled_member_id"]:
                raise PermissionError("sampled replay requires an independent trusted verifier")
            lease_pin = conn.execute("""SELECT environment_pin FROM verification_attempts
                WHERE job_id=? AND epoch=?""", (job_id, lease_epoch)).fetchone()[0]
            if not lease_pin or lease_pin != job["environment_pin"]:
                raise PermissionError("sampled replay lacks its lease-bound immutable environment")
        if session is not None or job["worker_admission"] is not None:
            grant = self.policy().authorize(conn, session, member_id, worker_id, now)
            if (job["trust_tier"] != "DRAFT" or job["worker_admission"] != grant["token_hash"]
                    or job["baseline_id"] != grant["baseline_id"]):
                raise PermissionError("verifier admission does not cover this job")
        elif not trusted and (not member_id or job["trust_tier"] != "DRAFT" or job["preferred_member_id"] != member_id):
            raise PermissionError("draft verifier may only access its member’s draft jobs")
        valid = ((job["status"] == "CLAIMED" and job["lease_expires_at"] > now)
                 or (allow_done and job["status"] in ("DONE", "FAILED")))
        if (not valid or job["lease_epoch"] != lease_epoch
                or job["worker_id"] != worker_id or job["worker_member_id"] != member_id):
            raise LeaseConflict("active job lease required")
        modules = json.loads(job["required_modules"])
        if modules and job["backend"] == "lean" and job["status"] == "CLAIMED":
            policy = self.policy()
            row = conn.execute("SELECT capabilities FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()
            caps = json.loads(row[0]) if row else {}
            environment = policy.authorized_environment(worker_id, member_id, caps, kind=job["kind"])
            if (not environment or caps.get("profile_inventory_at", 0) < now - self.worker_stale_seconds
                    or environment["baseline_id"] != job["baseline_id"]
                    or environment["profile"] not in (job["required_profile"], "heavy")
                    or not set(modules) <= set(environment["modules"])):
                raise PermissionError("worker no longer covers this job's audited modules")
        if job["backend"] == "lean" and (job["required_replicas"] > 1 or job["blocked_on"] != "[]"):
            policy = self.policy()
            caps = json.loads(conn.execute("SELECT capabilities FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()[0])
            field = "l2_modules" if job["kind"] == "L2" else "modules"
            if (job["baseline_id"] != policy.baseline_id or caps.get(field + "_image") not in policy.images
                    or caps.get(field + "_baseline_id") != policy.baseline_id):
                raise PermissionError("worker no longer matches this job's baseline")
        return job

    def heartbeat_job(self, job_id, worker_id, lease_epoch, *, member_id=None, trusted: bool, session=None):
        with self.db.transaction() as conn:
            now = time.time()
            self._active_job(conn, job_id, worker_id, lease_epoch, member_id, now, trusted, session)
            expiry = now + self.job_lease_ttl
            conn.execute("UPDATE verification_jobs SET lease_expires_at=? WHERE job_id=?", (expiry, job_id))
        return dict(ok=True, lease_expires_at=expiry)

    def complete_job(self, job_id, worker_id, lease_epoch, result_payload, *, artifact_sha256=None, member_id=None, trusted: bool,
                     session=None, environment_fingerprint=None, environment_verified=None):
        with self._cond, self.db.transaction() as conn:
            if type(lease_epoch) is not int or lease_epoch < 0 or not isinstance(worker_id, str):
                raise ValueError("invalid lease epoch or worker_id")
            now = time.time()
            payload = result_payload if artifact_sha256 is None else [result_payload, artifact_sha256]
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
            receipt = conn.execute("""SELECT a.completion_digest,a.execution_class,j.required_replicas,
                    j.trust_tier,j.preferred_member_id FROM verification_attempts a
                    JOIN verification_jobs j USING(job_id) WHERE a.job_id=? AND a.epoch=?
                    AND a.worker_id=? AND a.member_id IS ? AND a.completion_digest IS NOT NULL""",
                                   (job_id, lease_epoch, worker_id, member_id)).fetchone()
            if receipt and receipt["execution_class"] in ("ENV_FAULT", "TRANSPORT", "RESOURCE_LIMIT"):
                if session is not None:
                    self.policy().authorize(conn, session, member_id, worker_id, now)
                elif not trusted and (not member_id or receipt["trust_tier"] != "DRAFT"
                                      or receipt["preferred_member_id"] != member_id):
                    raise PermissionError("draft verifier may only access its member’s draft jobs")
                if receipt["completion_digest"] != digest:
                    raise LeaseConflict("completed execution failure differs")
                return {"ok": True}
            if receipt and receipt["required_replicas"] > 1 and trusted and session is None and member_id:
                if receipt["completion_digest"] != digest:
                    raise LeaseConflict("completed replica result differs")
                return {"ok": True}
            job = self._active_job(conn, job_id, worker_id, lease_epoch, member_id, now, trusted, session, allow_done=True)
            if job["status"] in ("DONE", "FAILED"):
                if job["completion_digest"] != digest:
                    raise LeaseConflict("completed job result differs")
                return {"ok": True}
            result = validated_result(result_payload)
            backend = "docker" if job["kind"] == "L2" else job["backend"]
            if result.backend != backend or (result.ok and backend != "mock" and not result.compiler_checked):
                raise ValueError("result does not match requested compiler")
            apply_execution_class(result, force=True, source=job["source"])
            if result.execution_class == "RESOURCE_LIMIT" and result.resource_limits is None:
                result.resource_limits = {"timeout_seconds": self.l2_timeout if job["kind"] == "L2" else self.l1_timeout}
            # The Host's own claim-to-completion window bounds the reported compile time.
            ceiling = max(self.l1_timeout, self.l2_timeout) * 1000
            if job["expires_at"] is not None:
                ceiling = max(0, round(job["expires_at"] - job["created_at"] - JOB_RECLAIM_GRACE)) * 1000
            if job["started_at"] is not None:
                ceiling = min(ceiling, int((now - job["started_at"]) * 1000))
            result.duration_ms = max(0, min(result.duration_ms, ceiling, 2**63 - 1))
            if (result.container_startup_ms or 0) + (result.lean_compile_ms or 0) > result.duration_ms:
                result.container_startup_ms = result.lean_compile_ms = None
            first_claim = job["first_claimed_at"]
            result.queue_wait_ms = (round((first_claim - job["created_at"]) * 1000)
                                    if first_claim is not None and first_claim >= job["created_at"] else None)
            history = json.loads(job["attempt_class_history"] or "[]")
            if not isinstance(history, list):
                history = []
            history.append(dict(worker_id=worker_id, attempt=job["attempts"],
                                execution_class=result.execution_class, retryable=result.retryable,
                                counts_toward_job_outcome=result.counts_toward_job_outcome, at=now))
            history = history[-64:]
            history_json = json.dumps(history, sort_keys=True)
            environment_pin = conn.execute("""SELECT environment_pin FROM verification_attempts
                WHERE job_id=? AND epoch=?""", (job_id, lease_epoch)).fetchone()[0]
            environment_confirmed = (environment_verified is True and environment_fingerprint is not None
                                     and json.dumps(environment_fingerprint, sort_keys=True) == environment_pin)
            if environment_verified is None and job["backend"] == "mock":
                environment_confirmed = environment_pin is not None
            sampling_pin = environment_pin if environment_confirmed else None
            contradiction = (not trusted and job["trust_tier"] == "DRAFT"
                             and not result.guard_ok and not result.compiler_checked
                             and result.counts_toward_job_outcome)
            if contradiction:
                _sample_shared_completion(conn, job, result, worker_id, member_id, trusted, now,
                                          self.shared_sampling_settings, self._sampling_rng,
                                          pin=sampling_pin, force=True, timeout=self.l1_timeout)
                result = VerifyResult.failure(backend, "shared worker contradicted Host guard without compiler evidence")
                result.execution_class = "ENV_FAULT"
                result.retryable = True
                result.counts_toward_job_outcome = False
                result.suggested_action = "Retry on an independent trusted verifier."
            elif not result.counts_toward_job_outcome:
                _sample_shared_completion(conn, job, result, worker_id, member_id, trusted, now,
                                          self.shared_sampling_settings, self._sampling_rng,
                                          pin=sampling_pin, timeout=self.l1_timeout)
            _record_worker_result(conn, worker_id, now, result)
            circuit_tripped = False
            if not trusted:
                circuit_tripped = _record_shared_fault(conn, worker_id, member_id, now,
                                     env_fault=result.execution_class == "ENV_FAULT",
                                     settings=self.shared_sampling_settings, probe_gated=bool(self.admission_policy))
            if not trusted and not contradiction:
                _sample_shared_completion(conn, job, result, worker_id, member_id, trusted, now,
                                          self.shared_sampling_settings, self._sampling_rng,
                                          pin=sampling_pin, timeout=self.l1_timeout)
            if job["sample_of_job_id"] is not None and trusted and environment_confirmed and result.execution_class in (None, "LEAN_DIAG"):
                circuit_tripped = _record_shared_fault(conn, job["sampled_worker_id"], conn.execute(
                    "SELECT member_id FROM verifier_workers WHERE worker_id=?", (job["sampled_worker_id"],)
                ).fetchone()[0] or "", now,
                    divergence=bool(result.ok) != bool(json.loads(job["shared_verdict"])[0]),
                    settings=self.shared_sampling_settings, record_attempt=False,
                    probe_gated=bool(self.admission_policy))
            operational_failure = not result.counts_toward_job_outcome
            conn.execute("""UPDATE verification_attempts SET finished_at=?,completion_digest=?,execution_class=?,
                retryable=?,counts_toward_job_outcome=?,env_result_json=? WHERE job_id=? AND epoch=?""",
                         (now, digest, result.execution_class, int(result.retryable),
                          int(result.counts_toward_job_outcome), json.dumps(result.receipt(provenance=True)) if operational_failure else None,
                          job_id, lease_epoch))
            events = []
            if result.execution_class == "ENV_FAULT":
                events.append(assess_completions(conn, worker_id, now, self.health_policy))
                events.append(assess_identity_churn(conn, worker_id, member_id, now, self.health_policy))
            if operational_failure:
                can_retry = conn.execute(f"SELECT {VERIFICATION_RETRY_BUDGET} FROM verification_jobs WHERE job_id=?",
                                         (job_id,)).fetchone()[0]
                if can_retry:
                    conn.execute("""UPDATE verification_jobs SET status='QUEUED',worker_id=NULL,worker_member_id=NULL,
                        worker_admission=NULL,claim_id=NULL,lease_expires_at=NULL,affinity_until=NULL,started_at=NULL,
                        execution_class=?,attempt_class_history=? WHERE job_id=?""",
                                 (result.execution_class, history_json, job_id))
                    if contradiction:
                        conn.execute("""UPDATE verification_jobs SET trust_tier='AUTHORITATIVE',
                            preferred_member_id=NULL,affinity_until=NULL WHERE job_id=?""", (job_id,))
                    mark_job_submission(conn, job_id, "QUEUED")
                else:
                    conn.execute("UPDATE verification_jobs SET attempt_class_history=? WHERE job_id=?", (history_json, job_id))
                    finish_verification_failure(conn, job_id, now, backend, "Verifier execution attempts exhausted",
                                                completion_digest=digest)
                self._cond.notify_all()
                response = {"ok": True}
            else:
                response = self._complete_verdict(conn, job_id, job, result, member_id, artifact_sha256,
                                                  backend, history_json, digest, now, trusted, environment_pin, environment_confirmed)
        if circuit_tripped:
            with self._cond:
                self.db.reclaim_expired_verification_jobs(now, cooldown_seconds=self.lease_cooldown_seconds)
                self._cond.notify_all()
        for event in events:
            log_event(event)
        return response

    def _complete_verdict(self, conn, job_id, job, result, member_id, artifact_sha256, backend, history_json, digest, now,
                          trusted, environment_pin, environment_confirmed):
        required = job["required_replicas"]
        replica_pins = json.loads(job["replica_pins"] or "[]")
        if required > 1:
            replicas = json.loads(job["replicas"] or "[]")
            members = json.loads(job["replica_members"] or "[]")
            contributor = job["worker_member_id"] or member_id or ""
            if not contributor:
                raise ValueError("replica jobs require a member identity")
            if contributor in members:
                raise ValueError("worker already contributed a replica")
            if artifact_sha256 is not None and (not isinstance(artifact_sha256, str) or not SHA256.fullmatch(artifact_sha256)):
                raise ValueError("invalid replica artifact hash")
            replicas.append(dict(result.receipt(), artifact_sha256=artifact_sha256))
            replica_pins.append(environment_pin if environment_confirmed else None)
            members.append(contributor)
            if len(replicas) < required:
                conn.execute("""UPDATE verification_jobs SET status='QUEUED',worker_id=NULL,worker_member_id=NULL,
                    worker_admission=NULL,lease_expires_at=NULL,affinity_until=NULL,started_at=NULL,
                    replicas=?,replica_members=?,replica_pins=?,execution_class=?,attempt_class_history=? WHERE job_id=?""",
                    (json.dumps(replicas), json.dumps(members), json.dumps(replica_pins), result.execution_class,
                     history_json, job_id))
                mark_job_submission(conn, job_id, "QUEUED")
                self._cond.notify_all()
                return {"ok": True, "replica": len(replicas), "required": required}
            conn.execute("UPDATE verification_jobs SET replicas=?,replica_members=? WHERE job_id=?",
                         (json.dumps(replicas), json.dumps(members), job_id))
            verdicts = []
            for item in replicas:
                artifact = item.pop("artifact_sha256", None)
                verdicts.append((verdict_key(VerifyResult(**item)), artifact))
            if any(verdict != verdicts[0] for verdict in verdicts):
                failure = VerifyResult.failure(
                    backend, "quorum mismatch between replicas: "
                             + json.dumps([item["verifiable_fact"] for item in replicas], ensure_ascii=False)[:600])
                failure.execution_class = "ENV_FAULT"
                failure.retryable = True
                failure.counts_toward_job_outcome = False
                failure.suggested_action = "Retry after the replicas' worker environments are reconciled."
                conn.execute("""UPDATE verification_jobs SET status='FAILED',quorum_conflict=1,source='',completed_at=?,
                    result_json=?,execution_class=?,attempt_class_history=? WHERE job_id=?""",
                             (now, json.dumps(failure.receipt()), failure.execution_class, history_json, job_id))
                self._cond.notify_all()
                return {"ok": True, "replica": len(replicas), "required": required}
            result = VerifyResult(**replicas[0])
        pins = set(replica_pins if required > 1 else [environment_pin if environment_confirmed else None])
        if (self.result_cache_entries and trusted and job["kind"] == "L1" and job["cache_options"] and not result.retryable
                and (required == 1 or len(replica_pins) == required)
                and len(pins) == 1 and None not in pins
                and result.execution_class in (None, "LEAN_DIAG")
                and (job["backend"] == "mock" or result.compiler_checked)):
            pin = next(iter(pins))
            pinned_options = json.dumps({**json.loads(job["cache_options"]), "environment_pin": json.loads(pin)},
                                        sort_keys=True, separators=(",", ":"))
            _cache_put(conn, job["baseline_id"], pinned_options, job["source_sha256"], result,
                       self.result_cache_entries)
        conn.execute("""UPDATE verification_jobs SET status='DONE',source='',completed_at=?,result_json=?,completion_digest=?,
            execution_class=?,attempt_class_history=? WHERE job_id=?""",
                     (now, json.dumps(result.receipt()), digest, result.execution_class,
                      history_json, job_id))
        self._cond.notify_all()
        return {"ok": True}
