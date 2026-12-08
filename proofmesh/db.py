"""Durable blackboard. All state transitions are serialized by SQLite itself."""

import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from . import broadcasts
from .attribution import canonical_member
from .model_tiers import MODEL_TIERS, NODE_DIFFICULTIES
from .overlays import merged_overlay_plan
from .guard import check_lean_source
from .signatures import extension_module
from .submissions import mark_job_submission
from .verifier import VerifyResult, apply_execution_class, configured_timeout
from .verifier_health import log_event, record_event
from .verifier_modules import extension_imports, mathlib_import


# A worker that loses this many leases in a row is paused briefly before claiming again.
LEASE_COOLDOWN_THRESHOLD = 2
LEASE_COOLDOWN_SECONDS = 60


FAILURE_CLASSES = (
    "STATEMENT_FALSE", "HYPOTHESIS_WEAK", "MISSING_HYPOTHESIS", "MISSING_MATHLIB_LEMMA",
    "TACTIC_TIMEOUT", "OOM_BLOWUP", "LOCAL_STUCK",
)

# These reports describe a missing upstream obligation rather than a failed proof route.
PREREQUISITE_FAILURE_CLASSES = (
    "MISSING_MATHLIB_LEMMA", "MISSING_HYPOTHESIS", "HYPOTHESIS_WEAK",
)

NOTE_KINDS = ("mathlib_tip", "proof_idea", "blocker", "question", "planner_broadcast")

REPLAN_PROPOSAL_STATUSES = ("PENDING", "APPROVED", "REJECTED", "SUPERSEDED")
REPLAN_PROPOSALS_TABLE = f"""
CREATE TABLE IF NOT EXISTS replan_proposals (
    proposal_id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(task_id),
    target_node_id TEXT NOT NULL REFERENCES nodes(node_id), proposer_member TEXT NOT NULL,
    proposer_model_id TEXT NOT NULL DEFAULT 'unknown', proposer_model_family TEXT NOT NULL DEFAULT 'unknown',
    proposer_harness TEXT NOT NULL DEFAULT 'unknown', proposer_tier TEXT NOT NULL DEFAULT 'U',
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN {REPLAN_PROPOSAL_STATUSES}),
    keep_children TEXT NOT NULL DEFAULT '[]', child_specs TEXT NOT NULL, glue_proof TEXT NOT NULL,
    glue_helpers TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL, target_version INTEGER NOT NULL,
    reviewed_by TEXT, review_note TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, reviewed_at REAL
);
"""
REPLAN_PROPOSALS_INDEX = """
CREATE INDEX IF NOT EXISTS replan_proposals_task ON replan_proposals(task_id,status,created_at DESC);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS github_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT, github_id INTEGER NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE, UNIQUE(github_id,name,role)
);
CREATE TABLE IF NOT EXISTS github_policy (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), legacy_deadline REAL
);
CREATE TABLE IF NOT EXISTS github_members (
    github_id INTEGER PRIMARY KEY, login TEXT NOT NULL, member_id TEXT COLLATE NOCASE NOT NULL UNIQUE,
    roles TEXT NOT NULL, joined_at REAL NOT NULL, legacy_blocked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS github_requests (
    github_id INTEGER PRIMARY KEY, login TEXT NOT NULL, member_id TEXT NOT NULL, credential_hash TEXT NOT NULL,
    requested_at REAL NOT NULL, request_id TEXT NOT NULL UNIQUE, roles TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS github_legacy_usage (
    credential_hash TEXT PRIMARY KEY, last_used_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS github_flows (
    state_hash TEXT PRIMARY KEY, verifier TEXT NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS github_sessions (
    session_hash TEXT PRIMARY KEY, github_id INTEGER NOT NULL, login TEXT NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS github_audit (
    id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, github_id INTEGER, member_id TEXT, at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS invite_codes (
    invite_id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, code_hint TEXT NOT NULL,
    role TEXT NOT NULL, roles TEXT NOT NULL DEFAULT '[]', max_uses INTEGER NOT NULL DEFAULT 1,
    uses_count INTEGER NOT NULL DEFAULT 0, expires_at REAL, created_by TEXT, created_at REAL NOT NULL,
    revoked_at REAL, note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS member_tokens (
    token_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, token_hint TEXT NOT NULL,
    member_id TEXT NOT NULL, role TEXT NOT NULL, roles TEXT NOT NULL DEFAULT '[]',
    invite_id TEXT REFERENCES invite_codes(invite_id), created_by TEXT, created_at REAL NOT NULL,
    revoked_at REAL, last_used_at REAL
);
CREATE INDEX IF NOT EXISTS member_tokens_member ON member_tokens(member_id, revoked_at);
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY, module_name TEXT NOT NULL, frozen_statement TEXT NOT NULL,
    imports TEXT NOT NULL, backend TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE',
    merged_source TEXT, merge_error TEXT, merge_version INTEGER NOT NULL DEFAULT 0,
    allowed_imports TEXT NOT NULL DEFAULT '[]', trusted_module_versions TEXT NOT NULL DEFAULT '{}',
    shared_prelude TEXT NOT NULL DEFAULT '', overlay_pins TEXT NOT NULL DEFAULT '{}', owner_planner TEXT, co_planners TEXT NOT NULL DEFAULT '[]',
    priority INTEGER NOT NULL DEFAULT 10 CHECK(priority BETWEEN 1 AND 100), tags TEXT NOT NULL DEFAULT '[]',
    dispatch_enabled INTEGER NOT NULL DEFAULT 1 CHECK(dispatch_enabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS task_notes (
    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    node_id TEXT,
    author_member TEXT NOT NULL,
    author_role TEXT NOT NULL,
    kind TEXT NOT NULL,
    authority TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS task_notes_task ON task_notes(task_id, note_id DESC);
CREATE INDEX IF NOT EXISTS task_notes_author_time ON task_notes(author_member,created_at);
CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks, parent_node_id TEXT REFERENCES nodes,
    statement TEXT NOT NULL, imports TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
    replan_count INTEGER NOT NULL DEFAULT 0,
    dispatch_paused INTEGER NOT NULL DEFAULT 0 CHECK(dispatch_paused IN (0,1)),
    pause_reason TEXT NOT NULL DEFAULT '', pause_category TEXT NOT NULL DEFAULT '',
    dispatch_pause_origin TEXT NOT NULL DEFAULT '',

    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN
        ('OPEN','LEASED','DECOMPOSED','VERIFIED','NEEDS_REPLAN','PRUNED')),
    difficulty TEXT NOT NULL DEFAULT 'normal' CHECK(difficulty IN ('hard','normal','chore')),
    min_tier TEXT CHECK(min_tier IN ('S','A','B','C')),
    preferred_tier TEXT CHECK(preferred_tier IN ('S','A','B','C')),
    claimed_by TEXT, model_family TEXT, harness TEXT, lease_expires_at REAL, initial_activity_deadline_at REAL,
    lease_epoch INTEGER NOT NULL DEFAULT 0, verified_body TEXT, glue_proof TEXT,
    draft_checkpoint TEXT, contributor TEXT, first_false_family TEXT, first_false_version INTEGER,
    verified_helpers TEXT NOT NULL DEFAULT '', glue_helpers TEXT NOT NULL DEFAULT '',
    model_id TEXT NOT NULL DEFAULT 'unknown', harness_version TEXT NOT NULL DEFAULT 'unknown',
    session_deadline_at REAL, max_verify_attempts INTEGER, verify_attempts_used INTEGER NOT NULL DEFAULT 0,
    token_budget INTEGER, planner_guidance TEXT NOT NULL DEFAULT '', depends_on TEXT NOT NULL DEFAULT '[]',
    hypothesis_changes TEXT
);
CREATE INDEX IF NOT EXISTS task_nodes ON nodes(task_id, parent_node_id);
CREATE TABLE IF NOT EXISTS node_edges (
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    parent_id TEXT NOT NULL REFERENCES nodes(node_id),
    child_id TEXT NOT NULL REFERENCES nodes(node_id),
    UNIQUE(task_id, parent_id, child_id)
);
CREATE INDEX IF NOT EXISTS node_edges_reverse ON node_edges(task_id, child_id);

CREATE TABLE IF NOT EXISTS exploration_settings (
    task_id TEXT PRIMARY KEY REFERENCES tasks, enabled INTEGER NOT NULL DEFAULT 0,
    max_active INTEGER NOT NULL, draft_limit INTEGER NOT NULL, drafts_used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS exploration_enabled ON exploration_settings(task_id) WHERE enabled=1;
CREATE TABLE IF NOT EXISTS explorations (
    work_id INTEGER PRIMARY KEY, task_id TEXT NOT NULL REFERENCES exploration_settings,
    node_id TEXT NOT NULL REFERENCES nodes, version INTEGER NOT NULL, direction TEXT NOT NULL,
    delegated_by TEXT NOT NULL, planner_agent TEXT NOT NULL, assigned_to TEXT,
    operations TEXT NOT NULL, minutes INTEGER NOT NULL, token_budget INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN',
    operator TEXT, agent TEXT, epoch INTEGER NOT NULL DEFAULT 0, expires_at REAL, deadline REAL,
    claimed_budget INTEGER, lease_tokens_used INTEGER NOT NULL DEFAULT 0, tokens_used INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS exploration_task ON explorations(task_id,status,work_id);
CREATE INDEX IF NOT EXISTS exploration_member ON explorations(operator,status,expires_at);
CREATE TABLE IF NOT EXISTS exploration_grants (
    credential TEXT PRIMARY KEY, work_id INTEGER NOT NULL REFERENCES explorations,
    epoch INTEGER NOT NULL, operator TEXT NOT NULL, parent_credential TEXT NOT NULL,
    handoff_until REAL NOT NULL, UNIQUE(work_id,epoch)
);
CREATE INDEX IF NOT EXISTS exploration_parent_credential ON exploration_grants(parent_credential);
CREATE TABLE IF NOT EXISTS dispatch_events (
    event_id INTEGER PRIMARY KEY, node_id TEXT NOT NULL, actor TEXT NOT NULL,
    paused INTEGER NOT NULL, category TEXT NOT NULL, reason TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS failure_aggregates (
    aggregate_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    node_version INTEGER NOT NULL CHECK(node_version >= 1),
    failure_class TEXT NOT NULL,
    prerequisite TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','PAUSED','RESOLVED')),
    failure_count INTEGER NOT NULL DEFAULT 0,
    streak_count INTEGER NOT NULL DEFAULT 0,
    member_keys TEXT NOT NULL DEFAULT '[]',
    node_ids TEXT NOT NULL DEFAULT '[]',
    paused_node_ids TEXT NOT NULL DEFAULT '[]',
    pause_threshold INTEGER NOT NULL CHECK(pause_threshold >= 2),
    last_failure_id INTEGER,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    resolved_at REAL,
    resolution_reason TEXT NOT NULL DEFAULT '',
    UNIQUE(task_id,node_version,failure_class,prerequisite)
);
CREATE INDEX IF NOT EXISTS failure_aggregates_task
ON failure_aggregates(task_id,status,updated_at DESC);
CREATE TABLE IF NOT EXISTS exploration_events (
    event_id INTEGER PRIMARY KEY, work_id INTEGER NOT NULL REFERENCES explorations,
    operator TEXT NOT NULL, agent TEXT NOT NULL, epoch INTEGER NOT NULL, kind TEXT NOT NULL,
    content TEXT NOT NULL, target_work INTEGER REFERENCES explorations,
    source_event INTEGER REFERENCES exploration_events, decision_id INTEGER REFERENCES exploration_decisions,
    candidate TEXT, tokens_used INTEGER, created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS exploration_decision_events ON exploration_events(decision_id,event_id);
CREATE INDEX IF NOT EXISTS exploration_timeline ON exploration_events(work_id,event_id);
CREATE INDEX IF NOT EXISTS exploration_delivery ON exploration_events(target_work,event_id);
CREATE TABLE IF NOT EXISTS exploration_decisions (
    decision_id INTEGER PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks, node_id TEXT NOT NULL REFERENCES nodes,
    version INTEGER NOT NULL, obstacle TEXT NOT NULL, resolved_by TEXT, resolution TEXT,
    UNIQUE(task_id,node_id,version,obstacle)
);
CREATE TABLE IF NOT EXISTS submission_receipts (
    operation TEXT NOT NULL, member_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes, lease_epoch INTEGER NOT NULL, submission_id TEXT NOT NULL,
    request_digest TEXT NOT NULL, result_json TEXT NOT NULL,
    kept_node_id TEXT REFERENCES nodes, kept_epoch INTEGER,
    PRIMARY KEY (operation, member_id, agent_id, node_id, lease_epoch, submission_id)
);
CREATE TABLE IF NOT EXISTS submission_attempts (
    operation TEXT NOT NULL, member_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes, lease_epoch INTEGER NOT NULL, submission_id TEXT NOT NULL,
    request_digest TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('QUEUED','RUNNING','DONE','FAILED')),
    error TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL,
    draft_reserved INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (operation, member_id, agent_id, node_id, lease_epoch, submission_id)
);
CREATE INDEX IF NOT EXISTS submission_attempts_node
    ON submission_attempts(node_id, agent_id, updated_at DESC);
CREATE TABLE IF NOT EXISTS proposal_attempts (member_key TEXT NOT NULL, created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS proposal_attempts_time ON proposal_attempts(created_at);
""" + REPLAN_PROPOSALS_TABLE + REPLAN_PROPOSALS_INDEX + """
CREATE TABLE IF NOT EXISTS negative_cache (
    id INTEGER PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes, version INTEGER NOT NULL,
    failure_class TEXT NOT NULL, strategy_fingerprint TEXT NOT NULL, tried_approach TEXT NOT NULL,
    lean_error_digest TEXT NOT NULL, verifiable_fact TEXT NOT NULL, recommended_action TEXT NOT NULL,
    member_key TEXT NOT NULL DEFAULT '', model_family TEXT NOT NULL, compiler_fact TEXT NOT NULL, compiler_digest TEXT NOT NULL,
    count_counterexample TEXT
);
CREATE INDEX IF NOT EXISTS cache_lookup ON negative_cache(node_id, version, id DESC);
CREATE TABLE IF NOT EXISTS node_summary_changes (
    change_id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL UNIQUE REFERENCES nodes ON DELETE CASCADE,
    task_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS summary_changes_by_task ON node_summary_changes(task_id,change_id);
CREATE TRIGGER IF NOT EXISTS summary_on_insert AFTER INSERT ON nodes BEGIN
    INSERT INTO node_summary_changes(node_id,task_id) VALUES(NEW.node_id,NEW.task_id);
END;
CREATE TRIGGER IF NOT EXISTS summary_on_update AFTER UPDATE OF
    status,version,planner_guidance,dispatch_paused,pause_reason,pause_category,draft_checkpoint,
    difficulty,min_tier,preferred_tier,depends_on ON nodes BEGIN
    DELETE FROM node_summary_changes WHERE node_id=NEW.node_id;
    INSERT INTO node_summary_changes(node_id,task_id) VALUES(NEW.node_id,NEW.task_id);
END;
CREATE TRIGGER IF NOT EXISTS summary_on_failure AFTER INSERT ON negative_cache BEGIN
    DELETE FROM node_summary_changes WHERE node_id=NEW.node_id;
    INSERT INTO node_summary_changes(node_id,task_id)
        SELECT node_id,task_id FROM nodes WHERE node_id=NEW.node_id;
END;
CREATE TRIGGER IF NOT EXISTS summary_on_failure_update AFTER UPDATE ON negative_cache BEGIN
    DELETE FROM node_summary_changes WHERE node_id=NEW.node_id;
    INSERT INTO node_summary_changes(node_id,task_id)
        SELECT node_id,task_id FROM nodes WHERE node_id=NEW.node_id;
END;
CREATE TABLE IF NOT EXISTS verifications (
    run_id INTEGER PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes, lease_epoch INTEGER NOT NULL,
    tier TEXT NOT NULL, backend TEXT NOT NULL, ok INTEGER NOT NULL, guard_ok INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL, peak_rss_mb REAL, lean_error_digest TEXT NOT NULL,
    verifiable_fact TEXT NOT NULL, compiler_checked INTEGER NOT NULL,
    execution_class TEXT, counts_toward_job_outcome INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS contribution_sessions (
    session_id INTEGER PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks, node_id TEXT NOT NULL REFERENCES nodes,
    node_version INTEGER NOT NULL DEFAULT 1, lease_epoch INTEGER NOT NULL DEFAULT 0,
    agent_id TEXT NOT NULL, member_key TEXT NOT NULL, model_id TEXT NOT NULL DEFAULT 'unknown',
    model_family TEXT NOT NULL DEFAULT 'unknown', harness TEXT NOT NULL DEFAULT 'unknown',
    harness_version TEXT NOT NULL DEFAULT 'unknown', started_at REAL NOT NULL, last_activity_at REAL NOT NULL,
    ended_at REAL, active_seconds REAL NOT NULL DEFAULT 0, verify_calls INTEGER NOT NULL DEFAULT 0,
    compile_ms INTEGER NOT NULL DEFAULT 0, saved_checkpoint INTEGER NOT NULL DEFAULT 0,
    reported_input_tokens INTEGER NOT NULL DEFAULT 0, reported_output_tokens INTEGER NOT NULL DEFAULT 0,
    reported_total_tokens INTEGER NOT NULL DEFAULT 0, outcome TEXT NOT NULL DEFAULT 'ACTIVE'
);
CREATE INDEX IF NOT EXISTS contrib_task_member ON contribution_sessions(task_id, member_key);
CREATE INDEX IF NOT EXISTS contrib_node_epoch ON contribution_sessions(node_id, lease_epoch);
CREATE INDEX IF NOT EXISTS contrib_handoff ON contribution_sessions(agent_id, ended_at) WHERE outcome='CHECKPOINT';
CREATE TABLE IF NOT EXISTS member_presence (
    member_key TEXT PRIMARY KEY, role TEXT NOT NULL, roles TEXT NOT NULL DEFAULT '[]',
    harness TEXT NOT NULL DEFAULT 'unknown', model_id TEXT NOT NULL DEFAULT 'unknown',
    last_seen_at REAL NOT NULL, last_action TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS prover_instances (
    member_id TEXT NOT NULL, slot INTEGER NOT NULL, agent_id TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1, session_hash TEXT UNIQUE, issuer_hash TEXT, last_seen_at REAL,
    PRIMARY KEY(member_id, slot)
);
CREATE TABLE IF NOT EXISTS verifier_worker_owners (
    worker_id TEXT PRIMARY KEY, member_id TEXT, first_seen_at REAL
);
CREATE TABLE IF NOT EXISTS verifier_worker_instances (
    worker_id TEXT NOT NULL, instance_id TEXT NOT NULL, generation INTEGER NOT NULL,
    PRIMARY KEY(worker_id, generation), UNIQUE(worker_id, instance_id)
);
CREATE TABLE IF NOT EXISTS verifier_legacy_handoffs (
    worker_id TEXT PRIMARY KEY REFERENCES verifier_workers ON DELETE CASCADE,
    challenge TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verifier_member_cooldowns (
    member_id TEXT PRIMARY KEY, until REAL, reason TEXT, reset_at REAL, churn_since REAL
);
CREATE TABLE IF NOT EXISTS verifier_workers (
    worker_id TEXT PRIMARY KEY, trusted INTEGER NOT NULL DEFAULT 0, member_id TEXT, backend TEXT NOT NULL, worker_version TEXT NOT NULL DEFAULT 'unknown',
    max_concurrency INTEGER NOT NULL DEFAULT 1, active_jobs INTEGER NOT NULL DEFAULT 0,
    capabilities TEXT NOT NULL DEFAULT '{}', last_heartbeat_at REAL NOT NULL,
    jobs_completed INTEGER NOT NULL DEFAULT 0, jobs_failed INTEGER NOT NULL DEFAULT 0,
    jobs_failed_env INTEGER NOT NULL DEFAULT 0, jobs_failed_resource INTEGER NOT NULL DEFAULT 0,
    jobs_failed_transport INTEGER NOT NULL DEFAULT 0,
    total_compile_ms INTEGER NOT NULL DEFAULT 0,
    expired_leases INTEGER NOT NULL DEFAULT 0, last_expiry_at REAL, cooldown_until REAL,
    cooldown_reason TEXT, cooldown_note TEXT, cooldown_level INTEGER NOT NULL DEFAULT 0,
    env_streak INTEGER NOT NULL DEFAULT 0, health_reset_at REAL,
    selfcheck_interval REAL, selfcheck_id TEXT, selfcheck_at REAL, selfcheck_due_at REAL,
    selfcheck_ok INTEGER, selfcheck_result TEXT, selfcheck_state TEXT, selfcheck_challenge TEXT,
    manual_cooldown_until REAL
);
CREATE TABLE IF NOT EXISTS verifier_health_events (
    id INTEGER PRIMARY KEY, worker_id TEXT NOT NULL, at REAL NOT NULL,
    event TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verifier_inventory_parts (
    worker_id TEXT NOT NULL REFERENCES verifier_workers ON DELETE CASCADE,
    batch_id TEXT NOT NULL, part INTEGER NOT NULL, total INTEGER NOT NULL,
    backend TEXT NOT NULL, trusted INTEGER NOT NULL, inventory BLOB NOT NULL, expires_at REAL NOT NULL,
    PRIMARY KEY(worker_id,part)
);
CREATE INDEX IF NOT EXISTS verifier_inventory_expiry ON verifier_inventory_parts(expires_at);
CREATE TABLE IF NOT EXISTS verifier_admissions (
    token_hash TEXT PRIMARY KEY, member_id TEXT NOT NULL, worker_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK(tier IN ('shared','advanced')), baseline_id TEXT NOT NULL, image TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS verification_result_cache (
    baseline_id TEXT NOT NULL, canonical_lean_options TEXT NOT NULL, source_sha256 TEXT NOT NULL,
    result_json TEXT NOT NULL, created_at REAL NOT NULL, last_access_at REAL NOT NULL,
    PRIMARY KEY(baseline_id,canonical_lean_options,source_sha256)
);
CREATE INDEX IF NOT EXISTS verification_result_cache_lru ON verification_result_cache(last_access_at);
CREATE TABLE IF NOT EXISTS verifier_consistency (
    worker_id TEXT PRIMARY KEY, member_id TEXT NOT NULL,
    total_sampled INTEGER NOT NULL DEFAULT 0, confirmed_divergences INTEGER NOT NULL DEFAULT 0,
    env_faults TEXT NOT NULL DEFAULT '[]', attempts TEXT NOT NULL DEFAULT '[]', tripped_at REAL, cooldown_until REAL, probe_pending INTEGER NOT NULL DEFAULT 0,
    reason TEXT
);
CREATE TABLE IF NOT EXISTS verifier_member_circuits (
    member_id TEXT PRIMARY KEY, confirmed_divergences INTEGER NOT NULL DEFAULT 0,
    attempts TEXT NOT NULL DEFAULT '[]', env_faults TEXT NOT NULL DEFAULT '[]',
    tripped_at REAL, cooldown_until REAL, probe_pending INTEGER NOT NULL DEFAULT 0, reason TEXT,
    challenge_id TEXT, challenge_hash TEXT, challenge_expires_at REAL, challenge_probe TEXT
);
CREATE TABLE IF NOT EXISTS verifier_modules (
    module_name TEXT NOT NULL, version_sha256 TEXT NOT NULL, source TEXT NOT NULL,
    toolchain TEXT NOT NULL, mathlib_rev TEXT, dependencies TEXT NOT NULL, static_imports TEXT NOT NULL,
    PRIMARY KEY(module_name, version_sha256)
);
CREATE TABLE IF NOT EXISTS certificate_jobs (
    task_id TEXT PRIMARY KEY REFERENCES tasks ON DELETE CASCADE,
    merge_version INTEGER NOT NULL, source_sha256 TEXT NOT NULL, baseline_id TEXT NOT NULL, baseline_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK(status IN ('QUEUED','CLAIMED','FAILED','READY')),
    created_at REAL NOT NULL, worker_id TEXT, worker_admission TEXT, lease_epoch INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0, lease_expires_at REAL, diagnostic TEXT,
    overlay_modules TEXT NOT NULL DEFAULT '[]', required_imports TEXT NOT NULL DEFAULT '[]', overlay_profile TEXT,
    artifact BLOB, artifact_sha256 TEXT, dependency_json TEXT, image TEXT
);
CREATE INDEX IF NOT EXISTS certificate_queue ON certificate_jobs(status,baseline_id,created_at);
CREATE TRIGGER IF NOT EXISTS release_certificate_slot AFTER UPDATE OF status ON certificate_jobs
WHEN OLD.status='CLAIMED' AND NEW.status!='CLAIMED'
BEGIN
    UPDATE verifier_workers SET active_jobs=MAX(0,active_jobs-1) WHERE worker_id=OLD.worker_id;
END;
CREATE TRIGGER IF NOT EXISTS remove_certificate_slot AFTER DELETE ON certificate_jobs
WHEN OLD.status='CLAIMED'
BEGIN
    UPDATE verifier_workers SET active_jobs=MAX(0,active_jobs-1) WHERE worker_id=OLD.worker_id;
END;
CREATE TABLE IF NOT EXISTS public_verification_jobs (
    job_id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    member_id TEXT NOT NULL,
    authenticated_member TEXT,
    instance_session TEXT,
    agent_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    node_version INTEGER NOT NULL,
    lease_epoch INTEGER NOT NULL,
    submission_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    request_json TEXT,
    explicit_submission INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK(status IN ('QUEUED','RUNNING','DONE','FAILED')),
    runner TEXT,
    runner_expires_at REAL,
    result_json TEXT,
    exception_type TEXT,
    preflight_version INTEGER,
    UNIQUE(operation, member_id, agent_id, node_id, lease_epoch, submission_id)
);
CREATE INDEX IF NOT EXISTS public_verification_jobs_pending
    ON public_verification_jobs(status, runner_expires_at);

CREATE TABLE IF NOT EXISTS verification_jobs (
    job_id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('L1','L2','AXIOMS')), backend TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK(status IN ('QUEUED','CLAIMED','DONE','FAILED','EXPIRED')),
    job_class TEXT NOT NULL DEFAULT 'SHORT' CHECK(job_class IN ('SHORT','LONG')),
    source TEXT NOT NULL, expected_signature TEXT, allow_sorry INTEGER NOT NULL DEFAULT 0, target_module TEXT,
    allowed_imports TEXT NOT NULL DEFAULT '[]', required_imports TEXT NOT NULL DEFAULT '[]',
    requires_mathlib INTEGER NOT NULL DEFAULT 0,
    required_profile TEXT NOT NULL DEFAULT 'basic', required_modules TEXT NOT NULL DEFAULT '[]',
    overlay_modules TEXT NOT NULL DEFAULT '[]', overlay_profile TEXT,
    audit_target TEXT, worker_id TEXT, worker_member_id TEXT,
    lease_epoch INTEGER NOT NULL DEFAULT 0, lease_expires_at REAL, attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3, priority INTEGER NOT NULL DEFAULT 0,
    blocked_on TEXT NOT NULL DEFAULT '[]',
    required_replicas INTEGER NOT NULL DEFAULT 1,
    replicas TEXT NOT NULL DEFAULT '[]', replica_members TEXT NOT NULL DEFAULT '[]',
    first_claimed_at REAL, quorum_conflict INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL, started_at REAL,
    trust_tier TEXT NOT NULL DEFAULT 'AUTHORITATIVE' CHECK(trust_tier IN ('DRAFT','AUTHORITATIVE')),
    completed_at REAL, result_json TEXT, preferred_member_id TEXT, affinity_until REAL, expires_at REAL,
    baseline_id TEXT, worker_admission TEXT, claim_id TEXT, completion_digest TEXT, task_id TEXT,
    execution_class TEXT, attempt_class_history TEXT NOT NULL DEFAULT '[]',
    node_id TEXT, submission_operation TEXT, submission_member_id TEXT, submission_agent_id TEXT,
    submission_lease_epoch INTEGER, submission_id TEXT, submission_request_digest TEXT,
    capacity_request_key TEXT
);
CREATE INDEX IF NOT EXISTS vjobs_status_backend ON verification_jobs(status,backend,created_at);
CREATE INDEX IF NOT EXISTS vjobs_lease ON verification_jobs(lease_expires_at) WHERE status='CLAIMED';
CREATE TRIGGER IF NOT EXISTS release_verifier_slot AFTER UPDATE OF status ON verification_jobs
WHEN OLD.status='CLAIMED' AND NEW.status!='CLAIMED'
BEGIN
    UPDATE verifier_workers SET active_jobs=MAX(0,active_jobs-1) WHERE worker_id=OLD.worker_id;
END;
CREATE TABLE IF NOT EXISTS verification_attempts (
    job_id TEXT NOT NULL REFERENCES verification_jobs(job_id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL, worker_id TEXT NOT NULL, member_id TEXT, wait_seconds REAL NOT NULL,
    retry INTEGER NOT NULL, expired INTEGER NOT NULL DEFAULT 0, finished_at REAL, completion_digest TEXT,
    execution_class TEXT, retryable INTEGER, counts_toward_job_outcome INTEGER, env_result_json TEXT,
    environment_pin TEXT,
    PRIMARY KEY(job_id, epoch)
);
CREATE TABLE IF NOT EXISTS module_build_jobs (
    build_key TEXT PRIMARY KEY, module TEXT NOT NULL, backend TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK(status IN ('QUEUED','CLAIMED','DONE','FAILED')),
    assigned_worker TEXT, baseline_id TEXT, image TEXT, inventory_field TEXT,
    worker_id TEXT, lease_epoch INTEGER NOT NULL DEFAULT 0, lease_expires_at REAL,
    attempts INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL,
    diagnostic TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS module_build_queue ON module_build_jobs(status,backend,created_at);
CREATE TRIGGER IF NOT EXISTS release_build_slot AFTER UPDATE OF status ON module_build_jobs
WHEN OLD.status='CLAIMED' AND NEW.status!='CLAIMED'
BEGIN
    UPDATE verifier_workers SET active_jobs=MAX(0,active_jobs-1) WHERE worker_id=OLD.worker_id;
END;
CREATE TABLE IF NOT EXISTS verifier_host (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), mode TEXT NOT NULL, backend TEXT NOT NULL,
    worker_stale_seconds REAL NOT NULL
);
"""


def sqlite_count(value):
    # SQLite coerces oversized decimal TEXT in INTEGER columns to lossy REAL.
    # Decimal bytes preserve exact counts beyond int64 and round-trip via int().
    return value if value < 2**63 else str(value).encode("ascii")


def reconcile_submission_attempts(conn, now=None):
    """Reconcile legacy attempts that have no public job to resume them."""
    now = time.time() if now is None else now
    public_pending = """SELECT 1 FROM public_verification_jobs AS p
        WHERE (p.operation,p.member_id,p.agent_id,p.node_id,p.lease_epoch,p.submission_id,p.request_digest)
            = (sa.operation,sa.member_id,sa.agent_id,sa.node_id,sa.lease_epoch,sa.submission_id,sa.request_digest)
        AND p.status IN ('QUEUED','RUNNING')"""
    terminal = conn.execute(f"""SELECT sa.operation,sa.member_id,sa.agent_id,sa.node_id,sa.lease_epoch,
            sa.submission_id,j.status,j.result_json FROM submission_attempts AS sa
        JOIN verification_jobs AS j
          ON j.submission_operation=sa.operation AND j.submission_member_id=sa.member_id
         AND j.submission_agent_id=sa.agent_id AND j.node_id=sa.node_id
         AND j.submission_lease_epoch=sa.lease_epoch AND j.submission_id=sa.submission_id
         AND j.submission_request_digest=sa.request_digest
        WHERE sa.state IN ('QUEUED','RUNNING')
          AND NOT EXISTS ({public_pending})
          AND j.status IN ('DONE','FAILED','EXPIRED')
          AND j.rowid=(SELECT MAX(j2.rowid) FROM verification_jobs AS j2
                       WHERE j2.submission_operation=sa.operation AND j2.submission_member_id=sa.member_id
                         AND j2.submission_agent_id=sa.agent_id AND j2.node_id=sa.node_id
                         AND j2.submission_lease_epoch=sa.lease_epoch AND j2.submission_id=sa.submission_id
                         AND j2.submission_request_digest=sa.request_digest)""").fetchall()
    for row in terminal:
        result = {}
        try:
            result = json.loads(row["result_json"] or "{}")
        except (TypeError, ValueError, RecursionError):
            result = {}
        if not isinstance(result, dict):
            result = {}
        completed = row["status"] == "DONE" and result.get("ok") is True
        errors = result.get("errors") if isinstance(result.get("errors"), list) else []
        detail = result.get("suggested_action") or "; ".join(str(error) for error in errors) \
            or result.get("lean_error_digest") or f"remote verification {row['status'].lower()}"
        if completed:
            detail = "Host restarted before applying the verified result; retry the same submission"
        conn.execute("""UPDATE submission_attempts SET state='FAILED',error=?,updated_at=?
            WHERE operation=? AND member_id=? AND agent_id=? AND node_id=? AND lease_epoch=? AND submission_id=?""",
                     (str(detail)[:512], now,
                      row["operation"], row["member_id"], row["agent_id"], row["node_id"],
                      row["lease_epoch"], row["submission_id"]))
    interrupted = conn.execute(f"""UPDATE submission_attempts AS sa SET state='FAILED',
        error='Host restarted before remote verification completed',updated_at=?
        WHERE state IN ('QUEUED','RUNNING') AND NOT EXISTS ({public_pending}) AND NOT EXISTS (
            SELECT 1 FROM verification_jobs AS j WHERE j.submission_operation=sa.operation
              AND j.submission_member_id=sa.member_id
              AND j.submission_agent_id=sa.agent_id
              AND j.node_id=sa.node_id
              AND j.submission_lease_epoch=sa.lease_epoch
              AND j.submission_id=sa.submission_id
              AND j.submission_request_digest=sa.request_digest
              AND j.status IN ('QUEUED','CLAIMED'))""", (now,)).rowcount
    return len(terminal) + interrupted


def touch_presence(conn, member_key, *, role, roles=None, harness=None, model_id=None, action="", now=None):
    if not member_key:
        return
    conn.execute("""INSERT INTO member_presence(member_key, role, roles, harness, model_id, last_seen_at, last_action)
        VALUES(?,?,?,?,?,?,?) ON CONFLICT(member_key) DO UPDATE SET
        role=excluded.role, roles=excluded.roles, last_seen_at=excluded.last_seen_at, last_action=excluded.last_action,
        harness=COALESCE(NULLIF(excluded.harness,'unknown'),member_presence.harness),
        model_id=COALESCE(NULLIF(excluded.model_id,'unknown'),member_presence.model_id)""",
        (member_key, role, json.dumps(sorted(set(roles or ()) | {role})), harness or "unknown", model_id or "unknown",
         time.time() if now is None else now, action))


def start_session(conn, node, epoch, agent_id, model_id, model_family, harness, harness_version, now):
    conn.execute("""INSERT INTO contribution_sessions(task_id,node_id,node_version,lease_epoch,
        agent_id,member_key,model_id,model_family,harness,harness_version,started_at,last_activity_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", (node["task_id"], node["node_id"], node["version"], epoch,
        agent_id, canonical_member(agent_id), model_id, model_family, harness, harness_version, now, now))


def expire_certificate_jobs(conn, now):
    return conn.execute("""UPDATE certificate_jobs SET status=CASE WHEN attempts>=3 THEN 'FAILED' ELSE 'QUEUED' END,
        diagnostic='certificate worker lease expired', worker_id=NULL, worker_admission=NULL, lease_expires_at=NULL
        WHERE status='CLAIMED' AND (lease_expires_at<=? OR NOT EXISTS (
            SELECT 1 FROM verifier_admissions WHERE token_hash=certificate_jobs.worker_admission AND expires_at>?
        ))""", (now, now)).rowcount


def migrate_replan_proposals(conn):
    schema = conn.execute("SELECT sql FROM sqlite_master WHERE name='replan_proposals'").fetchone()[0]
    if "'SUPERSEDED'" in schema:
        return
    conn.execute("ALTER TABLE replan_proposals RENAME TO replan_proposals_legacy")
    conn.execute(REPLAN_PROPOSALS_TABLE)
    conn.execute("INSERT INTO replan_proposals SELECT * FROM replan_proposals_legacy ORDER BY rowid")
    conn.execute("DROP TABLE replan_proposals_legacy")
    conn.execute(REPLAN_PROPOSALS_INDEX)
    conn.execute("""UPDATE replan_proposals SET status='SUPERSEDED'
        WHERE status='PENDING' AND EXISTS (
            SELECT 1 FROM nodes WHERE nodes.node_id=replan_proposals.target_node_id
            AND (nodes.version!=replan_proposals.target_version OR nodes.status='PRUNED'))""")


# Successful replica votes are independent of the budget for failed executions.
VERIFICATION_RETRY_BUDGET = "attempts - json_array_length(replica_members) < max_attempts"
DEFERRED_VERIFICATION = "expires_at IS NULL AND result_json IS NOT NULL"


def defer_verification(conn, job_id, result):
    """Keep the input and lease epoch for a worker with usable capacity."""
    conn.execute("""UPDATE verification_jobs SET status='QUEUED',worker_id=NULL,worker_member_id=NULL,
        worker_admission=NULL,claim_id=NULL,started_at=NULL,lease_expires_at=NULL,affinity_until=NULL,expires_at=NULL,
        execution_class='ENV_FAULT',result_json=? WHERE job_id=?""",
        (json.dumps(result.receipt()), job_id))
    mark_job_submission(conn, job_id, "QUEUED")


def finish_verification_failure(conn, job_id, now, backend, reason, *, completion_digest=None):
    last = conn.execute("""SELECT env_result_json FROM verification_attempts WHERE job_id=?
        AND env_result_json IS NOT NULL ORDER BY epoch DESC LIMIT 1""", (job_id,)).fetchone()
    if last:
        result = VerifyResult(**json.loads(last[0]))
        if result.execution_class == "ENV_FAULT":
            defer_verification(conn, job_id, result)
            return result
        status = "FAILED"
    else:
        result = VerifyResult.failure(backend, reason)
        result.execution_class = "TRANSPORT"
        result.retryable = True
        result.counts_toward_job_outcome = False
        result.suggested_action = "Retry the same request after a short backoff."
        status = "EXPIRED"
    conn.execute("""UPDATE verification_jobs SET status=?,source='',completed_at=?,result_json=?,
        completion_digest=?,execution_class=? WHERE job_id=?""",
        (status, now, json.dumps(result.receipt()), completion_digest, result.execution_class, job_id))
    mark_job_submission(conn, job_id, "FAILED", reason)
    return result


def migrate_active_verifier_replicas(conn):
    rows = conn.execute("""SELECT job_id,source,replicas,replica_members FROM verification_jobs
        WHERE status IN ('QUEUED','CLAIMED') AND required_replicas>1 AND replicas!='[]'""").fetchall()
    for job in rows:
        replicas = json.loads(job["replicas"])
        members = json.loads(job["replica_members"])
        accepted = []
        for item, member in zip(replicas, members, strict=True):
            data = dict(item)
            data.pop("artifact_sha256", None)
            result = apply_execution_class(VerifyResult(**data), force=True, source=job["source"])
            if result.counts_toward_job_outcome:
                accepted.append((item, member))
            else:
                # Some older Hosts recorded load failures as Lean verdicts.
                # Preserve the receipt digest and move the diagnostic out of the active vote.
                conn.execute("""UPDATE verification_attempts SET execution_class=?, retryable=?,
                    counts_toward_job_outcome=0, env_result_json=? WHERE job_id=? AND epoch=(
                    SELECT MAX(epoch) FROM verification_attempts WHERE job_id=? AND member_id=?
                    AND execution_class IS ? AND completion_digest IS NOT NULL AND env_result_json IS NULL
                )""", (result.execution_class, int(result.retryable), json.dumps(result.receipt(provenance=True)),
                       job["job_id"], job["job_id"], member, item.get("execution_class")))
        if len(accepted) != len(replicas):
            conn.execute("UPDATE verification_jobs SET replicas=?,replica_members=? WHERE job_id=?",
                         (json.dumps([item for item, _ in accepted]),
                          json.dumps([member for _, member in accepted]), job["job_id"]))


class ProofMeshDB:
    def __init__(self, path="proofmesh.sqlite3", lease_ttl=None, *, initial_activity_ttl=None, read_only=False,
                 recover_submissions=False):
        self.lease_ttl = int(os.environ.get("PROOFMESH_LEASE_TTL", 1500) if lease_ttl is None else lease_ttl)
        if self.lease_ttl < 1:
            raise ValueError("lease_ttl must be at least one second")
        self.initial_activity_ttl = configured_timeout(initial_activity_ttl, "initial_activity_ttl", 600)
        self.lock = threading.RLock()
        self.closed = False
        self.verification_changed = threading.Condition(self.lock)
        self.read_only = bool(read_only)
        if self.read_only:
            source = Path(path).expanduser().resolve()
            if not source.is_file():
                raise FileNotFoundError(source)
            connection = f"{source.as_uri()}?mode=ro"
            self.conn = sqlite3.connect(connection, uri=True, isolation_level=None, check_same_thread=False, timeout=10)
            self.path = source
            self.conn.row_factory = sqlite3.Row
            self.conn.create_function("add_tokens", 2, lambda a, b: sqlite_count(int(a) + int(b)))
            self.conn.execute("PRAGMA foreign_keys=ON")
            return
        self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10)
        filename = self.conn.execute("PRAGMA database_list").fetchone()[2]
        self.path = Path(filename) if filename else None
        self.conn.row_factory = sqlite3.Row
        self.conn.create_function("add_tokens", 2, lambda a, b: sqlite_count(int(a) + int(b)))
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA + broadcasts.SCHEMA)
        with self.transaction() as conn:
            migrate_replan_proposals(conn)
            if "preflight_version" not in {row[1] for row in conn.execute("PRAGMA table_info(public_verification_jobs)")}:
                conn.execute("ALTER TABLE public_verification_jobs ADD COLUMN preflight_version INTEGER")
            if "shared_child_ids" not in {row[1] for row in conn.execute("PRAGMA table_info(replan_proposals)")}:
                conn.execute("ALTER TABLE replan_proposals ADD COLUMN shared_child_ids TEXT NOT NULL DEFAULT '[]'")
            if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
                required_fields = {"agent_id", "partial_code", "note"}
                drafts = conn.execute("SELECT rowid, draft_checkpoint FROM nodes WHERE draft_checkpoint IS NOT NULL ORDER BY rowid")
                for rowid, raw in drafts:
                    try:
                        draft = json.loads(raw)
                    except (ValueError, TypeError, RecursionError):
                        continue
                    if (isinstance(draft, dict) and required_fields <= draft.keys() <= required_fields | {"helpers"}
                            and isinstance(draft["agent_id"], str)
                            and all(isinstance(value, str) and not value.strip()
                                    for key, value in draft.items() if key != "agent_id")):
                        conn.execute("UPDATE nodes SET draft_checkpoint=NULL WHERE rowid=?", (rowid,))
                conn.execute("PRAGMA user_version=1")
            worker_columns = {r["name"] for r in conn.execute("PRAGMA table_info(verifier_workers)")}
            owner_columns = {r["name"] for r in conn.execute("PRAGMA table_info(verifier_worker_owners)")}
            if "first_seen_at" not in owner_columns:
                conn.execute("ALTER TABLE verifier_worker_owners ADD COLUMN first_seen_at REAL")
            conn.execute("""INSERT OR IGNORE INTO verifier_worker_owners(worker_id,member_id)
                SELECT worker_id,member_id FROM verifier_workers""")
            if "worker_version" not in worker_columns:
                conn.execute("ALTER TABLE verifier_workers ADD COLUMN worker_version TEXT NOT NULL DEFAULT 'unknown'")
            if "trusted" not in worker_columns:
                conn.execute("ALTER TABLE verifier_workers ADD COLUMN trusted INTEGER NOT NULL DEFAULT 0")
            for name, definition in (("expired_leases", "INTEGER NOT NULL DEFAULT 0"),
                                     ("last_expiry_at", "REAL"), ("cooldown_until", "REAL"),
                                     ("jobs_failed_env", "INTEGER NOT NULL DEFAULT 0"),
                                     ("jobs_failed_resource", "INTEGER NOT NULL DEFAULT 0"),
                                     ("jobs_failed_transport", "INTEGER NOT NULL DEFAULT 0"),
                                     ("cooldown_reason", "TEXT"), ("cooldown_note", "TEXT"), ("cooldown_level", "INTEGER NOT NULL DEFAULT 0"),
                                     ("env_streak", "INTEGER NOT NULL DEFAULT 0"), ("health_reset_at", "REAL"),
                                     ("selfcheck_interval", "REAL"), ("selfcheck_id", "TEXT"),
                                     ("selfcheck_at", "REAL"), ("selfcheck_due_at", "REAL"),
                                     ("selfcheck_ok", "INTEGER"), ("selfcheck_result", "TEXT"),
                                     ("selfcheck_state", "TEXT"), ("selfcheck_challenge", "TEXT"),
                                     ("manual_cooldown_until", "REAL")):
                if name not in worker_columns:
                    conn.execute(f"ALTER TABLE verifier_workers ADD COLUMN {name} {definition}")
            conn.execute("CREATE INDEX IF NOT EXISTS verifier_workers_member ON verifier_workers(member_id)")
            if "attempts" not in {row[1] for row in conn.execute("PRAGMA table_info(verifier_consistency)")}:
                conn.execute("ALTER TABLE verifier_consistency ADD COLUMN attempts TEXT NOT NULL DEFAULT '[]'")
            if "challenge_probe" not in {row[1] for row in conn.execute("PRAGMA table_info(verifier_member_circuits)")}:
                conn.execute("ALTER TABLE verifier_member_circuits ADD COLUMN challenge_probe TEXT")
            if "manual_cooldown_until" not in worker_columns:
                conn.execute("""UPDATE verifier_workers SET manual_cooldown_until=cooldown_until
                    WHERE cooldown_reason='MANUAL'""")
            member_cooldown_columns = {r["name"] for r in conn.execute("PRAGMA table_info(verifier_member_cooldowns)")}
            if "churn_since" not in member_cooldown_columns:
                conn.execute("ALTER TABLE verifier_member_cooldowns ADD COLUMN churn_since REAL")
            failure_columns = {r["name"] for r in conn.execute("PRAGMA table_info(negative_cache)")}
            if "member_key" not in failure_columns:
                conn.execute("ALTER TABLE negative_cache ADD COLUMN member_key TEXT NOT NULL DEFAULT ''")
            if "count_counterexample" not in failure_columns:
                conn.execute("ALTER TABLE negative_cache ADD COLUMN count_counterexample TEXT")
            verification_columns = {r["name"] for r in conn.execute("PRAGMA table_info(verifications)")}
            if "execution_class" not in verification_columns:
                conn.execute("ALTER TABLE verifications ADD COLUMN execution_class TEXT")
                conn.execute("ALTER TABLE verifications ADD COLUMN counts_toward_job_outcome INTEGER NOT NULL DEFAULT 1")
            job_columns = {r["name"] for r in conn.execute("PRAGMA table_info(verification_jobs)")}
            if "required_imports" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN required_imports TEXT NOT NULL DEFAULT '[]'")
                if "source" in job_columns:
                    pending = conn.execute("""SELECT job_id,source FROM verification_jobs
                        WHERE status IN ('QUEUED','CLAIMED')""").fetchall()
                    for job in pending:
                        imports = check_lean_source(job["source"], allow_sorry=True).imports
                        conn.execute("UPDATE verification_jobs SET required_imports=? WHERE job_id=?",
                                     (json.dumps(extension_imports(imports)), job["job_id"]))
            if "requires_mathlib" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN requires_mathlib INTEGER NOT NULL DEFAULT 0")
            if "source" in job_columns:
                # Historical Hosts leave the additive field at its default after a rollback.
                for job in conn.execute("""SELECT job_id,source FROM verification_jobs
                        WHERE backend='lean' AND status IN ('QUEUED','CLAIMED') AND requires_mathlib=0
                        AND instr(source,'Mathlib')>0"""):
                    if any(map(mathlib_import, check_lean_source(job["source"], allow_sorry=True).imports)):
                        conn.execute("UPDATE verification_jobs SET requires_mathlib=1 WHERE job_id=?", (job["job_id"],))
            if "overlay_modules" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN overlay_modules TEXT NOT NULL DEFAULT '[]'")
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN overlay_profile TEXT")
            for name, definition in (("preferred_member_id", "TEXT"), ("affinity_until", "REAL"),
                                     ("baseline_id", "TEXT"), ("worker_admission", "TEXT"),
                                     ("claim_id", "TEXT"), ("completion_digest", "TEXT"), ("result_json", "TEXT"),
                                     ("task_id", "TEXT"), ("priority", "INTEGER NOT NULL DEFAULT 0"),
                                     ("blocked_on", "TEXT NOT NULL DEFAULT '[]'"),
                                     ("required_replicas", "INTEGER NOT NULL DEFAULT 1"),
                                     ("replicas", "TEXT NOT NULL DEFAULT '[]'"),
                                     ("replica_members", "TEXT NOT NULL DEFAULT '[]'"),
                                     ("first_claimed_at", "REAL"),
                                     ("completed_at", "REAL"),
                                     ("quorum_conflict", "INTEGER NOT NULL DEFAULT 0"),
                                     ("execution_class", "TEXT"),
                                     ("attempt_class_history", "TEXT NOT NULL DEFAULT '[]'"),
                                     ("node_id", "TEXT"), ("submission_operation", "TEXT"),
                                     ("submission_member_id", "TEXT"), ("submission_agent_id", "TEXT"),
                                     ("submission_lease_epoch", "INTEGER"), ("submission_id", "TEXT"),
                                     ("submission_request_digest", "TEXT"), ("capacity_request_key", "TEXT"),
                                     ("sample_of_job_id", "TEXT"), ("sampled_worker_id", "TEXT"),
                                     ("shared_verdict", "TEXT"),
                                     ("cache_options", "TEXT"), ("source_sha256", "TEXT"),
                                     ("environment_pin", "TEXT"), ("sampled_member_id", "TEXT"),
                                     ("replica_pins", "TEXT NOT NULL DEFAULT '[]'"),
                                     ("job_class", "TEXT NOT NULL DEFAULT 'SHORT' CHECK(job_class IN ('SHORT','LONG'))")):
                if name not in job_columns:
                    conn.execute(f"ALTER TABLE verification_jobs ADD COLUMN {name} {definition}")
            if "job_class" not in job_columns:
                conn.execute("UPDATE verification_jobs SET job_class='LONG' WHERE kind='L2'")
            attempt_columns = {r[1] for r in conn.execute("PRAGMA table_info(verification_attempts)")}
            for name, definition in (("execution_class", "TEXT"), ("retryable", "INTEGER"),
                                     ("counts_toward_job_outcome", "INTEGER"), ("env_result_json", "TEXT"),
                                     ("environment_pin", "TEXT")):
                if name not in attempt_columns:
                    conn.execute(f"ALTER TABLE verification_attempts ADD COLUMN {name} {definition}")
            if "source" in job_columns:
                migrate_active_verifier_replicas(conn)
            conn.execute("""CREATE INDEX IF NOT EXISTS verification_attempt_worker_completion
                ON verification_attempts(worker_id,finished_at) WHERE completion_digest IS NOT NULL""")
            conn.execute("""CREATE INDEX IF NOT EXISTS verification_attempt_member_completion
                ON verification_attempts(member_id,finished_at) WHERE completion_digest IS NOT NULL AND member_id IS NOT NULL""")
            conn.execute("""CREATE INDEX IF NOT EXISTS vjobs_submission
                ON verification_jobs(submission_operation,submission_member_id,submission_agent_id,node_id,
                                     submission_lease_epoch,submission_id,submission_request_digest)""")
            conn.execute("""CREATE INDEX IF NOT EXISTS vjobs_prover_lease
                ON verification_jobs(node_id,submission_lease_epoch,submission_agent_id)
                WHERE status IN ('QUEUED','CLAIMED') AND submission_id IS NOT NULL""")
            submission_columns = {r[1] for r in conn.execute("PRAGMA table_info(submission_attempts)")}
            if "draft_reserved" not in submission_columns:
                conn.execute("ALTER TABLE submission_attempts ADD COLUMN draft_reserved INTEGER NOT NULL DEFAULT 0")
            if recover_submissions:
                reconcile_submission_attempts(conn)
            build_columns = {r[1] for r in conn.execute("PRAGMA table_info(module_build_jobs)")}
            for field in ("assigned_worker", "baseline_id", "image", "inventory_field"):
                if field not in build_columns:
                    conn.execute(f"ALTER TABLE module_build_jobs ADD COLUMN {field} TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS vjobs_claim "
                         "ON verification_jobs(status,backend,priority DESC,created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS vjobs_class "
                         "ON verification_jobs(status,backend,job_class,priority DESC,created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS vjobs_claim_id ON verification_jobs(worker_id,claim_id,status)")
            if "trust_tier" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'AUTHORITATIVE' CHECK(trust_tier IN ('DRAFT','AUTHORITATIVE'))")
                conn.execute("UPDATE verification_jobs SET trust_tier='DRAFT' WHERE kind='L1' AND allow_sorry=1")
                conn.execute("UPDATE verification_jobs SET preferred_member_id=NULL,affinity_until=NULL WHERE trust_tier='AUTHORITATIVE'")
            if "expires_at" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN expires_at REAL")
            conn.execute("""CREATE INDEX IF NOT EXISTS vjobs_capacity_request ON verification_jobs(capacity_request_key)
                WHERE expires_at IS NULL AND capacity_request_key IS NOT NULL""")
            if "source" in job_columns:
                conn.execute("""UPDATE verification_jobs SET source='' WHERE status IN ('DONE','FAILED','EXPIRED')
                                AND source!=''""")
            registry_columns = {r[1] for r in conn.execute("PRAGMA table_info(verifier_modules)")}
            if "content_sha256" in registry_columns:
                conn.execute("ALTER TABLE verifier_modules RENAME COLUMN content_sha256 TO version_sha256")
            task_columns = {r["name"] for r in conn.execute("PRAGMA table_info(tasks)")}
            if "trusted_module_versions" not in task_columns:
                conn.execute("ALTER TABLE tasks ADD COLUMN trusted_module_versions TEXT NOT NULL DEFAULT '{}'")
            if "required_profile" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN required_profile TEXT")
            if "required_modules" not in job_columns:
                conn.execute("ALTER TABLE verification_jobs ADD COLUMN required_modules TEXT NOT NULL DEFAULT '[]'")
            if "required_profile" not in job_columns:
                conn.execute("UPDATE verification_jobs SET required_profile='basic' WHERE backend='mock'")
                # Never silently grant a legacy extension job basic capability.  Source
                # imports are inspected as well as old metadata (which may be incomplete).
                if "source" in job_columns:
                    pending = conn.execute("""SELECT job_id,source,required_imports FROM verification_jobs
                        WHERE backend='lean' AND status IN ('QUEUED','CLAIMED')""").fetchall()
                    for job in pending:
                        imports = check_lean_source(job["source"], allow_sorry=True).imports
                        required = json.loads(job["required_imports"])
                        if not any(extension_module(name.partition("@")[0]) for name in [*imports, *required]):
                            conn.execute("UPDATE verification_jobs SET required_profile='basic' WHERE job_id=?", (job["job_id"],))
            if "overlay_pins" not in task_columns:
                conn.execute("ALTER TABLE tasks ADD COLUMN overlay_pins TEXT NOT NULL DEFAULT '{}'")
            certificate_columns = {r["name"] for r in conn.execute("PRAGMA table_info(certificate_jobs)")}
            if "overlay_modules" not in certificate_columns:
                conn.execute("ALTER TABLE certificate_jobs ADD COLUMN overlay_modules TEXT NOT NULL DEFAULT '[]'")
                conn.execute("ALTER TABLE certificate_jobs ADD COLUMN required_imports TEXT NOT NULL DEFAULT '[]'")
                conn.execute("ALTER TABLE certificate_jobs ADD COLUMN overlay_profile TEXT")
                for job in conn.execute("""SELECT task_id, merged_source, overlay_pins FROM certificate_jobs
                        JOIN tasks USING(task_id) WHERE merged_source IS NOT NULL AND certificate_jobs.status!='READY'"""):
                    try:
                        plan = merged_overlay_plan(conn, job["merged_source"], job["overlay_pins"])
                    except ValueError as exc:
                        conn.execute("UPDATE certificate_jobs SET status='FAILED',diagnostic=? WHERE task_id=?",
                                     (str(exc), job["task_id"]))
                    else:
                        conn.execute("UPDATE certificate_jobs SET overlay_modules=?,required_imports=?,overlay_profile=? WHERE task_id=?",
                                     (*plan, job["task_id"]))
            if "merge_version" not in task_columns:
                conn.execute("ALTER TABLE tasks ADD COLUMN merge_version INTEGER NOT NULL DEFAULT 0")
            if "shared_prelude" not in task_columns:
                conn.execute("ALTER TABLE tasks ADD COLUMN shared_prelude TEXT NOT NULL DEFAULT ''")
            if "allowed_imports" not in task_columns:
                conn.execute("ALTER TABLE tasks ADD COLUMN allowed_imports TEXT NOT NULL DEFAULT '[]'")
                conn.execute("UPDATE tasks SET allowed_imports=imports")
            for name, definition in (
                ("owner_planner", "TEXT"), ("co_planners", "TEXT NOT NULL DEFAULT '[]'"),
                ("priority", "INTEGER NOT NULL DEFAULT 10 CHECK(priority BETWEEN 1 AND 100)"),
                ("tags", "TEXT NOT NULL DEFAULT '[]'"),
                ("dispatch_enabled", "INTEGER NOT NULL DEFAULT 1 CHECK(dispatch_enabled IN (0,1))"),
            ):
                if name not in task_columns:
                    conn.execute(f"ALTER TABLE tasks ADD COLUMN {name} {definition}")
            columns = {r["name"] for r in conn.execute("PRAGMA table_info(nodes)")}
            for name, definition in (
                ("dispatch_paused", "INTEGER NOT NULL DEFAULT 0 CHECK(dispatch_paused IN (0,1))"),
                ("pause_reason", "TEXT NOT NULL DEFAULT ''"), ("pause_category", "TEXT NOT NULL DEFAULT ''"),
                ("dispatch_pause_origin", "TEXT NOT NULL DEFAULT ''"),
                ("replan_count", "INTEGER NOT NULL DEFAULT 0"),
                ("difficulty", "TEXT NOT NULL DEFAULT 'normal' CHECK(difficulty IN ('hard','normal','chore'))"),
                ("min_tier", "TEXT CHECK(min_tier IN ('S','A','B','C'))"),
                ("preferred_tier", "TEXT CHECK(preferred_tier IN ('S','A','B','C'))"),
                ("verified_helpers", "TEXT NOT NULL DEFAULT ''"), ("glue_helpers", "TEXT NOT NULL DEFAULT ''"),
                ("model_id", "TEXT NOT NULL DEFAULT 'unknown'"), ("harness_version", "TEXT NOT NULL DEFAULT 'unknown'"),
                ("depends_on", "TEXT NOT NULL DEFAULT '[]'"), ("session_deadline_at", "REAL"), ("max_verify_attempts", "INTEGER"),
                ("verify_attempts_used", "INTEGER NOT NULL DEFAULT 0"), ("initial_activity_deadline_at", "REAL"),
                ("token_budget", "INTEGER"), ("planner_guidance", "TEXT NOT NULL DEFAULT ''"),
                ("hypothesis_changes", "TEXT"),
            ):
                if name not in columns:
                    conn.execute(f"ALTER TABLE nodes ADD COLUMN {name} {definition}")
            # A lease spanning the upgrade starts accounting at the first observable instant.
            now = time.time()
            for node in conn.execute("""SELECT * FROM nodes n WHERE status='LEASED' AND NOT EXISTS (
                    SELECT 1 FROM contribution_sessions s WHERE s.node_id=n.node_id AND s.lease_epoch=n.lease_epoch
                    AND s.outcome='ACTIVE')"""):
                start = min(now, node["lease_expires_at"])
                start_session(conn, node, node["lease_epoch"], node["claimed_by"], node["model_id"],
                              node["model_family"] or "unknown", node["harness"] or "unknown",
                              node["harness_version"], start)
            # All ways out of LEASED, including pruning descendants, end the session.
            if "token_budget" not in columns or "initial_activity_deadline_at" not in columns:
                conn.execute("DROP TRIGGER IF EXISTS clear_participant_budget")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS clear_participant_budget
                            AFTER UPDATE OF status ON nodes WHEN NEW.status != 'LEASED'
                            AND (NEW.initial_activity_deadline_at IS NOT NULL OR NEW.session_deadline_at IS NOT NULL
                                 OR NEW.max_verify_attempts IS NOT NULL
                                 OR NEW.token_budget IS NOT NULL OR NEW.verify_attempts_used != 0)
                            BEGIN UPDATE nodes SET initial_activity_deadline_at=NULL, session_deadline_at=NULL, max_verify_attempts=NULL,
                                  token_budget=NULL, verify_attempts_used=0 WHERE node_id=NEW.node_id; END""")

    @contextmanager
    def transaction(self, *, write=True):
        if write and self.read_only:
            raise PermissionError("read-only database connections cannot start write transactions")
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield self.conn
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise

    def reclaim_expired_leases(self, now=None):
        with self.transaction() as conn:
            now = time.time() if now is None else now
            broadcasts.apply_grace(conn, now)
            from .exploration import reclaim_expired_explorations
            expired_explorations = reclaim_expired_explorations(conn, now)
            expired = conn.execute("""
                SELECT node_id, lease_epoch, claimed_by,
                       CASE WHEN lease_expires_at = initial_activity_deadline_at
                            THEN 'EXPIRED_INITIAL_INACTIVITY' ELSE 'EXPIRED' END AS outcome
                FROM nodes WHERE status='LEASED' AND lease_expires_at<=?
            """, (now,)).fetchall()
            conn.executemany("""UPDATE nodes SET status='OPEN', claimed_by=NULL, lease_expires_at=NULL
                WHERE node_id=?""", ((row["node_id"],) for row in expired))
            conn.executemany("""UPDATE contribution_sessions SET outcome=?, ended_at=?,
                active_seconds=MAX(0.0,last_activity_at-started_at)
                WHERE node_id=? AND lease_epoch=? AND outcome='ACTIVE'""",
                ((row["outcome"], now, row["node_id"], row["lease_epoch"]) for row in expired))
            conn.executemany("""UPDATE submission_attempts SET state='FAILED',
                error='Lease expired before the submission completed',updated_at=?
                WHERE node_id=? AND lease_epoch=? AND agent_id=? AND state IN ('QUEUED','RUNNING')""",
                ((now, row["node_id"], row["lease_epoch"], row["claimed_by"]) for row in expired))
            for row in expired:
                jobs = conn.execute("""SELECT job_id,kind,backend,attempts,attempt_class_history,lease_epoch,worker_id
                    FROM verification_jobs WHERE status IN ('QUEUED','CLAIMED') AND submission_id IS NOT NULL
                      AND node_id=?
                      AND submission_lease_epoch=? AND submission_agent_id=?""",
                                    (row["node_id"], row["lease_epoch"], row["claimed_by"])).fetchall()
                for job in jobs:
                    backend = "docker" if job["kind"] == "L2" else job["backend"]
                    failure = VerifyResult.failure(backend, "lease expired before remote verification completed")
                    failure.execution_class = "TRANSPORT"
                    failure.retryable = True
                    failure.counts_toward_job_outcome = False
                    failure.suggested_action = "Retry from a current lease with a new submission_id."
                    history = json.loads(job["attempt_class_history"] or "[]")
                    if not isinstance(history, list):
                        history = []
                    history.append(dict(worker_id=job["worker_id"], attempt=job["attempts"], execution_class="TRANSPORT",
                                        retryable=True, counts_toward_job_outcome=False, at=now,
                                        reason="prover lease expired"))
                    conn.execute("""UPDATE verification_attempts SET finished_at=?,execution_class='TRANSPORT',
                        retryable=1,counts_toward_job_outcome=0 WHERE job_id=? AND epoch=? AND finished_at IS NULL""",
                                 (now, job["job_id"], job["lease_epoch"]))
                    conn.execute("""UPDATE verification_jobs SET status='EXPIRED',source='',completed_at=?,
                        result_json=?,execution_class='TRANSPORT',attempt_class_history=? WHERE job_id=?""",
                                 (now, json.dumps(failure.receipt()), json.dumps(history[-64:]), job["job_id"]))
                    self.verification_changed.notify_all()
        for row in expired:
            logging.getLogger(__name__).info("reclaimed expired lease %s", row["node_id"])
        if expired_explorations:
            logging.getLogger(__name__).info("reclaimed %s expired explorations", expired_explorations)
        self.reclaim_expired_verification_jobs(now)
        return len(expired)

    def reclaim_expired_verification_jobs(self, now=None, cooldown_seconds=None):
        if cooldown_seconds is None:
            cooldown_seconds = getattr(self, "lease_cooldown_seconds", 0)
        health_events = []
        with self.verification_changed, self.transaction() as conn:
            now = time.time() if now is None else now
            can_retry = f"({VERIFICATION_RETRY_BUDGET} OR ({DEFERRED_VERIFICATION}))"
            expiring = conn.execute(f"""SELECT job_id,worker_id,attempts,attempt_class_history,
                {can_retry} AS can_retry FROM verification_jobs
                WHERE status='CLAIMED' AND lease_expires_at<=?""", (now,)).fetchall()
            expiring_workers = {}
            for job in expiring:
                worker_id = job["worker_id"]
                if worker_id is not None:
                    expiring_workers[worker_id] = expiring_workers.get(worker_id, 0) + 1
                history = json.loads(job["attempt_class_history"] or "[]")
                if not isinstance(history, list):
                    history = []
                history.append(dict(worker_id=worker_id, attempt=job["attempts"],
                                    execution_class="TRANSPORT", retryable=True,
                                    counts_toward_job_outcome=False, at=now))
                conn.execute("""UPDATE verification_jobs SET execution_class='TRANSPORT',attempt_class_history=?
                    WHERE job_id=?""", (json.dumps(history[-64:], sort_keys=True), job["job_id"]))
                if job["can_retry"]:
                    mark_job_submission(conn, job["job_id"], "QUEUED")
            conn.execute("""UPDATE verification_attempts SET expired=1,finished_at=?,execution_class='TRANSPORT',
                retryable=1,counts_toward_job_outcome=0
                WHERE (job_id,epoch) IN (SELECT job_id,lease_epoch FROM verification_jobs
                WHERE status='CLAIMED' AND lease_expires_at<=?)""", (now, now))
            retried = conn.execute(f"""UPDATE verification_jobs SET status='QUEUED', worker_id=NULL,
                worker_member_id=NULL, worker_admission=NULL, claim_id=NULL, started_at=NULL, lease_expires_at=NULL, affinity_until=NULL
                WHERE status='CLAIMED' AND lease_expires_at<=?
                AND {can_retry}""", (now,)).rowcount
            exhausted = conn.execute(f"""SELECT job_id,kind,backend,status
                FROM verification_jobs
                WHERE (status='CLAIMED' AND lease_expires_at<=? AND NOT {can_retry})
                   OR (status='QUEUED' AND expires_at IS NOT NULL AND expires_at<=?)""", (now, now)).fetchall()
            for job in exhausted:
                backend = "docker" if job["kind"] == "L2" else job["backend"]
                reason = ("verification job expired in queue" if job["status"] == "QUEUED"
                          else "verification job lease expired after max attempts")
                finish_verification_failure(conn, job["job_id"], now, backend, reason)
            for worker_id, losses in expiring_workers.items():
                # Repeated lease losses are execution anomalies; a false verdict is not.
                cooldown_until = now + cooldown_seconds if cooldown_seconds > 0 else None
                worker = conn.execute("""UPDATE verifier_workers SET expired_leases=expired_leases+?,last_expiry_at=?,
                    jobs_failed_transport=jobs_failed_transport+? WHERE worker_id=?
                    RETURNING expired_leases,cooldown_until""", (losses, now, losses, worker_id)).fetchone()
                if (worker and cooldown_until is not None and worker["expired_leases"] >= LEASE_COOLDOWN_THRESHOLD
                        and (worker["cooldown_until"] or 0) <= now):
                    conn.execute("""UPDATE verifier_workers SET cooldown_until=?,cooldown_reason='LEASE_EXPIRY',cooldown_note=NULL
                        WHERE worker_id=?""", (cooldown_until, worker_id))
                    health_events.append(record_event(conn, worker_id, now, "AUTO_COOLDOWN", "LEASE_EXPIRY",
                                                      until=cooldown_until, previous_until=worker["cooldown_until"]))
            expired_certificates = expire_certificate_jobs(conn, now)
            build_retried = conn.execute("""UPDATE module_build_jobs SET status='QUEUED',worker_id=NULL,
                lease_expires_at=NULL,updated_at=? WHERE status='CLAIMED' AND lease_expires_at<=?
                AND attempts<3""", (now, now)).rowcount
            build_failed = conn.execute("""UPDATE module_build_jobs SET status='FAILED',
                diagnostic='module build lease expired',worker_id=NULL,lease_expires_at=NULL,updated_at=?
                WHERE status='CLAIMED' AND lease_expires_at<=? AND attempts>=3""", (now, now)).rowcount
            if retried or exhausted or expired_certificates or build_retried or build_failed:
                self.verification_changed.notify_all()
        for event in health_events:
            log_event(event)
        return retried + len(exhausted) + build_retried + build_failed

    def reclaim_expired_module_builds(self, now=None):
        with self.verification_changed, self.transaction() as conn:
            now = time.time() if now is None else now
            retried = conn.execute("""UPDATE module_build_jobs SET status='QUEUED',worker_id=NULL,
                lease_expires_at=NULL,updated_at=? WHERE status='CLAIMED' AND lease_expires_at<=?
                AND attempts<3""", (now, now)).rowcount
            failed = conn.execute("""UPDATE module_build_jobs SET status='FAILED',
                diagnostic='module build lease expired',worker_id=NULL,lease_expires_at=NULL,updated_at=?
                WHERE status='CLAIMED' AND lease_expires_at<=? AND attempts>=3""", (now, now)).rowcount
            if retried or failed:
                self.verification_changed.notify_all()
            return retried + failed

    def close(self):
        with self.lock:
            self.closed = True
            self.conn.close()
