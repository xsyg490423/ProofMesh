"""Opt-in research orders. Alternatives are not proof obligations."""

import json
import os
import secrets
import time
from contextvars import ContextVar
from typing import NamedTuple

from . import broadcasts
from .attribution import normalize_model_id
from .invites import clean_peer_text, digest, member_identifier, member_roles, static_token_map, string
from .merger import obligation
from .model_tiers import SKELETON_ONLY_TIERS, classify_model

GATEWAY_AGENT = "goldbach-gateway:auto"
FALLBACK_TAG = "goldbach-fallback"
GOLDBACH_STANDBY = "GOLDBACH_STANDBY"

# The host records creation in the task bulletin and issuance in the order timeline.
GATEWAY_TASK = """EXISTS (SELECT 1 FROM task_notes origin WHERE origin.task_id=t.task_id
    AND origin.author_role='host' AND origin.kind='goldbach_created')"""
GATEWAY_PAUSED = """EXISTS (SELECT 1 FROM task_notes pause WHERE pause.task_id=t.task_id
    AND pause.author_role='host' AND pause.kind='goldbach_focus_paused')"""
# Before issuance events, a member could only create orders under their own agent prefix.
# The old gateway instance paired with a different issuer therefore has a known source.
GATEWAY_ORDER = f"""(EXISTS (SELECT 1 FROM exploration_events origin WHERE origin.work_id=w.work_id
    AND origin.kind='goldbach_issued') OR
    (w.planner_agent='{GATEWAY_AGENT}' AND w.delegated_by!='goldbach-gateway'))"""

# Standby pauses gateway dispatch. Existing planner orders still use their own leases.
ORDER_TASK_AVAILABLE = f"""(t.status='ACTIVE' OR
    (t.status='{GOLDBACH_STANDBY}' AND NOT {GATEWAY_ORDER}))"""
DISCOVERABLE_TASK = f"""(t.status='ACTIVE' OR (t.status='{GOLDBACH_STANDBY}' AND EXISTS (
    SELECT 1 FROM explorations w WHERE w.task_id=t.task_id AND NOT {GATEWAY_ORDER}
    AND w.status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED'))))"""


class UnavailableOrder(ValueError):
    """Skip an ineligible order during automatic dispatch."""


class OperatorResearchLimit(ValueError):
    """All research slots for this member are in use."""


DEFAULT_ACTIVE_LIMIT = 8
DEFAULT_DRAFT_LIMIT = 32
HANDOFF_GRACE_SECONDS = 300
OPERATIONS = ("adopt", "guide", "route")
PARTICIPANT_ROLES = ("prover", "planner", "admin")
REPORT_CATEGORIES = ("conjecture", "observation", "question", "checkpoint", "blocked", "complete", "handoff")

# Bound by the transport for one request, never taken from tool arguments.
research_session = ContextVar("research_session", default=None)
handoff_only = ContextVar("research_handoff_only", default=False)
transport_identity_check = ContextVar("transport_identity_check", default=None)
parent_secret = ContextVar("research_parent_secret", default=None)
planner_approval_required = ContextVar("planner_approval_required", default=False)


def check_approval_policy(policy):
    if planner_approval_required.get() and policy == "host":
        raise PermissionError("current approval policy requires Host review")


class Adoption(NamedTuple):
    work_id: int
    agent_id: str
    candidate_id: int
    epoch: int | None
    automatic: bool = False


def integer(value, name, maximum, minimum=1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def participant(agent=None):
    from .service import _identity, check_agent_identity
    role, member, _ = _identity.get()
    if role not in PARTICIPANT_ROLES or not member:
        raise PermissionError("research requires a named participant")
    if agent is not None:
        check_agent_identity(string(agent, "agent_id"))
    return member


def check_credential(conn, member, *, work_id=None, epoch=None):
    """Recheck the authenticated bearer in the same transaction as a protected write."""
    credential = parent_secret.get()
    if research_session.get():
        if research_session.get() != (work_id, epoch):
            raise PermissionError("delegation belongs to another work item")
        grant = conn.execute("""SELECT parent_credential FROM exploration_grants
            WHERE credential=? AND work_id=? AND epoch=? AND operator=? AND handoff_until>?""",
            (credential, work_id, epoch, member, time.time())).fetchone()
        if not grant:
            raise PermissionError("research delegation expired or revoked")
        credential = grant["parent_credential"]
    check = transport_identity_check.get()
    if check is not None:
        if not check(conn, member, credential):
            raise PermissionError("research credential revoked or reassigned")
        return
    if credential:
        # Dynamic rows retain their revocation time.
        token = conn.execute("SELECT member_id,role,revoked_at FROM member_tokens WHERE token_hash=?",
                             (credential,)).fetchone()
        if token and (token["revoked_at"] is not None or token["member_id"] != member
                      or token["role"] not in PARTICIPANT_ROLES):
            raise PermissionError("research credential revoked")


def manager(conn, task_id, *, owner_only=False):
    from .service import assert_can_manage_task
    check_credential(conn, participant())
    assert_can_manage_task(conn, task_id, change_members=owner_only)


def text_field(value, name, limit=4096):
    return string(clean_peer_text(string(value, name, limit)).strip(), name, limit)


SCOPE_DEADLINE = "CASE WHEN w.operations!='[]' THEN w.created_at+60*w.minutes END"
# Older leases can have a stored expiry beyond their formal grant.
LEASE_EXPIRY = "MIN(w.expires_at, COALESCE(" + SCOPE_DEADLINE + ", w.expires_at))"


def work(conn, work_id):
    row = conn.execute(f"""SELECT w.*, {ORDER_STATUS} AS effective_status, {SCOPE_DEADLINE} AS scope_expires_at, {LEASE_EXPIRY} AS lease_expires_at,
        s.enabled, n.version AS current_version, n.status AS node_status, {ORDER_TASK_AVAILABLE} AS task_available, {GATEWAY_ORDER} AS gateway_order
        FROM explorations w JOIN nodes n USING(node_id)
        JOIN tasks t ON t.task_id=w.task_id JOIN exploration_settings s ON s.task_id=w.task_id
        WHERE w.work_id=:id""", dict(id=integer(work_id, "work_id", 2**63 - 1), now=time.time())).fetchone()
    if not row:
        raise ValueError("unknown exploration")
    return {**row, "status": row["effective_status"]}


def current_target(row):
    return (row["enabled"] and row["task_available"] and row["version"] == row["current_version"]
            and row["node_status"] not in ("VERIFIED", "PRUNED"))


def current(row):
    if not current_target(row):
        raise ValueError("exploration disabled or target changed")


def event(conn, row, agent, kind, content="", *, target=None, source=None, decision=None, candidate=None, tokens_used=None):
    return conn.execute("""INSERT INTO exploration_events
        (work_id,operator,agent,epoch,kind,content,target_work,source_event,decision_id,candidate,tokens_used,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", (row["work_id"], participant(agent), agent, row["epoch"],
        kind, content, target, source, decision, candidate, tokens_used, time.time())).lastrowid


def subtree_target(conn, row, node_id):
    lineage = conn.execute("""WITH RECURSIVE lineage(node_id,parent_node_id,version) AS (
        SELECT node_id,parent_node_id,version FROM nodes WHERE node_id=? AND task_id=? AND status!='PRUNED'
        UNION ALL SELECT n.node_id,n.parent_node_id,n.version FROM nodes n JOIN lineage l ON l.parent_node_id=n.node_id
        WHERE n.status!='PRUNED')
        SELECT node_id,version FROM lineage""", (node_id, row["task_id"]))
    versions = dict(lineage)
    if row["node_id"] not in versions:
        raise PermissionError("node outside the delegated subtree")
    return versions


def account_tokens(conn, row, epoch, tokens_used):
    if tokens_used is None:
        return
    integer(tokens_used, "tokens_used", 2**31 - 1, 0)
    conn.execute("""UPDATE explorations SET tokens_used=tokens_used+?,
        lease_tokens_used=lease_tokens_used+CASE WHEN epoch=? THEN ? ELSE 0 END WHERE work_id=?""",
        (tokens_used, epoch, tokens_used, row["work_id"]))


def consume_compile(conn, row, agent_id, kind, source=None):
    changed = conn.execute("""UPDATE exploration_settings SET drafts_used=drafts_used+1
        WHERE task_id=? AND enabled=1 AND drafts_used<draft_limit""", (row["task_id"],)).rowcount
    if not changed:
        raise ValueError("research verification budget exhausted")
    event(conn, row, agent_id, kind, source=source)


# A review always names an immutable candidate event. Old databases use the same timeline.
UNREVIEWED_CANDIDATE = """e.kind='candidate' AND e.event_id=(
    SELECT MAX(v.event_id) FROM exploration_events v WHERE v.work_id=e.work_id AND v.kind='candidate')
    AND NOT EXISTS (SELECT 1 FROM exploration_events r WHERE r.work_id=e.work_id
        AND r.source_event=e.event_id AND r.kind IN ('candidate_returned','candidate_rejected','adopted'))"""
# The payload freezes every ancestor including the target. Node IDs and parent links are
# immutable. A temporary formal Prover lease does not invalidate the frozen statement.
FROZEN_TARGET = """NOT EXISTS (SELECT 1 FROM json_each(e.candidate,'$.ancestor_versions') frozen
    LEFT JOIN nodes actual ON actual.node_id=frozen.key
    WHERE actual.version IS NOT frozen.value OR actual.status IN ('VERIFIED','PRUNED'))
    AND NOT EXISTS (SELECT 1 FROM nodes child
        WHERE child.parent_node_id=json_extract(e.candidate,'$.target_node_id') AND child.status!='PRUNED'
        AND child.node_id NOT IN (SELECT value FROM json_each(e.candidate,'$.keep_children') WHERE value IS NOT NULL))"""
CURRENT_CANDIDATE = UNREVIEWED_CANDIDATE + " AND " + FROZEN_TARGET

# OPEN / BUDGET_EXHAUSTED include older hosts' handoffs. A later lease must never
# inherit an earlier epoch's pending draft.
REVIEWABLE_ORDER = f"""(w.status IN ('CANDIDATE','OPEN','BUDGET_EXHAUSTED')
    OR (w.status='LEASED' AND {LEASE_EXPIRY}<=:now))"""
PENDING_CANDIDATES = f""" FROM explorations w JOIN exploration_events e USING(work_id)
    JOIN nodes n ON n.node_id=w.node_id JOIN tasks t ON t.task_id=w.task_id
    JOIN exploration_settings s ON s.task_id=w.task_id
    WHERE w.task_id=:task AND {REVIEWABLE_ORDER} AND e.epoch=w.epoch AND s.enabled AND {ORDER_TASK_AVAILABLE}
    AND n.version=w.version AND n.status NOT IN ('VERIFIED','PRUNED') AND {CURRENT_CANDIDATE}"""

# Restore legacy exhausted orders at read time, with candidate review taking precedence.
CANDIDATE_STATUS = f"""(SELECT CASE WHEN NOT ({FROZEN_TARGET}) THEN 'SUPERSEDED'
    WHEN {REVIEWABLE_ORDER} THEN 'CANDIDATE' ELSE w.status END
    FROM exploration_events e WHERE e.work_id=w.work_id AND e.epoch=w.epoch AND {UNREVIEWED_CANDIDATE})"""
ORDER_STATUS = f"""COALESCE(CASE WHEN w.epoch>0 AND w.status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED')
    THEN {CANDIDATE_STATUS} END, CASE
    WHEN w.status IN ('OPEN','LEASED','BUDGET_EXHAUSTED') AND w.operations!='[]'
        AND w.created_at+60*w.minutes<=:now THEN 'GRANT_EXPIRED'
    WHEN w.status='BUDGET_EXHAUSTED' OR (w.status='LEASED' AND w.expires_at<=:now) THEN 'OPEN'
    ELSE w.status END)"""


ACTIVE_LEASES = f""" FROM explorations w JOIN nodes n ON n.node_id=w.node_id
    JOIN tasks t ON t.task_id=w.task_id
    WHERE w.status='LEASED' AND {LEASE_EXPIRY}>:now AND {ORDER_STATUS}='LEASED' AND w.version=n.version
        AND n.status NOT IN ('PRUNED','VERIFIED') AND {ORDER_TASK_AVAILABLE}"""


def reclaim_expired_explorations(conn, now=None):
    """Persist cleanup for leases and targets that can no longer execute."""
    now = time.time() if now is None else now
    stale_target = """EXISTS (SELECT 1 FROM nodes n WHERE n.node_id=w.node_id
        AND (n.version!=w.version OR n.status IN ('VERIFIED','PRUNED')))"""
    unavailable_task = f"""NOT EXISTS (SELECT 1 FROM tasks t WHERE t.task_id=w.task_id
        AND {ORDER_TASK_AVAILABLE})"""
    grant_expired = """w.operations!='[]' AND w.created_at+60*w.minutes<=:now"""
    lease_expired = """w.status='LEASED' AND COALESCE(w.expires_at,0)<=:now"""
    return conn.execute(f"""UPDATE explorations AS w SET status=CASE
        WHEN {stale_target} OR {unavailable_task} THEN 'SUPERSEDED'
        WHEN w.status IN ('OPEN','LEASED','BUDGET_EXHAUSTED') AND {grant_expired} THEN 'GRANT_EXPIRED'
        WHEN {lease_expired} THEN 'OPEN'
        ELSE w.status END
        WHERE w.status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED')
          AND ({stale_target} OR {unavailable_task} OR {grant_expired} OR {lease_expired})""",
        {"now": now}).rowcount


def finish_lease(conn, row):
    conn.execute("""UPDATE exploration_grants SET handoff_until=MIN(handoff_until,?)
        WHERE work_id=? AND epoch=?""", (time.time() + HANDOFF_GRACE_SECONDS, row["work_id"], row["epoch"]))


def release_revoked_grants(conn, token_id):
    """Return only leases claimed with this dynamic credential, atomically with revocation."""
    conn.execute("""UPDATE exploration_grants SET handoff_until=MIN(handoff_until,?)
        WHERE parent_credential=(SELECT token_hash FROM member_tokens WHERE token_id=? AND revoked_at IS NOT NULL)""",
        (time.time(), token_id))
    leases = conn.execute("""SELECT w.work_id,w.epoch FROM explorations w
        JOIN exploration_grants g ON g.work_id=w.work_id AND g.epoch=w.epoch
        JOIN member_tokens m ON m.token_hash=g.parent_credential
        WHERE m.token_id=? AND m.revoked_at IS NOT NULL AND w.status='LEASED'""", (token_id,)).fetchall()
    for lease in leases:
        conn.execute("""INSERT INTO exploration_events(work_id,operator,agent,epoch,kind,content,created_at)
            VALUES(?,'host','host',?,'revoked','Parent membership credential revoked',?)""",
            (lease["work_id"],lease["epoch"],time.time()))
        conn.execute("""UPDATE explorations SET status=CASE WHEN EXISTS(
            SELECT 1 FROM exploration_events e WHERE work_id=? AND """ + CURRENT_CANDIDATE + """) THEN 'CANDIDATE' ELSE 'OPEN' END
            WHERE work_id=?""", (lease["work_id"],lease["work_id"]))


def require_operation(row, operation):
    if operation not in json.loads(row["operations"]):
        raise PermissionError("subtree write grant required for this operation")
    if time.time() >= row["created_at"] + 60 * row["minutes"]:
        raise PermissionError("formal subtree grant expired")


def configure(conn, task_id, enabled, active_limit=None, draft_limit=None):
    from .service import _identity
    check_credential(conn, _identity.get()[1])
    if type(enabled) is not bool:
        raise ValueError("exploration_enabled must be boolean")
    prior = conn.execute("SELECT * FROM exploration_settings WHERE task_id=?", (task_id,)).fetchone()
    active = integer(active_limit if active_limit is not None else (prior["max_active"] if prior else DEFAULT_ACTIVE_LIMIT),
                     "exploration_active_limit", 100)
    drafts = integer(draft_limit if draft_limit is not None else (prior["draft_limit"] if prior else DEFAULT_DRAFT_LIMIT),
                     "exploration_draft_limit", 10000, 0)
    conn.execute("""INSERT INTO exploration_settings(task_id,enabled,max_active,draft_limit)
        VALUES(?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET enabled=excluded.enabled,
        max_active=excluded.max_active,draft_limit=excluded.draft_limit""", (task_id, enabled, active, drafts))
    if prior and prior["enabled"] and not enabled:
        stop_orders(conn, task_id, _identity.get()[1] or "admin", "STOPPED", "Exploration disabled by administrator")


def stop_orders(conn, task_id, operator, end_status, reason):
    now = time.time()
    conn.execute("""UPDATE exploration_grants SET handoff_until=MIN(handoff_until,?) WHERE work_id IN
        (SELECT work_id FROM explorations WHERE task_id=?)""", (now + HANDOFF_GRACE_SECONDS, task_id))
    stopped = conn.execute("""UPDATE explorations AS w SET status=:end_status
        WHERE w.task_id=:task AND (w.status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED')
            OR (w.status='FOCUS_PAUSED' AND :end_status='GOLDBACH_PROVED'))
        RETURNING work_id,epoch""", dict(task=task_id, end_status=end_status)).fetchall()
    conn.executemany("""INSERT INTO exploration_events(work_id,operator,agent,epoch,kind,content,created_at)
        VALUES(?,?,'host',?,'stopped',?,?)""",
        ((row["work_id"], operator, row["epoch"], reason, now) for row in stopped))


def pending_decision_tasks(conn, role, member):
    from .service import authenticated_as, can_manage_task
    if not member or role not in ("planner", "admin"):
        return []
    rows = conn.execute("""SELECT DISTINCT t.task_id,t.owner_planner FROM exploration_decisions d
        JOIN tasks t USING(task_id) WHERE d.resolved_by IS NULL ORDER BY t.task_id""")
    with authenticated_as(role, member):
        return [dict(row) for row in rows if can_manage_task(conn, row["task_id"])]


# Only participant reports contribute evidence. Delivery receipts and resolutions are bookkeeping.
DECISION_REPORT = "kind NOT IN ('decision_received','resolved')"


def work_results(conn, work_id, epoch, since_id, limit, nonce, decision_id=None):
    """One result per obstacle, visible from the later of the report and the owner's decision."""
    from .service import spotlight_untrusted
    rows = conn.execute(f"""WITH reports AS (
        SELECT decision_id, MIN(event_id) AS first_report FROM exploration_events report
        WHERE decision_id IS NOT NULL AND {DECISION_REPORT}
          AND (:decision IS NULL OR decision_id=:decision)
          AND ((work_id=:work AND (:epoch IS NULL OR epoch=:epoch))
               OR (target_work=:work AND (:epoch IS NULL OR EXISTS (
                   SELECT 1 FROM exploration_events receipt WHERE receipt.work_id=:work
                   AND receipt.epoch=:epoch AND receipt.kind='decision_received'
                   AND receipt.source_event=report.event_id))))
        GROUP BY decision_id
    ) SELECT d.decision_id,d.resolved_by,d.resolution,
             MAX(r.first_report,e.event_id) AS delivery_event
      FROM reports r JOIN exploration_decisions d USING(decision_id)
      JOIN exploration_events e ON e.decision_id=d.decision_id AND e.kind='resolved'
      WHERE MAX(r.first_report,e.event_id)>:since
      ORDER BY delivery_event LIMIT :limit""",
        {"work": work_id, "epoch": epoch, "since": since_id, "limit": limit, "decision": decision_id})
    decisions = [{**row, "resolution": spotlight_untrusted(row["resolution"], nonce)} for row in rows]
    if decision_id is not None:
        return decisions
    reviews = conn.execute("""SELECT r.kind,c.event_id AS candidate_id,r.operator AS reviewer,
        r.content AS resolution,r.event_id AS delivery_event FROM exploration_events c
        JOIN exploration_events r ON r.source_event=c.event_id AND r.work_id=c.work_id
        WHERE c.work_id=:work AND (:epoch IS NULL OR c.epoch=:epoch) AND c.kind='candidate'
        AND r.kind IN ('candidate_returned','candidate_rejected','adopted','adoption_failed')
        AND r.event_id>:since ORDER BY r.event_id LIMIT :limit""",
        dict(work=work_id, epoch=epoch, since=since_id, limit=limit))
    decisions.extend({**r, "resolution": spotlight_untrusted(r["resolution"], nonce)} for r in reviews)
    return sorted(decisions, key=lambda item: item["delivery_event"])[:limit]


class ExplorationService:
    def _static_participant_map(self):
        if self.static_participant_credentials is not None:
            return self.static_participant_credentials
        tokens = static_token_map(os.getenv("PROOFMESH_TOKENS_FILE")) or {}
        return {digest(key): identity["member_id"] if member_roles(identity)[0] in PARTICIPANT_ROLES else None
                for key, identity in tokens.items()}

    def _active_parent_credential(self, conn, member, credential):
        from . import github_auth, device_auth
        github = github_auth.identity(github_auth.session(conn, credential)) or device_auth.device_identity(conn, credential)
        if github:
            return github[2] == member and github[0] in PARTICIPANT_ROLES
        if not github_auth.legacy_allowed(conn, member):
            return False
        participants = self._static_participant_map()
        if credential in participants:
            return participants[credential] == member
        return conn.execute("""SELECT 1 FROM member_tokens WHERE token_hash=? AND member_id=?
            AND revoked_at IS NULL AND role IN ('prover','planner','admin')""",
            (credential, member)).fetchone() is not None

    def _eligible_exploration_assignee(self, conn, member, granted_at):
        from . import github_auth
        if conn.execute("""SELECT 1 FROM github_members,json_each(roles) WHERE member_id=? AND joined_at<=?
                AND value IN ('prover','planner','admin')""", (member, granted_at)).fetchone():
            return True
        if not github_auth.legacy_allowed(conn, member):
            return False
        if member in self._static_participant_map().values():
            return True
        return conn.execute("""SELECT 1 FROM member_tokens WHERE member_id=? AND revoked_at IS NULL
                AND role IN ('prover','planner','admin') AND created_at<=?""", (member, granted_at)).fetchone() is not None

    def _validate_exploration_assignee(self, conn, member, granted_at):
        if not self._eligible_exploration_assignee(conn, member, granted_at):
            raise ValueError("research assignee needs an active registered participant membership")

    def _formal_membership_continues(self, conn, row, epoch):
        member = row["assigned_to"]
        if not self._eligible_exploration_assignee(conn, member, row["created_at"]):
            return False
        # HTTP claims retain the credential that established this lease, including across host restarts.
        # An unclaimed order or local service claim has only the original membership check.
        grant = conn.execute("SELECT parent_credential FROM exploration_grants WHERE work_id=? AND epoch=?",
                             (row["work_id"], epoch)).fetchone()
        return not grant or not grant[0] or self._active_parent_credential(conn, member, grant[0])

    def _check_lease_credential(self, conn, row, member, epoch):
        check_credential(conn, member, work_id=row["work_id"], epoch=epoch)
        if row["scope_expires_at"] is not None and not self._formal_membership_continues(conn, row, epoch):
            raise PermissionError("formal subtree membership is no longer continuous")

    def _require_exploration_holder(self, conn, row, agent_id, epoch):
        current(row)
        member = participant(agent_id)
        integer(epoch, "epoch", 2**63 - 1)
        now = time.time()
        if row["scope_expires_at"] is not None and row["scope_expires_at"] <= now:
            raise PermissionError("formal subtree grant expired")
        self._check_lease_credential(conn, row, member, epoch)
        if (member != row["operator"] or agent_id != row["agent"] or epoch != row["epoch"]
                or row["status"] != "LEASED" or broadcasts.lease_limit(conn, row["task_id"], row["lease_expires_at"]) <= now):
            raise PermissionError("active research lease required")

    def exploration_available(self):
        with self.db.transaction(write=False) as conn:
            return conn.execute(f"""SELECT 1 FROM exploration_settings s JOIN tasks t USING(task_id)
                WHERE s.enabled AND {DISCOVERABLE_TASK} LIMIT 1""").fetchone() is not None

    def exploration_discovery(self, role, member):
        if not member:
            return False
        if self.exploration_available():
            return True
        with self.db.transaction(write=False) as conn:
            pending = pending_decision_tasks(conn, role, member)
            if any(role == "admin" or t["owner_planner"] == member for t in pending):
                return "resolve"
            return "inbox" if pending else False

    def authenticate_exploration(self, secret):
        with self.db.transaction(write=False) as conn:
            now = time.time()
            row = conn.execute(f"""SELECT g.*,w.epoch AS current_epoch,{ORDER_STATUS} AS status,{LEASE_EXPIRY} AS lease_expires_at,s.enabled,
                    w.version,n.version AS current_version,n.status AS node_status,{ORDER_TASK_AVAILABLE} AS task_available
                FROM exploration_grants g JOIN explorations w USING(work_id)
                JOIN exploration_settings s USING(task_id) JOIN nodes n ON n.node_id=w.node_id
                JOIN tasks t ON t.task_id=w.task_id WHERE g.credential=:credential AND g.handoff_until>:now""",
                dict(credential=digest(secret), now=now)).fetchone()
            if not row:
                return None
            if self._active_parent_credential(conn, row["operator"], row["parent_credential"]):
                live = (row["epoch"] == row["current_epoch"] and row["status"] == "LEASED"
                        and row["lease_expires_at"] > now and current_target(row))
                return row["operator"], (row["work_id"], row["epoch"]), not live
        return None

    def delegate_exploration(self, task_id, node_id, agent_id, directions, assigned_to=None,
                             allow_apply=False, available_minutes=30, token_budget=None, operations=None):
        author = participant(agent_id)
        if not isinstance(directions, list) or not 1 <= len(directions) <= 8:
            raise ValueError("supply one to eight research directions")
        directions = [text_field(value, "direction") for value in directions]
        self._check_proposal_fields(directions)
        if assigned_to is not None:
            assigned_to = member_identifier(assigned_to)
        if type(allow_apply) is not bool or (allow_apply and not assigned_to):
            raise ValueError("subtree execution requires a named assignee")
        if operations is None:
            operations = list(OPERATIONS) if allow_apply else []
        if (not isinstance(operations, list) or len(operations) > len(OPERATIONS) or any(op not in OPERATIONS for op in operations)
                or len(set(operations)) != len(operations)):
            raise ValueError("operations must be a list of distinct adopt, guide, or route permissions")
        if operations and not assigned_to:
            raise ValueError("subtree operations require a named assignee")
        encoded_operations = json.dumps(sorted(operations))
        minutes = integer(available_minutes, "available_minutes", 1440)
        with self.db.transaction() as conn:
            manager(conn, task_id, owner_only=bool(operations))
            granted_at = time.time()
            if assigned_to is not None:
                self._validate_exploration_assignee(conn, assigned_to, granted_at)
            target = self._node(conn, node_id)
            settings = conn.execute("""SELECT enabled FROM exploration_settings JOIN tasks USING(task_id)
                WHERE task_id=? AND status='ACTIVE'""", (task_id,)).fetchone()
            if (target["task_id"] != task_id or not settings or not settings[0]
                    or target["status"] in ("PRUNED", "VERIFIED")):
                raise ValueError("active research target required")
            ids = []
            for direction in directions:
                previous = conn.execute("""SELECT w.*, """ + ORDER_STATUS + """ AS effective_status
                    FROM explorations w WHERE node_id=:node AND version=:version AND direction=:direction
                    AND status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED') ORDER BY work_id DESC LIMIT 1""",
                    dict(now=granted_at, node=node_id, version=target["version"], direction=direction)).fetchone()
                if previous:
                    status = previous["effective_status"]
                    if previous["operations"] != "[]" and not self._formal_membership_continues(
                            conn, previous, previous["epoch"]):
                        status = "GRANT_EXPIRED"
                    elif (previous["operations"] == "[]" and status == "OPEN"
                          and previous["assigned_to"] is not None and previous["assigned_to"] != assigned_to
                          and not self._eligible_exploration_assignee(conn, previous["assigned_to"], granted_at)):
                        status = "SUPERSEDED"
                    if status in ("GRANT_EXPIRED", "SUPERSEDED"):
                        finish_lease(conn, previous)
                        conn.execute("UPDATE explorations SET status=? WHERE work_id=?", (status, previous["work_id"]))
                        previous = None
                if previous:
                    if (previous["assigned_to"], previous["operations"], previous["minutes"]) != (
                            assigned_to, encoded_operations, minutes):
                        raise ValueError("duplicate research direction with different assignment, operations or duration")
                    ids.append(previous["work_id"])
                    continue
                # Fill the legacy NOT NULL column with its original default for older hosts.
                ids.append(conn.execute("""INSERT INTO explorations(task_id,node_id,version,direction,
                    delegated_by,planner_agent,assigned_to,operations,minutes,token_budget,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,8000,?)""", (task_id, node_id, target["version"], direction, author,
                    agent_id, assigned_to, encoded_operations, minutes, granted_at)).lastrowid)
        return {"work_ids": ids}

    def _handoff_until(self, conn, row, claim):
        if claim["handoff_until"] is not None:
            return claim["handoff_until"]
        # Before local service claims recorded grants, the claim event supplied the fallback.
        if row["epoch"] == claim["epoch"] and row["lease_expires_at"] is not None:
            expiry = row["lease_expires_at"]
        else:
            expiry = min(json.loads(claim["content"])["deadline"], claim["created_at"] + self.db.lease_ttl)
        stopped = conn.execute("""SELECT MIN(created_at) FROM exploration_events
            WHERE work_id=? AND epoch>=? AND kind IN ('stopped','closed')""", (row["work_id"], claim["epoch"])).fetchone()[0]
        return min(expiry, stopped if stopped is not None else expiry) + HANDOFF_GRACE_SECONDS

    def _preserve_legacy_handoff(self, conn, row):
        claim = conn.execute("""SELECT e.epoch,e.operator,e.content,e.created_at,g.handoff_until
            FROM exploration_events e LEFT JOIN exploration_grants g USING(work_id,epoch,operator)
            WHERE e.work_id=? AND e.epoch=? AND e.kind='claimed' AND g.work_id IS NULL""",
            (row["work_id"], row["epoch"])).fetchone()
        if claim:
            # Older local leases lacked a grant row. Keep their actual expiry across takeover.
            conn.execute("INSERT INTO exploration_grants VALUES(?,?,?,?,?,?)",
                         (f"local:{row['work_id']}:{claim['epoch']}", row["work_id"], claim["epoch"],
                          claim["operator"], "", self._handoff_until(conn, row, claim)))

    def claim_exploration(self, work_id, agent_id, available_minutes=None, token_budget=None, *, model_id="unknown"):
        member = participant(agent_id)
        with self.db.transaction() as conn:
            check_credential(conn, member)
            tier = self._exploration_claim_tier(model_id)
            if tier in SKELETON_ONLY_TIERS:
                raise PermissionError(f"exploration requires model tier B or higher (got {tier})")
            return self._claim_order(conn, work_id, agent_id, member, available_minutes)

    def claim_next_exploration(self, agent_id, task_id=None, *, model_id="unknown"):
        member = participant(agent_id)
        self.db.reclaim_expired_leases()
        with self.db.transaction() as conn:
            check_credential(conn, member)
            tier = self._exploration_claim_tier(model_id)
            if tier in SKELETON_ONLY_TIERS:
                return {"dispatched": False, "reason": "exploration_requires_tier_b", "caller_tier": tier}
            schedule = broadcasts.policy(conn)
            if not broadcasts.permits(schedule, task_id or schedule["task_id"]):
                return {"dispatched": False, "reason": "global_schedule"}
            rows = self._open_orders(conn, member, task_id or schedule["task_id"])
            for row in rows:
                try:
                    lease = self._claim_order(conn, row["work_id"], agent_id, member, None)
                except OperatorResearchLimit:
                    return {"dispatched": False, "reason": "operator_research_concurrency_limit"}
                except UnavailableOrder:
                    continue
                return {"dispatched": True, **lease}
            return {"dispatched": False, "reason": "no_eligible_research_order"}

    def _exploration_claim_tier(self, model_id):
        return classify_model(normalize_model_id(model_id), self.routing_tier_overrides)["tier"]

    @staticmethod
    def _open_orders(conn, member, task_id):
        return conn.execute(f"""SELECT w.work_id FROM explorations w
            JOIN exploration_settings s USING(task_id) JOIN tasks t USING(task_id)
            JOIN nodes n ON n.node_id=w.node_id
            WHERE {ORDER_TASK_AVAILABLE} AND s.enabled AND n.version=w.version
            AND n.status NOT IN ('PRUNED','VERIFIED') AND w.status IN ('OPEN','LEASED','BUDGET_EXHAUSTED')
            AND (w.status!='LEASED' OR w.expires_at<=?) AND (w.assigned_to IS NULL OR w.assigned_to=?)
            AND (? IS NULL OR w.task_id=?)
            ORDER BY {GATEWAY_ORDER}, t.priority DESC, w.work_id""",
            (time.time(), member, task_id, task_id)).fetchall()

    def _order_terms(self, conn, work_id, member, available_minutes=None):
        row = work(conn, work_id)
        current(row)
        if row["assigned_to"] not in (None, member):
            raise PermissionError("exploration is assigned to another member")
        now = time.time()
        if row["scope_expires_at"] is not None:
            if row["scope_expires_at"] <= now:
                raise UnavailableOrder("formal subtree grant expired")
            if not self._formal_membership_continues(conn, row, row["epoch"]):
                raise UnavailableOrder("formal subtree assignee needs an active registered participant membership")
        if row["status"] != "OPEN" and not (row["status"] == "LEASED" and row["lease_expires_at"] <= now):
            raise UnavailableOrder("exploration is unavailable")
        if conn.execute("SELECT count(*)" + ACTIVE_LEASES + " AND operator=:member", dict(now=now, member=member)).fetchone()[0] >= 2:
            raise OperatorResearchLimit("operator research concurrency limit")
        cap = conn.execute("SELECT max_active FROM exploration_settings WHERE task_id=?", (row["task_id"],)).fetchone()[0]
        if conn.execute("SELECT count(*)" + ACTIVE_LEASES + " AND w.task_id=:task", dict(now=now, task=row["task_id"])).fetchone()[0] >= cap:
            raise UnavailableOrder("task research concurrency limit")
        minutes = row["minutes"] if available_minutes is None else integer(available_minutes, "available_minutes", row["minutes"])
        return row, now, minutes

    def _claim_order(self, conn, work_id, agent_id, member, available_minutes):
        row, now, minutes = self._order_terms(conn, work_id, member, available_minutes)
        if not broadcasts.permits(broadcasts.policy(conn), row["task_id"]):
            raise ValueError("global schedule blocks new exploration claims")
        secret = "pmx_" + secrets.token_urlsafe(32)
        deadline = now + 60 * minutes
        if row["scope_expires_at"] is not None:
            deadline = min(deadline, row["scope_expires_at"])
        expires = min(now + self.db.lease_ttl, deadline)
        if row["epoch"]:
            self._preserve_legacy_handoff(conn, row)
            conn.execute("""UPDATE exploration_grants SET handoff_until=MIN(handoff_until,?)
                WHERE work_id=? AND epoch=?""", (now + HANDOFF_GRACE_SECONDS, work_id, row["epoch"]))
        conn.execute("""UPDATE explorations SET operator=?,agent=?,epoch=epoch+1,status='LEASED',
            expires_at=?,deadline=?,claimed_budget=NULL,lease_tokens_used=0 WHERE work_id=?""",
            (member, agent_id, expires, deadline, work_id))
        claimed = work(conn, work_id)
        # Local service leases also need a durable handoff deadline across takeovers.
        conn.execute("""INSERT INTO exploration_grants VALUES(?,?,?,?,?,?)""",
                     (digest(secret), work_id, claimed["epoch"], member, parent_secret.get() or "",
                      expires + HANDOFF_GRACE_SECONDS))
        event(conn, claimed, agent_id, "claimed", json.dumps({"deadline": deadline}))
        return {"work_id": work_id, "task_id": row["task_id"], "node_id": row["node_id"], "version": row["version"],
                "epoch": claimed["epoch"], "expires_at": expires, "token_budget": None,
                "delegation_token": secret if parent_secret.get() else None}

    def renew_exploration(self, work_id, agent_id, epoch):
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            self._require_exploration_holder(conn, row, agent_id, epoch)
            now = time.time()
            deadline = row["deadline"]
            if deadline is None:
                deadline = now + 60 * row["minutes"]
            if row["scope_expires_at"] is not None:
                deadline = min(deadline, row["scope_expires_at"])
            expires = broadcasts.lease_limit(conn, row["task_id"], min(now + self.db.lease_ttl, deadline))
            conn.execute("UPDATE explorations SET expires_at=?,deadline=? WHERE work_id=?", (expires, deadline, work_id))
            conn.execute("UPDATE exploration_grants SET handoff_until=? WHERE work_id=? AND epoch=?",
                         (expires + HANDOFF_GRACE_SECONDS, work_id, epoch))
            return {"expires_at": expires}

    def read_exploration_context(self, work_id, agent_id, epoch, node_id=None, after_node_id=None, limit=30):
        from .service import identifier
        integer(limit, "limit", 100)
        cursor = "" if after_node_id is None else identifier(after_node_id)
        with self.db.transaction(write=False) as conn:
            row = work(conn, work_id)
            self._require_exploration_holder(conn, row, agent_id, epoch)
            root = row["node_id"]
            target = root if node_id is None else identifier(node_id)
            if target != root:
                subtree_target(conn, row, target)
            node = self._node(conn, target)
            # Only the selected goal carries Lean source. The index contains scoped identifiers and versions.
            targets = conn.execute("""WITH RECURSIVE subtree(node_id,parent_node_id,version,status) AS (
                SELECT node_id,NULL,version,status FROM nodes WHERE node_id=? AND task_id=?
                UNION ALL SELECT n.node_id,n.parent_node_id,n.version,n.status
                FROM nodes n JOIN subtree s ON n.parent_node_id=s.node_id WHERE n.task_id=? AND n.status!='PRUNED')
                SELECT * FROM subtree WHERE node_id>? ORDER BY node_id LIMIT ?""",
                (root, row["task_id"], row["task_id"], cursor, limit + 1)).fetchall()
            return {"work_id": work_id, "task_id": row["task_id"], "root_node_id": root,
                    "target": self._proof_context(node), "targets": [dict(item) for item in targets[:limit]],
                    "next_after_node_id": targets[limit - 1]["node_id"] if len(targets) > limit else None}

    def list_exploration(self, task_id=None, work_id=None, since_id=0, limit=30, decisions_only=False, after_work_id=0):
        from .service import PEER_POLICY, _identity, spotlight_untrusted
        member = participant()
        if type(decisions_only) is not bool:
            raise ValueError("decisions_only must be boolean")
        integer(since_id, "since_id", 2**63 - 1, 0)
        integer(after_work_id, "after_work_id", 2**63 - 1, 0)
        integer(limit, "limit", 100)
        nonce = secrets.token_hex(16)
        results = {}
        with self.db.transaction(write=decisions_only) as conn:
            if not research_session.get():
                check_credential(conn, member)
            if work_id is not None:
                order = work(conn, work_id)
                if task_id is not None and task_id != order["task_id"]:
                    raise ValueError("work item belongs to another task")
                task_id = order["task_id"]
                scope = research_session.get()
                if scope and handoff_only.get():
                    self._check_lease_credential(conn, order, member, scope[1])
                    if decisions_only:
                        raise PermissionError("delegation cannot access the planner inbox")
                    return {"results": work_results(conn, work_id, scope[1], since_id, limit, nonce),
                            "untrusted_data_delimiter": f"PM_UNTRUSTED_{nonce}", "peer_policy": PEER_POLICY}
                if scope:
                    self._require_exploration_holder(conn, order, order["agent"], scope[1])
                results["results"] = work_results(conn, work_id, None, since_id, limit, nonce)
            elif research_session.get():
                raise PermissionError("delegated reads require work_id")
            if task_id is None:
                rows = conn.execute(f"""SELECT s.task_id,t.owner_planner FROM exploration_settings s
                    JOIN tasks t USING(task_id) WHERE s.enabled AND {DISCOVERABLE_TASK} ORDER BY {GATEWAY_TASK}, s.task_id""")
                tasks = {row["task_id"]: dict(row) for row in rows}
                for pending in pending_decision_tasks(conn, _identity.get()[0], member):
                    tasks.setdefault(pending["task_id"], pending)
                return {"tasks": list(tasks.values())}
            if decisions_only:
                manager(conn, task_id)
                rows = conn.execute(f"""SELECT d.*, MIN(e.event_id) AS first_event, COUNT(*) AS reports FROM exploration_decisions d
                    JOIN exploration_events e USING(decision_id) WHERE d.task_id=? AND d.resolved_by IS NULL AND {DECISION_REPORT}
                    GROUP BY d.decision_id HAVING MIN(e.event_id)>? ORDER BY first_event LIMIT ?""", (task_id, since_id, limit))
                decisions = [dict(r) for r in rows]
                for d in decisions:
                    d["obstacle"] = spotlight_untrusted(d["obstacle"], nonce)
                    reports = conn.execute(f"""SELECT event_id,work_id,target_work,operator FROM exploration_events
                        WHERE decision_id=? AND {DECISION_REPORT} ORDER BY event_id LIMIT 100""", (d["decision_id"],)).fetchall()
                    d["participants"] = sorted({report["operator"] for report in reports})
                    d["work_ids"] = sorted({wid for report in reports for wid in
                                           (report["work_id"], report["target_work"]) if wid is not None})
                    d["event_ids"] = [report["event_id"] for report in reports]
                    d["reports_truncated"] = d["reports"] > len(reports)
                params = dict(task=task_id, now=time.time(), after=since_id, limit=limit)
                # An executor can retain a draft until handoff or lease expiry. Assign its
                # inbox cursor when it becomes visible, including expiry without a write.
                # A reopened order can have a newer cursor for the same candidate.
                ready_event = """SELECT MAX(r.event_id) FROM exploration_events r
                    WHERE r.work_id=e.work_id AND r.source_event=e.event_id AND r.kind='candidate_ready'"""
                conn.execute(f"""INSERT INTO exploration_events
                    (work_id,operator,agent,epoch,kind,content,source_event,created_at)
                    SELECT w.work_id,'host','host',w.epoch,'candidate_ready','',e.event_id,:now
                    {PENDING_CANDIDATES}
                    AND ({ready_event}) IS NULL ORDER BY e.event_id""", params)
                candidates = conn.execute(f"""WITH pending AS (
                    SELECT 'candidate' AS kind,COALESCE(({ready_event}),e.event_id) AS first_event,
                        e.event_id AS candidate_id,e.work_id,json_extract(e.candidate,'$.target_node_id') AS node_id,
                        json_extract(e.candidate,'$.target_version') AS version,e.operator,e.agent,e.content AS rationale
                    {PENDING_CANDIDATES})
                    SELECT * FROM pending WHERE first_event>:after ORDER BY first_event LIMIT :limit""", params)
                for candidate in candidates:
                    item = dict(candidate)
                    item["rationale"] = spotlight_untrusted(item["rationale"], nonce)
                    decisions.append(item)
                decisions.sort(key=lambda item: item["first_event"])
                return {"decisions": decisions[:limit], "untrusted_data_delimiter": f"PM_UNTRUSTED_{nonce}",
                        "peer_policy": PEER_POLICY}
            only = " AND w.work_id=:work" if work_id is not None else ""
            orders = conn.execute(f"""SELECT w.work_id,w.node_id,w.version,w.direction,w.delegated_by,w.planner_agent,
                w.assigned_to,w.operations,w.minutes,NULL AS token_budget,NULL AS claimed_budget,w.tokens_used,w.lease_tokens_used,
                w.operator,w.agent,w.epoch,w.expires_at,w.deadline,
                CASE WHEN w.operations!='[]' THEN w.created_at + 60*w.minutes END AS scope_expires_at,
                CASE WHEN w.status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED')
                    AND (n.version!=w.version OR
                    n.status IN ('VERIFIED','PRUNED') OR NOT {ORDER_TASK_AVAILABLE}) THEN 'SUPERSEDED'
                    ELSE """ + ORDER_STATUS + """ END AS status,
                n.version AS current_version,n.statement FROM explorations w JOIN nodes n USING(node_id) JOIN tasks t ON t.task_id=w.task_id
                WHERE w.task_id=:task AND w.work_id>:after""" + only + " ORDER BY w.work_id LIMIT :limit",
                dict(now=time.time(), task=task_id, after=after_work_id, work=work_id, limit=limit))
            orders = [dict(r) for r in orders]
            for order in orders:
                if order["status"] == "OPEN":
                    # Lease fields describe the previous epoch after handoff or expiry.
                    # Its holder and timestamps remain available in the order events.
                    order.update(operator=None, agent=None, expires_at=None, deadline=None)
                order["operations"] = json.loads(order["operations"])
                order["allow_apply"] = "adopt" in order["operations"]
                order["direction"] = spotlight_untrusted(order["direction"], nonce)
            candidate = (""",e.candidate,(e.epoch=w.epoch AND w.status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED')
                AND """ + CURRENT_CANDIDATE + """) AS current_candidate,
                (SELECT r.content FROM exploration_events r WHERE r.work_id=e.work_id AND r.source_event=e.event_id
                    AND r.kind='adoption_failed' ORDER BY r.event_id DESC LIMIT 1) AS last_failure"""
                if work_id is not None else "")
            delivery = "AND (e.work_id=? OR e.target_work=?)" if work_id is not None else ""
            recipients = (work_id, work_id) if work_id is not None else ()
            entries = conn.execute(f"""SELECT e.event_id,e.work_id,e.operator,e.agent,e.epoch,e.kind,e.content,
                    e.target_work,e.source_event,e.decision_id,e.tokens_used,e.created_at,w.node_id,w.version,
                    ref.kind AS source_kind,ref.operator AS source_operator,ref.agent AS source_agent,
                    ref.work_id AS source_work,ref.content AS source_content{candidate}
                FROM exploration_events e JOIN explorations w USING(work_id)
                LEFT JOIN exploration_events ref ON ref.event_id=e.source_event
                WHERE w.task_id=? AND e.event_id>? {delivery} ORDER BY e.event_id LIMIT ?""",
                (task_id, since_id, *recipients, limit))
            events = [dict(entry) for entry in entries]
            for entry in events:
                for field in ("content", "source_content", "candidate", "last_failure"):
                    if entry.get(field) is not None:
                        entry[field] = spotlight_untrusted(entry[field], nonce)
            return {"orders": orders, "events": events, **results, "untrusted_data_delimiter": f"PM_UNTRUSTED_{nonce}",
                        "peer_policy": PEER_POLICY}

    def publish_exploration(self, work_id, agent_id, epoch, content, category="conjecture",
                            target_work=None, source_event=None, obstacle=None, tokens_used=None):
        member = participant(agent_id)
        integer(epoch, "epoch", 2**63 - 1)
        content = text_field(content, "content")
        self._check_proposal_fields([content, obstacle])
        if category not in REPORT_CATEGORIES:
            raise ValueError("invalid research event category")
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            if category == "handoff" and (not current_target(row) or row["status"] != "LEASED"
                    or row["epoch"] != epoch or row["lease_expires_at"] <= time.time()):
                self._check_lease_credential(conn, row, member, epoch)
                claimed = conn.execute("""SELECT e.content,e.epoch,e.created_at,g.handoff_until FROM exploration_events e
                    LEFT JOIN exploration_grants g USING(work_id,epoch,operator) WHERE e.work_id=? AND e.operator=?
                    AND e.agent=? AND e.epoch=? AND e.kind='claimed'""", (work_id, member, agent_id, epoch)).fetchone()
                sent = conn.execute("""SELECT 1 FROM exploration_events WHERE work_id=? AND epoch=? AND kind='handoff'""",
                                    (work_id, epoch)).fetchone()
                if not claimed or sent or any(x is not None for x in (target_work, source_event, obstacle)):
                    raise PermissionError("one final handoff per former lease")
                if self._handoff_until(conn, row, claimed) <= time.time():
                    raise PermissionError("final handoff window expired")
                account_tokens(conn, row, epoch, tokens_used)
                return {"event_id": event(conn, {**row, "epoch": epoch}, agent_id, "handoff", content, tokens_used=tokens_used)}
            self._require_exploration_holder(conn, row, agent_id, epoch)
            account_tokens(conn, row, epoch, tokens_used)
            recipient = work(conn, target_work) if target_work is not None else None
            if recipient is not None and recipient["task_id"] != row["task_id"]:
                raise PermissionError("cross-task delivery denied")
            if source_event is not None:
                integer(source_event, "source_event", 2**63 - 1)
                reference = conn.execute("""SELECT w.task_id,e.work_id,e.target_work,
                        EXISTS(SELECT 1 FROM exploration_events inbox
                               WHERE inbox.target_work=? AND inbox.source_event=e.event_id) AS cited_in_inbox
                    FROM exploration_events e JOIN explorations w USING(work_id) WHERE e.event_id=?""",
                    (work_id, source_event)).fetchone()
                if not reference or reference["task_id"] != row["task_id"]:
                    raise PermissionError("source outside research scope")
                if (research_session.get() and work_id not in (reference["work_id"], reference["target_work"])
                        and not reference["cited_in_inbox"]):
                    raise PermissionError("source outside research scope")
            decision = None
            if obstacle is not None:
                key = " ".join(text_field(obstacle, "obstacle", 256).split())
                decision_row = conn.execute("""INSERT INTO exploration_decisions(task_id,node_id,version,obstacle)
                    VALUES(?,?,?,?) ON CONFLICT(task_id,node_id,version,obstacle) DO UPDATE SET obstacle=excluded.obstacle
                    RETURNING decision_id,resolved_by""", (row["task_id"], row["node_id"], row["version"], key)).fetchone()
                decision = decision_row["decision_id"]
            eid = event(conn, row, agent_id, category, content, target=target_work, source=source_event, decision=decision, tokens_used=tokens_used)
            if (decision is not None and recipient is not None and recipient["work_id"] != work_id
                    and current_target(recipient) and recipient["status"] == "LEASED"
                    and recipient["lease_expires_at"] > time.time()):
                # The report belongs to its sender. Bind delivery to the receiving lease separately.
                event(conn, recipient, agent_id, "decision_received", source=eid)
            if category == "handoff":
                conn.execute(f"""UPDATE explorations AS w SET status=CASE WHEN EXISTS(
                    SELECT 1 FROM exploration_events e WHERE e.work_id=w.work_id AND e.epoch=w.epoch
                    AND {CURRENT_CANDIDATE}) THEN 'CANDIDATE' ELSE 'OPEN' END WHERE work_id=?""", (work_id,))
                finish_lease(conn, row)
            reply = {"event_id": eid, "decision_id": decision}
            if decision is not None and decision_row["resolved_by"] is not None:
                from .service import PEER_POLICY
                nonce = secrets.token_hex(16)
                reply["result"] = work_results(conn, work_id, epoch, 0, 1, nonce, decision)[0]
                reply.update(untrusted_data_delimiter=f"PM_UNTRUSTED_{nonce}", peer_policy=PEER_POLICY)
            return reply

    def close_exploration(self, work_id, agent_id, reason):
        participant(agent_id)
        reason = text_field(reason, "reason")
        self._check_proposal_fields([reason])
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            manager(conn, row["task_id"], owner_only=True)
            if row["gateway_order"]:
                raise PermissionError("Goldbach gateway orders use the gateway lifecycle")
            if row["status"] not in ("OPEN", "LEASED", "CANDIDATE", "GRANT_EXPIRED"):
                raise ValueError("exploration order cannot be closed from its current status")
            current(row)
            eid = event(conn, row, agent_id, "closed", reason)
            finish_lease(conn, row)
            conn.execute("UPDATE explorations SET status='CLOSED' WHERE work_id=?", (work_id,))
            return {"event_id": eid, "work_id": work_id, "status": "CLOSED"}

    def resume_exploration(self, work_id, agent_id, reason, token_budget=None):
        """Reopen a closed order while preserving its history."""
        participant(agent_id)
        reason = text_field(reason, "reason")
        self._check_proposal_fields([reason])
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            manager(conn, row["task_id"], owner_only=True)
            if row["gateway_order"]:
                raise PermissionError("Goldbach gateway orders use the gateway lifecycle")
            current(row)
            if row["scope_expires_at"] is not None and (
                row["scope_expires_at"] <= time.time()
                or not self._formal_membership_continues(conn, row, row["epoch"])
            ):
                raise ValueError("formal subtree grant expired")
            status = row["status"]
            if status not in ("OPEN", "LEASED", "CANDIDATE", "CLOSED"):
                raise ValueError("exploration order cannot be resumed from its current status")
            reopening = status == "CLOSED"
            if reopening:
                duplicate = conn.execute("""SELECT 1 FROM explorations WHERE work_id!=?
                    AND node_id=? AND version=? AND direction=?
                    AND status IN ('OPEN','LEASED','CANDIDATE','BUDGET_EXHAUSTED')""",
                    (work_id, row["node_id"], row["version"], row["direction"])).fetchone()
                if duplicate:
                    raise ValueError("another order already covers this direction")
            else:
                return dict(work_id=work_id, status=status, token_budget=None)
            conn.execute("UPDATE explorations SET status='OPEN' WHERE work_id=?", (work_id,))
            effective = work(conn, work_id)["status"]
            if effective == "SUPERSEDED":
                raise ValueError("exploration candidate references a changed proof tree")
            eid = event(conn, row, agent_id, "reopened", json.dumps(dict(reason=reason)))
            if effective == "CANDIDATE":
                conn.execute(f"""INSERT INTO exploration_events
                    (work_id,operator,agent,epoch,kind,content,source_event,created_at)
                    SELECT w.work_id,'host','host',w.epoch,'candidate_ready','',e.event_id,:now
                    {PENDING_CANDIDATES} AND w.work_id=:work""",
                    dict(task=row["task_id"], work=work_id, now=time.time()))
            return dict(work_id=work_id, status=effective, token_budget=None, event_id=eid)

    def resolve_exploration(self, decision_id, agent_id, resolution):
        integer(decision_id, "decision_id", 2**63 - 1)
        member = participant(agent_id)
        resolution = text_field(resolution, "resolution")
        self._check_proposal_fields([resolution])
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM exploration_decisions WHERE decision_id=?", (decision_id,)).fetchone()
            if not row:
                raise ValueError("unknown decision")
            manager(conn, row["task_id"], owner_only=True)
            changed = conn.execute("""UPDATE exploration_decisions SET resolved_by=?,resolution=?
                WHERE decision_id=? AND resolved_by IS NULL""", (member, resolution, decision_id)).rowcount
            if not changed:
                raise ValueError("decision already resolved")
            original = conn.execute(f"""SELECT work_id,epoch,event_id FROM exploration_events
                WHERE decision_id=? AND {DECISION_REPORT} ORDER BY event_id LIMIT 1""", (decision_id,)).fetchone()
            event(conn, original, agent_id, "resolved", resolution, source=original["event_id"], decision=decision_id)
            return {"decision_id": decision_id, "resolved_by": member}

    def check_exploration(self, work_id, agent_id, epoch, proof_body, helpers="", strict=False):
        from .service import scoped_fragment
        from .verifier_pool import verification_overlays, verification_requester, verification_task
        if type(strict) is not bool:
            raise ValueError("strict must be boolean")
        proof_body = scoped_fragment(proof_body, "proof_body")
        helpers = scoped_fragment(helpers, "helpers", empty=True)
        self._check_proposal_fields([proof_body, helpers])
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            self._require_exploration_holder(conn, row, agent_id, epoch)
            node = self._node(conn, row["node_id"])
            if node["backend"] != self.verifier.backend:
                raise ValueError("research target backend mismatch")
            self._check_local_sandbox_policy()
            consume_compile(conn, row, agent_id, "check_requested")
        source, sig = obligation(self._name(node), node["statement"], self._imports(node["imports"], node["deps"]),
            proof_body, helpers=helpers, node_id=node["node_id"] if node["parent_node_id"] else None,
            deps=node["deps"], shared_prelude=node["shared_prelude"])
        target = f"ProofMesh.Node_{node['node_id']}.goal" if node["parent_node_id"] else node["module_name"]
        with verification_task(row["task_id"]), verification_requester(participant(agent_id), authenticated=True), verification_overlays(node["overlay_pins"]):
            result = self.verifier.verify(source, sig, allow_sorry=not strict, target_module=node["module_name"],
                                          allowed_imports=node["allowed_imports"], audit_target=target)
        with self.db.transaction() as conn:
            self._require_exploration_holder(conn, work(conn, work_id), agent_id, epoch)
            verified = strict and result.ok and result.compiler_checked and result.backend == "lean"
            receipt = json.dumps({
                "ok": result.ok, "compiler_checked": result.compiler_checked, "backend": result.backend,
                "strict": strict, "duration_ms": result.duration_ms, "node_id": node["node_id"],
                "version": node["version"], "proof_body": proof_body, "helpers": helpers,
            })
            eid = event(conn, row, agent_id, "lean_verified" if verified else "draft_check", receipt)
        return {"event_id": eid, "ok": result.ok, "errors": result.errors, "lean_verified": verified}

    def submit_exploration_candidate(self, work_id, agent_id, epoch, rationale, child_specs, glue_proof,
                                     glue_helpers="", target_node_id=None, keep_children=None):
        from .service import replan_children, scoped_fragment
        rationale = text_field(rationale, "rationale")
        glue_proof = scoped_fragment(glue_proof, "glue_proof")
        glue_helpers = scoped_fragment(glue_helpers, "glue_helpers", empty=True)
        self._check_proposal_fields([rationale, child_specs, glue_proof, glue_helpers])
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            self._require_exploration_holder(conn, row, agent_id, epoch)
            if not isinstance(child_specs, list) or not 1 <= len(child_specs) <= 8:
                raise ValueError("candidate requires 1 to 8 children")
            target_node_id = target_node_id or row["node_id"]
            versions = subtree_target(conn, row, target_node_id)
            node = self._node(conn, target_node_id)
            if node["status"] == "VERIFIED":
                raise ValueError("candidate target already verified")
            _, _, pruned, _ = replan_children(conn, node, keep_children, child_specs, self._imports(node["imports"], node["deps"]))
            if pruned:
                raise ValueError("use the existing replan review workflow to replace existing branches")
            payload = json.dumps({
                "target_node_id": target_node_id, "target_version": node["version"], "ancestor_versions": versions,
                "child_specs": child_specs, "glue_proof": glue_proof, "glue_helpers": glue_helpers,
                "keep_children": keep_children,
            })
            last_review = conn.execute("""SELECT event_id FROM exploration_events WHERE work_id=?
                AND kind='candidate_returned' ORDER BY event_id DESC LIMIT 1""", (work_id,)).fetchone()
            eid = event(conn, row, agent_id, "candidate", rationale, candidate=payload,
                        source=last_review[0] if last_review else None)
            explicit_adopt = "adopt" in json.loads(row["operations"])
            automatic = not explicit_adopt and self.exploration_approval == "none"
            # Keep the submission lease so the author can correct a failed check.
            if not automatic and not explicit_adopt:
                finish_lease(conn, row)
                conn.execute("UPDATE explorations SET status='CANDIDATE' WHERE work_id=?", (work_id,))
                conn.execute("""INSERT INTO exploration_events
                    (work_id,operator,agent,epoch,kind,content,source_event,created_at)
                    VALUES(?,'host','host',?,'candidate_ready','',?,?)""", (work_id, epoch, eid, time.time()))
        if automatic:
            guard = Adoption(work_id, agent_id, eid, epoch, automatic=True)
            try:
                applied = self._apply_candidate(guard)
            except (ValueError, PermissionError) as exc:
                return {"candidate_id": eid, "ok": False, "adoption_error": str(exc)}
            return {"candidate_id": eid, **applied}
        return {"candidate_id": eid}

    def review_exploration_candidate(self, work_id, agent_id, candidate_id, action, review_note):
        participant(agent_id)
        integer(candidate_id, "candidate_id", 2**63 - 1)
        if action not in ("return", "reject"):
            raise ValueError("expected return or reject")
        note = text_field(review_note, "review_note")
        self._check_proposal_fields([note])
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            manager(conn, row["task_id"], owner_only=True)
            current(row)
            candidate = conn.execute("SELECT 1 FROM exploration_events e WHERE e.event_id=? AND e.work_id=? AND "
                                     + CURRENT_CANDIDATE, (candidate_id, work_id)).fetchone()
            if not candidate or row["status"] not in ("LEASED", "CANDIDATE"):
                raise ValueError("no current candidate")
            if action == "return":
                kind = "candidate_returned"
                status = "OPEN"
            else:
                kind, status = "candidate_rejected", "REJECTED"
            eid = event(conn, row, agent_id, kind, note, source=candidate_id)
            finish_lease(conn, row)
            conn.execute("UPDATE explorations SET status=? WHERE work_id=?", (status, work_id))
            return {"candidate_id": candidate_id, "event_id": eid, "work_id": work_id, "status": status}

    def apply_exploration_candidate(self, work_id, agent_id, candidate_id, epoch=None):
        participant(agent_id)
        return self._apply_candidate(Adoption(work_id, agent_id, candidate_id, epoch))

    def _apply_candidate(self, guard):
        with self.db.transaction(write=False) as conn:
            _, candidate = self._research_admission(conn, guard)
        payload = json.loads(candidate["candidate"])
        target = payload.pop("target_node_id")
        payload.pop("target_version")
        payload.pop("ancestor_versions")
        return self._replan(target, **payload, research=guard)

    def _record_candidate_failure(self, conn, guard, diagnostic):
        if not guard.automatic:
            order, _ = self._research_admission(conn, guard)
            event(conn, order, guard.agent_id, "adoption_failed", diagnostic, source=guard.candidate_id)
            return

        # The Host owns the compiler result. Fence it to the submitted revision even
        # when its lease expired while Lean ran or another reviewer acted first.
        order = work(conn, guard.work_id)
        if (order["epoch"] != guard.epoch or order["status"] not in ("LEASED", "CANDIDATE")
                or not current_target(order)):
            return
        candidate = conn.execute(f"""SELECT 1 FROM exploration_events e WHERE e.event_id=? AND e.work_id=?
            AND e.epoch=? AND {CURRENT_CANDIDATE}""", (guard.candidate_id, guard.work_id, guard.epoch)).fetchone()
        if not candidate:
            return
        now = time.time()
        conn.executemany("""INSERT INTO exploration_events
            (work_id,operator,agent,epoch,kind,content,source_event,created_at)
            VALUES(?,'host','host',?,?,?,?,?)""",
            [(guard.work_id, guard.epoch, kind, diagnostic, guard.candidate_id, now)
             for kind in ("adoption_failed", "candidate_returned")])
        # A handoff may already have released the lease into the pending queue.
        conn.execute("""UPDATE explorations SET status='OPEN' WHERE work_id=? AND status='CANDIDATE'""", (guard.work_id,))

    def _research_admission(self, conn, guard):
        work_id, agent_id, candidate_id, epoch, automatic = guard
        integer(candidate_id, "candidate_id", 2**63 - 1)
        row = work(conn, work_id)
        current(row)
        candidate = conn.execute("SELECT * FROM exploration_events e WHERE e.event_id=? AND e.work_id=? AND "
                                 + CURRENT_CANDIDATE, (candidate_id, work_id)).fetchone()
        if epoch is not None:
            self._require_exploration_holder(conn, row, agent_id, epoch)
            if automatic:
                if self.exploration_approval != "none":
                    raise PermissionError("automatic candidate adoption unavailable")
            else:
                require_operation(row, "adopt")
        else:
            check_approval_policy(self.exploration_approval)
            manager(conn, row["task_id"], owner_only=True)
        if not candidate or row["status"] not in ("LEASED", "CANDIDATE"):
            raise ValueError("no current candidate")
        if epoch is not None and (candidate["epoch"] != epoch or candidate["agent"] != agent_id
                                  or candidate["operator"] != participant(agent_id)):
            raise PermissionError("no execution grant for this candidate")
        payload = json.loads(candidate["candidate"])
        if epoch is not None and any(spec.get("min_tier") or spec.get("preferred_tier")
                                     or spec.get("difficulty", "normal") != "normal" for spec in payload["child_specs"]):
            require_operation(row, "route")
        target_id = payload["target_node_id"]
        if subtree_target(conn, row, target_id) != payload["ancestor_versions"]:
            raise ValueError("candidate target or ancestor version changed")
        target = self._node(conn, target_id)
        if target["version"] != payload["target_version"] or target["status"] not in ("OPEN", "NEEDS_REPLAN", "DECOMPOSED"):
            raise ValueError("candidate target changed or is unavailable")
        direct = {r[0] for r in conn.execute("SELECT node_id FROM nodes WHERE parent_node_id=? AND status!='PRUNED'",
                                              (target_id,))}
        if epoch is not None and not automatic and (target["status"] != "OPEN" or direct):
            raise PermissionError("direct subtree execution requires an open leaf")
        if direct - set(payload["keep_children"] or []):
            raise ValueError("use the existing replan review workflow to replace existing branches")
        return row, candidate

    def guide_exploration_node(self, work_id, agent_id, epoch, node_id, version, guidance=None,
                               difficulty=None, min_tier=None, preferred_tier=None):
        from .service import routing_fields
        with self.db.transaction() as conn:
            row = work(conn, work_id)
            self._require_exploration_holder(conn, row, agent_id, epoch)
            route = any(v is not None for v in (difficulty, min_tier, preferred_tier))
            if guidance is None and not route:
                raise ValueError("supply guidance or a routing change")
            if guidance is not None:
                require_operation(row, "guide")
            if route:
                require_operation(row, "route")
            integer(version, "version", 2**63 - 1)
            subtree_target(conn, row, node_id)
            node = self._node(conn, node_id)
            if node["version"] != version or node["status"] in ("VERIFIED", "PRUNED"):
                raise ValueError("target version is no longer writable")
            if guidance is not None:
                guidance = text_field(guidance, "guidance")
                self._check_proposal_fields([guidance])
                conn.execute("UPDATE nodes SET planner_guidance=? WHERE node_id=?", (guidance, node_id))
            if route:
                fields = routing_fields(difficulty or node["difficulty"],
                    node["min_tier"] if min_tier is None else min_tier or None,
                    node["preferred_tier"] if preferred_tier is None else preferred_tier or None)
                conn.execute("""UPDATE nodes SET difficulty=:difficulty,min_tier=:min_tier,preferred_tier=:preferred_tier
                                WHERE node_id=:node_id""", {**fields, "node_id": node_id})
            change = {"node_id": node_id, "version": version}
            if guidance is not None:
                change["guidance"] = guidance
            if route:
                change.update(fields)
            return {"event_id": event(conn, row, agent_id, "guidance", json.dumps(change))}
