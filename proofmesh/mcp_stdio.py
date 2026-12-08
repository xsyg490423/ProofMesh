"""Line-delimited MCP endpoint, in-process or proxied over HTTP."""

import argparse
from http.client import IncompleteRead
import hashlib
import json
import math
import os
import re
import signal
import sqlite3
import sys
import time
import uuid
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request

from .db import ProofMeshDB
from .http_transport import build_opener
from .host_drain import (MAINTENANCE_ERROR, MAINTENANCE_MESSAGE, maintenance_marker)
from .import_gap import NoRedirect
from .rpc import HOST_UPGRADE_MESSAGE, dispatch, error
from .service import ProofMeshService
from .verifier import Verifier

BUDGETED_TOOLS = ("claim_next_node", "claim_node", "renew_lease", "verify_draft", "submit_refinement",
                  "submit_skeleton", "create_task", "replan_node", "claim_exploration", "claim_next_exploration", "renew_exploration",
                  "delegate_exploration", "check_exploration", "submit_exploration_candidate",
                  "guide_exploration_node", "apply_exploration_candidate", "review_exploration_candidate",
                  "resolve_exploration")
FINAL_HANDOFF_FIELDS = {"work_id", "agent_id", "epoch", "content", "category", "tokens_used"}
BUDGET_MESSAGE = "Local participant budget exceeded; call save_checkpoint(release=True) or report_failure and stop"
RESEARCH_BUDGET_MESSAGE = "Local participant budget exceeded; publish a final exploration handoff and stop"
CLAIM_TOOLS = ("claim_node", "claim_next_node", "submit_skeleton")
TERMINAL_TOOLS = ("submit_proof", "submit_refinement", "submit_skeleton", "report_failure")
MAINTENANCE_RPC_CODE = -32012


def maintenance_error(message, *, http_status=None):
    if not isinstance(message, dict) or "id" not in message:
        return None
    reply = error(message.get("id"), MAINTENANCE_RPC_CODE, MAINTENANCE_MESSAGE)
    details = {"error": MAINTENANCE_ERROR}
    if http_status is not None:
        details["http_status"] = http_status
    reply["error"]["data"] = details
    return reply


def budget_exceeded_message(args, started, calls, research=False):
    """Name the exhausted local limit so the model can decide how to settle the lease."""
    used = time.monotonic() - started
    limits = []
    if args.max_calls is not None:
        limits.append(f"calls {calls}/{args.max_calls}")
    if args.max_minutes is not None:
        limits.append(f"minutes {used / 60:.1f}/{args.max_minutes:g}")
    message = RESEARCH_BUDGET_MESSAGE if research else BUDGET_MESSAGE
    return f"{message} (local budget: {', '.join(limits)})" if limits else message


def request_succeeded(response):
    if not isinstance(response, dict) or "error" in response:
        return False
    result = response.get("result")
    return isinstance(result, dict) and not result.get("isError")


def claim_window(name, arguments, response):
    """Return the node lease carried by a claim reply, if the reply grants one."""
    if name not in CLAIM_TOOLS or not request_succeeded(response):
        return None
    content = response["result"].get("content")
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        return None
    try:
        data = json.loads(content[0].get("text", ""))
    except (TypeError, ValueError):
        return None
    if name == "submit_skeleton":
        data = data.get("kept_claim") if isinstance(data, dict) else None
    if not isinstance(data, dict) or data.get("dispatched") is False:
        return None
    node_id, epoch = data.get("node_id"), data.get("lease_epoch")
    agent_id = arguments.get("agent_id") if isinstance(arguments, dict) else None
    if not isinstance(node_id, str) or type(epoch) is not int or (agent_id is not None and not isinstance(agent_id, str)):
        return None
    claim = {"node_id": node_id, "lease_epoch": epoch}
    if agent_id is not None:
        claim["agent_id"] = agent_id
    return claim


def digest_args(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).digest()


class LeaseTracker:
    def __init__(self):
        self.claims = {}
        self.verified = {}
        self.receipts = set()
        self.pending = {}

    @staticmethod
    def key(args):
        return args.get("agent_id"), args.get("node_id")

    def allow_submit(self, args):
        if not isinstance(args, dict) or not args.get("submission_id") or type(args.get("lease_epoch")) is not int:
            return False
        if digest_args(args) in self.receipts:
            return True
        if not isinstance(args.get("node_id"), str) or not isinstance(args.get("agent_id", ""), str):
            return False
        key = self.key(args)
        return (self.claims.get(key, {}).get("lease_epoch") == args["lease_epoch"]
                and digest_args([args.get("proof_body"), args.get("helpers", "")]) in self.verified.get(key, ()))

    def observe(self, name, args, response):
        if not isinstance(args, dict) or not request_succeeded(response):
            return
        if name in ("verify_draft", "submit_proof", "get_verification_job"):
            try:
                data = json.loads(response["result"]["content"][0]["text"])
            except (IndexError, KeyError, TypeError, ValueError):
                return
            if not isinstance(data, dict):
                return
            if name == "get_verification_job":
                if data.get("pending"):
                    return
                original = self.pending.pop(args.get("job_id"), None)
                if original is None:
                    return
                name, args = original
                data = data.get("result") or {}
            elif data.get("pending"):
                self.pending[data["job_id"]] = (name, args)
                return
            if not data.get("ok"):
                return
        key = self.key(args)
        current = self.claims.get(key)
        if current and args.get("lease_epoch", current["lease_epoch"]) == current["lease_epoch"]:
            if name == "verify_draft":
                self.verified.setdefault(key, set()).add(digest_args([args.get("proof_body"), args.get("helpers", "")]))
            if name in TERMINAL_TOOLS or (name == "save_checkpoint" and args.get("release") is True):
                if name == "submit_proof" and args.get("submission_id") and args.get("lease_epoch"):
                    self.receipts.add(digest_args(args))
                self.claims.pop(key)
                self.verified.pop(key, None)
        claim = claim_window(name, args, response)
        if claim:
            key = self.key(claim)
            if self.claims.get(key) != claim:
                self.verified.pop(key, None)
            self.claims[key] = claim


def remote(url, token, message, timeout=1100):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(url, data=json.dumps(message).encode(), headers=headers)
    try:
        response = build_opener(NoRedirect()).open(req, timeout=timeout)
    except HTTPError as exc:
        if exc.code != 503:
            raise
        with exc:
            payload = exc.read(1025)
            if len(payload) > 1024:
                raise
            try:
                length = int(exc.headers.get("Content-Length", ""))
            except ValueError:
                length = 0
            if not exc.headers.get("Transfer-Encoding") and length > len(payload):
                raise IncompleteRead(payload, length - len(payload)) from exc
            try:
                body = json.loads(payload)
            except (ValueError, RecursionError):
                body = None
        if isinstance(body, dict) and body.get("error") == MAINTENANCE_ERROR:
            return (maintenance_error(message, http_status=503),
                    {"version": None, "tools_hash": None, "maintenance_refused": True})
        if body == {"error": HOST_UPGRADE_MESSAGE}:
            reply = None
            if not isinstance(message, dict) or "id" in message:
                reply = error(message.get("id") if isinstance(message, dict) else None, -32011, HOST_UPGRADE_MESSAGE)
                details = {"http_status": 503}
                delay = exc.headers.get("Retry-After", "")
                if re.fullmatch(r"[0-9]{1,9}", delay):
                    details["retry_after_seconds"] = int(delay)
                reply["error"]["data"] = details
            return reply, {"version": None, "tools_hash": None, "upgrade_refused": True}
        raise
    with response:
        meta = {"version": response.headers.get("X-ProofMesh-Version"),
                "tools_hash": response.headers.get("X-ProofMesh-Tools-Hash")}
        return (None if response.status == 202 else json.load(response)), meta


_TOKEN_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def token_env_name(value):
    if not _TOKEN_ENV.fullmatch(value or ""):
        raise argparse.ArgumentTypeError("--token-env must be an ASCII shell identifier")
    return value


def read_token_file(path):
    candidate = Path(path).expanduser()
    try:
        with candidate.open("rb") as stream:
            if sys.platform != "win32" and os.fstat(stream.fileno()).st_mode & 0o077:
                raise ValueError(f"token file is group/world accessible; run chmod 600 {candidate}")
            token = stream.read().decode("utf-8").strip()
    except OSError as exc:
        raise ValueError(f"cannot read token file: {exc}") from exc
    if not token:
        raise ValueError("token file is empty")
    return token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--db")
    mode.add_argument("--url")
    parser.add_argument("--token", default=None)
    parser.add_argument("--token-env", default="PROOFMESH_TOKEN", type=token_env_name,
                        help="environment variable holding the member token")
    parser.add_argument("--token-file", type=Path,
                        help="read the member token from a private file instead of the environment")
    parser.add_argument("--agent-slot", type=int, help="attach this client to an enabled Prover slot")
    parser.add_argument("--verifier-backend", choices=("lean", "mock"))
    parser.add_argument("--toolkit-catalog", default=os.getenv("PROOFMESH_TOOLKIT_CATALOG"),
                        help="offline toolkit catalogue for local --db mode")
    parser.add_argument("--max-minutes", type=float, default=os.getenv("PROOFMESH_MAX_MINUTES"))
    parser.add_argument("--max-calls", type=int, default=os.getenv("PROOFMESH_MAX_CALLS"))
    parser.add_argument("--auto-release", action="store_true",
                        default=os.getenv("PROOFMESH_AUTO_RELEASE") == "1",
                        help="release an active node lease with save_checkpoint(release=True) when the proxy exits")
    parser.add_argument("--allow-agent-approve-replan", action="store_true",
                        default=os.getenv("PROOFMESH_ALLOW_AGENT_APPROVE_REPLAN") == "1")
    args = parser.parse_args()
    if args.max_minutes is not None and (not math.isfinite(args.max_minutes) or args.max_minutes < 0):
        parser.error("--max-minutes must be finite and non-negative")
    if args.max_calls is not None and args.max_calls < 0:
        parser.error("--max-calls must be non-negative")
    if args.token_file is not None:
        try:
            args.token = read_token_file(args.token_file)
        except ValueError as exc:
            parser.error(str(exc))
    elif args.token is None:
        args.token = os.getenv(args.token_env)
    started = time.monotonic()
    calls = 0
    last_tools_hash = None
    leases = LeaseTracker()
    service = None
    db = None
    maintenance = maintenance_marker(args.db) if args.db else None
    lifecycle = ExitStack()

    def terminate(signum, frame):
        raise SystemExit(0)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, terminate)
        except (ValueError, OSError):
            pass
    try:
        if args.agent_slot is not None:
            from .provider import stdio_slot
            if not args.url or not args.token:
                parser.error("--agent-slot needs --url and a named member token")
            try:
                args.token = lifecycle.enter_context(stdio_slot(args.url, args.token, args.agent_slot))
            except (ValueError, OSError) as exc:
                parser.error(f"failed to attach Prover slot: {exc}")
        for line in sys.stdin.buffer:
            notify = False
            tool_call = False
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                response = error(None, -32700, "Parse error")
            else:
                try:
                    blocked = False
                    tool_call = isinstance(message, dict) and message.get("method") == "tools/call"
                    params = message.get("params") if isinstance(message, dict) else None
                    maintenance_blocked = maintenance is not None and maintenance.exists()
                    if args.db and not maintenance_blocked and db is None:
                        db = ProofMeshDB(args.db)
                        service = ProofMeshService(db, Verifier(args.verifier_backend),
                                                   import_signature_index=os.getenv("PROOFMESH_IMPORT_SIGNATURE_INDEX"),
                                                   toolkit_catalog=args.toolkit_catalog,
                                                   toolkit_verifier_ready_observed=False)
                        service.resume_verification_jobs()
                    if tool_call and not maintenance_blocked:
                        capped = ((args.max_calls is not None and calls >= args.max_calls)
                                  or (args.max_minutes is not None and time.monotonic() - started >= args.max_minutes * 60))
                        calls += 1
                        if capped and isinstance(params, dict):
                            name = params.get("name")
                            arguments = params.get("arguments")
                            handoff = (isinstance(arguments, dict) and arguments.get("category") == "handoff"
                                       and FINAL_HANDOFF_FIELDS.issuperset(arguments))
                            blocked = (name in BUDGETED_TOOLS or (name == "publish_exploration" and not handoff)
                                       or (name == "submit_proof" and not leases.allow_submit(arguments)))
                    if maintenance_blocked:
                        response = maintenance_error(message)
                    elif blocked:
                        budget_message = budget_exceeded_message(args, started, calls, "exploration" in name)
                        response = error(message["id"], -32010, budget_message) if "id" in message else None
                    elif service:
                        response = dispatch(service, message, allow_agent_approve_replan=args.allow_agent_approve_replan)
                    else:
                        response, meta = remote(args.url, args.token, message)
                        if tool_call and (meta.get("upgrade_refused") or meta.get("maintenance_refused")):
                            calls -= 1
                        tools_hash = meta["tools_hash"]
                        if tools_hash:
                            listed = isinstance(message, dict) and message.get("method") == "tools/list"
                            notify = last_tools_hash is not None and tools_hash != last_tools_hash and not listed
                            last_tools_hash = tools_hash
                except (OSError, ValueError, URLError, sqlite3.Error, IncompleteRead) as exc:
                    print(f"Proxy error: {exc}", file=sys.stderr)
                    detail = ("Incomplete HTTP response; request outcome unknown" if isinstance(exc, IncompleteRead)
                              else "Proxy request failed")
                    response = (None if isinstance(message, dict) and "id" not in message
                                else error(message.get("id") if isinstance(message, dict) else None,
                                           -32603, detail))
            if tool_call and isinstance(params, dict):
                leases.observe(params.get("name"), params.get("arguments", {}), response)
            if response is not None:
                sys.stdout.buffer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
            if notify:
                sys.stdout.buffer.write(b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n')
            if response is not None or notify:
                sys.stdout.buffer.flush()
    finally:
        can_release = args.auto_release and (maintenance is None or not maintenance.exists())
        submitting = {leases.key(arguments) for name, arguments in leases.pending.values() if name == "submit_proof"}
        for active_claim in leases.claims.values() if can_release else ():
            if leases.key(active_claim) in submitting:
                continue
            message = {"jsonrpc": "2.0", "id": "auto-release", "method": "tools/call", "params": {
                "name": "save_checkpoint", "arguments": {
                    **active_claim, "release": True,
                    "submission_id": "auto-release-" + uuid.uuid4().hex[:16]}}}
            try:
                if service:
                    reply = dispatch(service, message, allow_agent_approve_replan=args.allow_agent_approve_replan)
                else:
                    reply, _ = remote(args.url, args.token, message, timeout=15)
                if not request_succeeded(reply):
                    print("Auto-release rejected for", active_claim["node_id"], file=sys.stderr)
            except (OSError, ValueError, URLError, sqlite3.Error, IncompleteRead) as exc:
                print(f"Auto-release failed: {exc}", file=sys.stderr)
        lifecycle.close()
        if service:
            service.stop_verification_jobs()
        if db:
            db.close()


if __name__ == "__main__":
    main()
