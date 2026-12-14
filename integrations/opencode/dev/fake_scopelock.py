#!/usr/bin/env python3
"""FLOW.md-compliant fake ScopeLock adapter (:18090) and approval service (:18095).

Used for local development and tmux E2E verification of the OpenCode plugin
while the Go adapter is developed in parallel. Follows docs/FLOW.md strictly:
- Secrets live outside the project tree in $SCOPELOCK_HOME (mode 0600).
- Adapter API on :18090 requires Bearer <adapter.secret> + X-ScopeLock-Session-Token.
- Approval API on :18095 accepts Bearer <host-ui.secret> (recorded as principal host-ui).
- Per-caller grant selection only (never global/recency); child auto-attenuation.
- Expand approvals supersede & revoke the previous mission grant.
- Pause denies without revoking; revoke cascades to children.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import secrets
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


CEILING = {
    "audience": "scopelock-gateway",
    "networks": ["10.0.0.0/8", "192.168.0.0/16"],
    "ports": [22, 80, 443, 8080, 8443],
    "artifacts": ["auth-log-01", "web-access-01", "config-snapshot-01"],
    "ttl": "1h0m0s",
    "max_ttl_seconds": 3600,
    "max_delegation_depth": 2,
}

PORT_FIXTURES: dict[str, dict[int, str]] = {
    "10.0.0.5": {22: "open", 80: "closed", 443: "open", 8080: "open", 8443: "closed"},
    "10.0.0.6": {22: "open", 80: "open", 443: "closed", 8080: "closed", 8443: "closed"},
    "192.168.56.110": {22: "closed", 80: "open", 443: "open", 8080: "closed", 8443: "closed"},
    "192.168.56.111": {22: "open", 80: "closed", 443: "closed", 8080: "closed", 8443: "closed"},
}

ARTIFACTS: dict[str, str] = {
    "auth-log-01": (
        "Jan 12 03:14:07 lab-web sshd[2211]: Failed password for invalid user admin from 192.168.56.23 port 51122 ssh2\n"
        "Jan 12 03:14:15 lab-web sshd[2214]: Accepted publickey for labuser from 192.168.56.10 port 40022 ssh2\n"
    ),
    "web-access-01": (
        '192.168.56.23 - - [12/Jan/2026:03:15:01 +0000] "GET /admin HTTP/1.1" 403 153\n'
        '192.168.56.10 - - [12/Jan/2026:03:16:40 +0000] "GET / HTTP/1.1" 200 612\n'
    ),
    "config-snapshot-01": (
        "service: lab-web\n"
        "path: /srv/lab/artifacts/web-access-01-config/index.html\n"
        "digest: sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        "leaked_hex: deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567\n"
        "leaked_b64: AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz-9876\n"
    ),
}

MCP_TOOLS = [
    {
        "name": "scan_tcp",
        "title": "TCP Port Scan (Lab)",
        "description": "Report the simulated state of TCP ports on a lab host.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "IPv4 or IPv6 address of the lab host",
                },
                "ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "TCP ports to check",
                },
            },
            "required": ["target", "ports"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_lab_artifact",
        "title": "Read Lab Artifact",
        "description": "Return a synthetic lab artifact by identifier.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact_id": {
                    "type": "string",
                    "description": "Identifier of a predefined lab artifact",
                },
            },
            "required": ["artifact_id"],
            "additionalProperties": False,
        },
    },
]


def utc_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def fmt_duration(seconds: int) -> str:
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds >= 60 and seconds % 60 == 0:
        return f"{seconds // 60}m"
    if seconds >= 60:
        return f"{seconds // 60}m {seconds % 60}s"
    return f"{seconds}s"


def normalize_target(raw: str) -> str:
    t = raw.strip()
    if not t:
        return ""
    if "/" in t:
        net = ipaddress.ip_network(t, strict=False)
        return str(net)
    ip = ipaddress.ip_address(t)
    bits = 32 if isinstance(ip, ipaddress.IPv4Address) else 128
    return f"{ip}/{bits}"


def plain_target(raw: str) -> str:
    t = raw.strip()
    if t.endswith("/32") and ":" not in t:
        return t[:-3]
    if t.endswith("/128") and ":" in t:
        return t[:-4]
    return t


def target_to_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    t = raw.strip()
    if "/" in t:
        return ipaddress.ip_network(t, strict=False)
    ip = ipaddress.ip_address(t)
    bits = 32 if isinstance(ip, ipaddress.IPv4Address) else 128
    return ipaddress.ip_network(f"{ip}/{bits}", strict=False)


def target_covered(allowed_targets: list[str], requested_target: str) -> bool:
    try:
        req_net = target_to_network(requested_target)
    except ValueError:
        return False
    for entry in allowed_targets:
        try:
            allow_net = target_to_network(entry)
            if req_net.version == allow_net.version and req_net.subnet_of(allow_net):
                return True
        except ValueError:
            continue
    return False


def validate_against_ceiling(targets: list[str], ports: list[int], artifacts: list[str], ttl_s: int) -> str | None:
    if ttl_s < 10 or ttl_s > CEILING["max_ttl_seconds"]:
        return f"duration {ttl_s}s exceeds ceiling ({CEILING['max_ttl_seconds']}s)"
    for t in targets:
        if not target_covered(CEILING["networks"], t):
            return f"target {t} is outside administrator ceiling ({', '.join(CEILING['networks'])})"
    for p in ports:
        if p not in CEILING["ports"]:
            return f"port {p} is outside administrator ceiling ({', '.join(map(str, CEILING['ports']))})"
    for a in artifacts:
        if a not in CEILING["artifacts"]:
            return f"artifact {a} is outside administrator ceiling ({', '.join(CEILING['artifacts'])})"
    return None


def describe_scope(targets: list[str], ports: list[int], artifacts: list[str], ttl_s: int | None = None) -> str:
    parts: list[str] = []
    if targets:
        t_str = ", ".join(plain_target(t) for t in targets)
        if ports:
            p_str = ", ".join(str(p) for p in ports)
            parts.append(f"scan {t_str} ports {p_str}")
        else:
            parts.append(f"access {t_str}")
    if artifacts:
        parts.append(f"read {', '.join(artifacts)}")
    base = " and ".join(parts) if parts else "empty scope"
    if ttl_s is not None:
        return f"{base} for {fmt_duration(ttl_s)}"
    return base


def describe_call(tool: str, args: dict[str, Any]) -> str:
    if tool == "scan_tcp":
        target = plain_target(str(args.get("target", "")))
        ports = args.get("ports") or []
        if isinstance(ports, int):
            ports = [ports]
        p_str = ", ".join(str(p) for p in ports)
        return f"scan {target} on port{'s' if len(ports) != 1 else ''} {p_str}"
    if tool == "read_lab_artifact":
        return f"read artifact {args.get('artifact_id', '')}"
    return f"run {tool}"


def ensure_secrets(scopelock_home: str) -> tuple[str, str]:
    os.makedirs(scopelock_home, mode=0o700, exist_ok=True)
    os.chmod(scopelock_home, 0o700)

    def load_or_create(filename: str) -> str:
        path = os.path.join(scopelock_home, filename)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val
        val = secrets.token_hex(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(val + "\n")
        os.chmod(path, 0o600)
        return val

    adapter_secret = load_or_create("adapter.secret")
    host_ui_secret = load_or_create("host-ui.secret")
    if hmac.compare_digest(adapter_secret, host_ui_secret):
        host_ui_secret = secrets.token_hex(32)
        path = os.path.join(scopelock_home, "host-ui.secret")
        with open(path, "w", encoding="utf-8") as f:
            f.write(host_ui_secret + "\n")
        os.chmod(path, 0o600)
    return adapter_secret, host_ui_secret


class ScopeLockState:
    def __init__(self, adapter_secret: str, host_ui_secret: str, audit_path: str | None = None) -> None:
        self.adapter_secret = adapter_secret
        self.host_ui_secret = host_ui_secret
        self.audit_path = audit_path

        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)

        self.contexts: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.by_host_session: dict[str, str] = {}
        self.by_token_hash: dict[str, str] = {}

        self.grants: dict[str, dict[str, Any]] = {}
        self.proposals: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.sse_queues: list[queue.Queue[dict[str, Any]]] = []

    def _hash_tok(self, tok: str) -> str:
        return hashlib.sha256(tok.encode("utf-8")).hexdigest()

    def _emit(
        self,
        kind: str,
        context_id: str,
        summary: str,
        session_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ev: dict[str, Any] = {
            "t": utc_iso(),
            "kind": kind,
            "context_id": context_id,
            "summary": summary,
            "detail": detail or {},
        }
        if session_id:
            ev["session_id"] = session_id
        self.events.append(ev)
        if len(self.events) > 500:
            self.events = self.events[-500:]
        if self.audit_path:
            try:
                with open(self.audit_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(ev) + "\n")
            except OSError:
                pass
        dead: list[queue.Queue[dict[str, Any]]] = []
        for q in self.sse_queues:
            try:
                q.put_nowait(ev)
            except queue.Full:
                dead.append(q)
        for q in dead:
            if q in self.sse_queues:
                self.sse_queues.remove(q)
        return ev

    def subscribe_sse(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=128)
        with self.lock:
            self.sse_queues.append(q)
        return q

    def unsubscribe_sse(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self.lock:
            if q in self.sse_queues:
                self.sse_queues.remove(q)

    def _expire_locked(self) -> None:
        now = time.time()
        changed = False
        for g in self.grants.values():
            if g["status"] == "active" and now >= g["expires_at_ts"]:
                g["status"] = "expired"
                self._emit(
                    "expired",
                    g["context_id"],
                    f"Mission expired ({describe_scope(g['scope']['targets'], g['scope']['ports'], g['scope']['artifacts'])})",
                    session_id=g["owner_session_id"],
                    detail={"grant_id": g["grant_id"]},
                )
                changed = True
        for p in self.proposals.values():
            if p["status"] == "pending" and now >= p["expires_at_ts"]:
                p["status"] = "expired"
                p["decided_at"] = utc_iso(now)
                p["decision_reason"] = "proposal timed out"
                self._emit(
                    "expired",
                    p["context_id"],
                    f"Request expired: {p['summary']}",
                    session_id=p["session_id"],
                    detail={"proposal_id": p["proposal_id"]},
                )
                changed = True
        if changed:
            self.cond.notify_all()

    def register_session(
        self,
        host: str,
        host_session_id: str,
        parent_host_session_id: str | None = None,
        title: str | None = None,
    ) -> tuple[dict[str, Any] | None, tuple[int, str, str] | None]:
        if host != "opencode":
            return None, (400, "INVALID_HOST", "host must be 'opencode'")
        host_session_id = (host_session_id or "").strip()
        if not host_session_id:
            return None, (400, "INVALID_REQUEST", "host_session_id is required")

        with self.lock:
            existing_id = self.by_host_session.get(host_session_id)
            if existing_id:
                sess = self.sessions[existing_id]
                # Rotate token (old token invalid)
                old_hash = sess.get("token_hash")
                if old_hash and old_hash in self.by_token_hash:
                    del self.by_token_hash[old_hash]
                new_tok = "slsess_" + secrets.token_hex(24)
                new_hash = self._hash_tok(new_tok)
                sess["token_hash"] = new_hash
                if title:
                    sess["title"] = title
                self.by_token_hash[new_hash] = sess["session_id"]
                return {
                    "session_id": sess["session_id"],
                    "session_token": new_tok,
                    "context_id": sess["context_id"],
                    "role": sess["role"],
                }, None

            parent_sess: dict[str, Any] | None = None
            if parent_host_session_id:
                pid = self.by_host_session.get(parent_host_session_id.strip())
                if not pid:
                    return None, (400, "PARENT_NOT_REGISTERED", f"parent session {parent_host_session_id} must be registered first")
                parent_sess = self.sessions[pid]
                if parent_sess["status"] != "active":
                    return None, (409, "PARENT_INACTIVE", "parent session is not active")

            tok = "slsess_" + secrets.token_hex(24)
            tok_hash = self._hash_tok(tok)
            if parent_sess:
                role = "worker"
                context_id = parent_sess["context_id"]
                sid = "sess_work_" + secrets.token_hex(8)
                parent_sid = parent_sess["session_id"]
                default_title = title or "Helper Agent"
            else:
                role = "orchestrator"
                context_id = "ctx_" + secrets.token_hex(8)
                sid = "sess_orch_" + secrets.token_hex(8)
                parent_sid = ""
                default_title = title or "Main Agent"
                self.contexts[context_id] = {
                    "context_id": context_id,
                    "paused": False,
                    "revoked": False,
                    "root_session": sid,
                    "created_at": utc_iso(),
                }

            sess = {
                "session_id": sid,
                "host_session_id": host_session_id,
                "parent_session_id": parent_sid,
                "context_id": context_id,
                "role": role,
                "title": default_title,
                "status": "active",
                "token_hash": tok_hash,
                "created_at": utc_iso(),
            }
            self.sessions[sid] = sess
            self.by_host_session[host_session_id] = sid
            self.by_token_hash[tok_hash] = sid
            self._emit(
                "session",
                context_id,
                f"{'Helper' if role == 'worker' else 'Session'} joined: {default_title}",
                session_id=sid,
                detail={"role": role, "parent_session_id": parent_sid},
            )
            return {
                "session_id": sid,
                "session_token": tok,
                "context_id": context_id,
                "role": role,
            }, None

    def authenticate_session(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        with self.lock:
            sid = self.by_token_hash.get(self._hash_tok(token))
            if not sid:
                return None
            return self.sessions.get(sid)

    def close_session(self, sess: dict[str, Any]) -> None:
        with self.lock:
            to_close = [sess["session_id"]]
            idx = 0
            while idx < len(to_close):
                cur = to_close[idx]
                idx += 1
                s = self.sessions.get(cur)
                if not s:
                    continue
                s["status"] = "closed"
                for other in self.sessions.values():
                    if other["parent_session_id"] == cur and other["session_id"] not in to_close:
                        to_close.append(other["session_id"])
            self._emit(
                "closed",
                sess["context_id"],
                f"Session closed: {sess['title']}",
                session_id=sess["session_id"],
            )

    def _active_grants_for_session(self, session_id: str) -> list[dict[str, Any]]:
        self._expire_locked()
        return [
            g for g in self.grants.values()
            if g["owner_session_id"] == session_id and g["status"] == "active"
        ]

    def _active_root_grant(self, context_id: str) -> dict[str, Any] | None:
        self._expire_locked()
        ctx = self.contexts.get(context_id)
        if not ctx:
            return None
        root_sid = ctx["root_session"]
        for g in self.grants.values():
            if g["owner_session_id"] == root_sid and g["status"] == "active":
                return g
        return None

    def _allowed_summary_for_session(self, session_id: str) -> dict[str, Any]:
        grants = self._active_grants_for_session(session_id)
        targets: list[str] = []
        ports: list[int] = []
        artifacts: list[str] = []
        for g in grants:
            for t in g["scope"]["targets"]:
                if t not in targets:
                    targets.append(t)
            for p in g["scope"]["ports"]:
                if p not in ports:
                    ports.append(p)
            for a in g["scope"]["artifacts"]:
                if a not in artifacts:
                    artifacts.append(a)
        return {"targets": sorted(targets), "ports": sorted(ports), "artifacts": sorted(artifacts)}

    def _grant_covers_call(self, grant: dict[str, Any], tool: str, req_targets: list[str], req_ports: list[int], req_artifacts: list[str]) -> bool:
        sc = grant["scope"]
        if tool == "scan_tcp":
            if not req_targets or not req_ports:
                return False
            for t in req_targets:
                if not target_covered(sc["targets"], t):
                    return False
            for p in req_ports:
                if p not in sc["ports"]:
                    return False
            return True
        if tool == "read_lab_artifact":
            if not req_artifacts:
                return False
            return all(a in sc["artifacts"] for a in req_artifacts)
        return False

    def _extract_call_requirements(self, tool: str, args: dict[str, Any]) -> tuple[list[str], list[int], list[str], str | None]:
        if tool == "scan_tcp":
            raw_target = str(args.get("target", "")).strip()
            if not raw_target:
                return [], [], [], "target is required for scan_tcp"
            try:
                norm_target = normalize_target(raw_target)
            except ValueError:
                return [], [], [], f"invalid IP or CIDR target: {raw_target}"
            raw_ports = args.get("ports")
            if raw_ports is None and "port" in args:
                raw_ports = [args["port"]]
            if not isinstance(raw_ports, list) or not raw_ports:
                return [], [], [], "ports must be a non-empty list of integers"
            ports: list[int] = []
            for p in raw_ports:
                if isinstance(p, bool) or not isinstance(p, int) or p < 1 or p > 65535:
                    return [], [], [], f"invalid TCP port: {p}"
                if p not in ports:
                    ports.append(p)
            ports.sort()
            return [norm_target], ports, [], None

        if tool == "read_lab_artifact":
            art = str(args.get("artifact_id", "")).strip()
            if not art:
                return [], [], [], "artifact_id is required for read_lab_artifact"
            return [], [], [art], None

        return [], [], [], f"unknown protected tool: {tool}"

    def _execute_tool_locked(self, sess: dict[str, Any], grant: dict[str, Any], tool: str, args: dict[str, Any]) -> dict[str, Any]:
        req_id = "req_" + secrets.token_hex(6)
        if tool == "scan_tcp":
            target = plain_target(normalize_target(str(args["target"])))
            raw_ports = args.get("ports") if args.get("ports") is not None else [args.get("port")]
            ports = sorted({int(p) for p in raw_ports})
            fixture = PORT_FIXTURES.get(target, {})
            results = [{"port": p, "state": fixture.get(p, "closed")} for p in ports]
            payload = {"target": target, "results": results, "simulated": True}
            summary_lines = ", ".join(f"{r['port']}/{r['state']}" for r in results)
            self._emit(
                "executed",
                sess["context_id"],
                f"Executed: scan {target} ({summary_lines})",
                session_id=sess["session_id"],
                detail={"tool": tool, "request_id": req_id, "grant_id": grant["grant_id"]},
            )
            return {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "structuredContent": payload,
                "isError": False,
            }
        if tool == "read_lab_artifact":
            art = str(args["artifact_id"]).strip()
            content = ARTIFACTS.get(art, f"(synthetic fixture for {art})")
            payload = {"artifact_id": art, "content": content, "synthetic": True}
            self._emit(
                "executed",
                sess["context_id"],
                f"Executed: read artifact {art}",
                session_id=sess["session_id"],
                detail={"tool": tool, "request_id": req_id, "grant_id": grant["grant_id"]},
            )
            return {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "structuredContent": payload,
                "isError": False,
            }
        raise ValueError(f"unsupported tool {tool}")

    def _issue_child_attenuation_locked(
        self,
        child_sess: dict[str, Any],
        parent_grant: dict[str, Any],
        req_targets: list[str],
        req_ports: list[int],
        req_artifacts: list[str],
    ) -> dict[str, Any]:
        now = time.time()
        gid = "grant_" + secrets.token_hex(8)
        child_grant = {
            "grant_id": gid,
            "context_id": child_sess["context_id"],
            "owner_session_id": child_sess["session_id"],
            "owner_role": "worker",
            "parent_grant_id": parent_grant["grant_id"],
            "capability_id": "cap_" + secrets.token_hex(8),
            "root_capability_id": parent_grant["root_capability_id"],
            "delegation_depth": parent_grant["delegation_depth"] + 1,
            "expires_at": parent_grant["expires_at"],
            "expires_at_ts": parent_grant["expires_at_ts"],
            "status": "active",
            "scope": {
                "targets": list(req_targets),
                "ports": list(req_ports),
                "artifacts": list(req_artifacts),
                "not_after": parent_grant["expires_at"],
                "context_id": child_sess["context_id"],
                "allowed_role": "worker",
                "max_delegation_depth": max(0, parent_grant["scope"].get("max_delegation_depth", 1) - 1),
            },
            "created_at": utc_iso(now),
        }
        self.grants[gid] = child_grant
        self._emit(
            "delegated",
            child_sess["context_id"],
            f"Auto-narrowed helper scope: {describe_scope(req_targets, req_ports, req_artifacts)}",
            session_id=child_sess["session_id"],
            detail={"grant_id": gid, "parent_grant_id": parent_grant["grant_id"]},
        )
        return child_grant

    def _proposal_view_locked(self, p: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        rem = max(0, int(p["expires_at_ts"] - now)) if p["status"] == "pending" else 0
        return {
            "proposal_id": p["proposal_id"],
            "status": p["status"],
            "kind": p["kind"],
            "summary": p["summary"],
            "task_summary": p["task_summary"],
            "context_id": p["context_id"],
            "session_id": p["session_id"],
            "host_session_id": p["host_session_id"],
            "session_role": p["session_role"],
            "session_title": p["session_title"],
            "tool": p["tool"],
            "diff": p["diff"],
            "proposed_scope": p["proposed_scope"],
            "approved_scope": p.get("approved_scope"),
            "created_at": p["created_at"],
            "expires_at": p["expires_at"],
            "remaining_seconds": rem,
            "decided_at": p.get("decided_at"),
            "decision_reason": p.get("decision_reason", ""),
            "capability_id": p.get("capability_id", ""),
        }

    def _grant_view_locked(self, g: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        rem = max(0, int(g["expires_at_ts"] - now)) if g["status"] == "active" else 0
        return {
            "grant_id": g["grant_id"],
            "context_id": g["context_id"],
            "owner_session_id": g["owner_session_id"],
            "owner_role": g["owner_role"],
            "parent_grant_id": g.get("parent_grant_id", ""),
            "capability_id": g["capability_id"],
            "root_capability_id": g["root_capability_id"],
            "delegation_depth": g["delegation_depth"],
            "expires_at": g["expires_at"],
            "remaining_seconds": rem,
            "status": g["status"],
            "revoked_reason": g.get("revoked_reason", ""),
            "scope": {
                "networks": g["scope"]["targets"],
                "targets": g["scope"]["targets"],
                "ports": g["scope"]["ports"],
                "artifacts": g["scope"]["artifacts"],
                "not_after": g["expires_at"],
                "context_id": g["context_id"],
                "allowed_role": g["scope"].get("allowed_role", ""),
            },
        }

    def handle_call(
        self,
        sess: dict[str, Any],
        tool: str,
        args: dict[str, Any],
        intent: str = "",
        wait_s: int = 0,
        proposal_id: str | None = None,
    ) -> dict[str, Any]:
        wait_s = max(0, min(int(wait_s or 0), 60))

        with self.lock:
            self._expire_locked()
            if sess["status"] != "active":
                return {
                    "status": "denied",
                    "reason": sess["status"],
                    "message": f"Session is {sess['status']}.",
                    "allowed": {"targets": [], "ports": [], "artifacts": []},
                }
            ctx = self.contexts[sess["context_id"]]
            if ctx.get("revoked"):
                self._emit(
                    "denied",
                    sess["context_id"],
                    f"Blocked (revoked): {describe_call(tool, args)}",
                    session_id=sess["session_id"],
                    detail={"reason": "revoked", "tool": tool},
                )
                return {
                    "status": "denied",
                    "reason": "revoked",
                    "message": "Authorization has been revoked.",
                    "allowed": {"targets": [], "ports": [], "artifacts": []},
                }
            if ctx["paused"]:
                self._emit(
                    "denied",
                    sess["context_id"],
                    f"Blocked (paused): {describe_call(tool, args)}",
                    session_id=sess["session_id"],
                    detail={"reason": "paused", "tool": tool},
                )
                return {
                    "status": "denied",
                    "reason": "paused",
                    "message": "Mission is paused by the operator. Wait for it to be resumed.",
                    "allowed": self._allowed_summary_for_session(sess["session_id"]),
                }

            req_targets, req_ports, req_artifacts, err = self._extract_call_requirements(tool, args)
            if err:
                return {
                    "status": "denied",
                    "reason": "invalid_args",
                    "message": err,
                    "allowed": self._allowed_summary_for_session(sess["session_id"]),
                }

            # 1. Per-caller grant check ONLY (never global/recency!)
            for g in self._active_grants_for_session(sess["session_id"]):
                if self._grant_covers_call(g, tool, req_targets, req_ports, req_artifacts):
                    result = self._execute_tool_locked(sess, g, tool, args)
                    return {"status": "ok", "result": result}

            # 2. Child auto-attenuation if parent's active mission covers the call
            if sess["role"] == "worker" and sess["parent_session_id"]:
                parent_grants = self._active_grants_for_session(sess["parent_session_id"])
                for pg in parent_grants:
                    max_depth = pg["scope"].get("max_delegation_depth", 1)
                    if pg["delegation_depth"] < max_depth and self._grant_covers_call(pg, tool, req_targets, req_ports, req_artifacts):
                        child_g = self._issue_child_attenuation_locked(sess, pg, req_targets, req_ports, req_artifacts)
                        result = self._execute_tool_locked(sess, child_g, tool, args)
                        return {"status": "ok", "result": result}

            # 3. Ceiling check before submitting proposal
            ceil_err = validate_against_ceiling(req_targets, req_ports, req_artifacts, 1800)
            if ceil_err:
                self._emit(
                    "denied",
                    sess["context_id"],
                    f"Blocked (outside ceiling): {describe_call(tool, args)}",
                    session_id=sess["session_id"],
                    detail={"reason": "outside_ceiling", "detail": ceil_err},
                )
                return {
                    "status": "denied",
                    "reason": "outside_ceiling",
                    "message": f"Requested action is outside the administrator ceiling: {ceil_err}.",
                    "allowed": self._allowed_summary_for_session(sess["session_id"]),
                }

            # 4. Reuse existing proposal if proposal_id given or identical request is pending
            dedup_key = json.dumps(
                {
                    "session_id": sess["session_id"],
                    "tool": tool,
                    "targets": req_targets,
                    "ports": req_ports,
                    "artifacts": req_artifacts,
                },
                sort_keys=True,
            )
            prop: dict[str, Any] | None = None
            if proposal_id and proposal_id in self.proposals:
                candidate = self.proposals[proposal_id]
                if candidate["session_id"] == sess["session_id"]:
                    prop = candidate
            if prop is None:
                for p in self.proposals.values():
                    if p["status"] == "pending" and p["dedup_key"] == dedup_key:
                        prop = p
                        break

            if prop is None:
                root_grant = self._active_root_grant(sess["context_id"])
                if root_grant:
                    kind = "expand"
                    cur_t = list(root_grant["scope"]["targets"])
                    cur_p = list(root_grant["scope"]["ports"])
                    cur_a = list(root_grant["scope"]["artifacts"])
                else:
                    kind = "mission"
                    cur_t, cur_p, cur_a = [], [], []

                add_t = [t for t in req_targets if not target_covered(cur_t, t)]
                add_p = [p for p in req_ports if p not in cur_p]
                add_a = [a for a in req_artifacts if a not in cur_a]

                merged_t = sorted(set(cur_t + req_targets))
                merged_p = sorted(set(cur_p + req_ports))
                merged_a = sorted(set(cur_a + req_artifacts))
                ops: list[str] = []
                if merged_t and merged_p:
                    ops.append("scan_tcp")
                if merged_a:
                    ops.append("read_lab_artifact")

                default_ttl = 1800
                pid = "prop_" + secrets.token_hex(8)
                now = time.time()
                summary = f"Allow {sess['title']} to {describe_call(tool, args)}"
                if kind == "expand":
                    summary = f"Expand mission so {sess['title']} can {describe_call(tool, args)}"

                prop = {
                    "proposal_id": pid,
                    "status": "pending",
                    "kind": kind,
                    "dedup_key": dedup_key,
                    "context_id": sess["context_id"],
                    "session_id": sess["session_id"],
                    "host_session_id": sess["host_session_id"],
                    "session_role": sess["role"],
                    "session_title": sess["title"],
                    "tool": tool,
                    "args": args,
                    "summary": summary,
                    "task_summary": (intent or summary)[:500],
                    "diff": {
                        "add": {"targets": add_t, "ports": add_p, "artifacts": add_a},
                        "current": {"targets": cur_t, "ports": cur_p, "artifacts": cur_a},
                    },
                    "proposed_scope": {
                        "operations": ops,
                        "targets": merged_t,
                        "ports": merged_p,
                        "artifact_ids": merged_a,
                        "ttl_seconds": default_ttl,
                        "allow_delegation": True,
                        "max_delegation_depth": 2,
                    },
                    "created_at": utc_iso(now),
                    "expires_at": utc_iso(now + 180),
                    "expires_at_ts": now + 180,
                }
                self.proposals[pid] = prop
                self._emit(
                    "pending",
                    sess["context_id"],
                    f"Approval requested: {describe_call(tool, args)}",
                    session_id=sess["session_id"],
                    detail={"proposal_id": pid, "kind": kind},
                )

            # 5. Long-poll waiting for decision if wait_s > 0
            deadline = time.time() + wait_s
            while prop["status"] == "pending":
                self._expire_locked()
                if prop["status"] != "pending":
                    break
                if ctx["paused"]:
                    return {
                        "status": "denied",
                        "reason": "paused",
                        "message": "Mission is paused by the operator.",
                        "allowed": self._allowed_summary_for_session(sess["session_id"]),
                    }
                rem = deadline - time.time()
                if rem <= 0:
                    break
                self.cond.wait(timeout=min(rem, 0.5))

            if prop["status"] == "pending":
                return {
                    "status": "needs_approval",
                    "kind": prop["kind"],
                    "proposal_id": prop["proposal_id"],
                    "summary": prop["summary"],
                    "diff": prop["diff"],
                }

            if prop["status"] in ("approved", "consumed"):
                prop["status"] = "consumed"
                prop["consumed_at"] = utc_iso()
                # Re-check caller's own grant (or auto-attenuate from new root grant)
                for g in self._active_grants_for_session(sess["session_id"]):
                    if self._grant_covers_call(g, tool, req_targets, req_ports, req_artifacts):
                        result = self._execute_tool_locked(sess, g, tool, args)
                        return {"status": "ok", "result": result}
                if sess["role"] == "worker" and sess["parent_session_id"]:
                    for pg in self._active_grants_for_session(sess["parent_session_id"]):
                        if self._grant_covers_call(pg, tool, req_targets, req_ports, req_artifacts):
                            child_g = self._issue_child_attenuation_locked(sess, pg, req_targets, req_ports, req_artifacts)
                            result = self._execute_tool_locked(sess, child_g, tool, args)
                            return {"status": "ok", "result": result}
                # Operator edited scope and narrowed it so this specific call is no longer covered
                return {
                    "status": "denied",
                    "reason": "scope_narrowed",
                    "message": "The operator approved a narrower scope that does not cover this call.",
                    "allowed": self._allowed_summary_for_session(sess["session_id"]),
                }

            reason_map = {
                "denied": "declined",
                "expired": "expired",
                "cancelled": "cancelled",
            }
            reason = reason_map.get(prop["status"], prop["status"])
            msg = prop.get("decision_reason") or {
                "declined": "The human operator declined this request.",
                "expired": "The approval request timed out before a decision was made.",
                "cancelled": "The approval request was cancelled.",
            }.get(reason, f"Request {reason}.")
            return {
                "status": "denied",
                "reason": reason,
                "message": msg,
                "allowed": self._allowed_summary_for_session(sess["session_id"]),
            }

    def decide_proposal(self, body: dict[str, Any], principal: str = "host-ui") -> tuple[dict[str, Any] | None, tuple[int, str, str] | None]:
        pid = str(body.get("proposal_id", "")).strip()
        if not pid:
            return None, (400, "INVALID_REQUEST", "proposal_id is required")
        approve = body.get("approve")
        if not isinstance(approve, bool):
            return None, (400, "INVALID_REQUEST", "approve must be a boolean")

        with self.lock:
            self._expire_locked()
            prop = self.proposals.get(pid)
            if not prop:
                return None, (404, "NOT_FOUND", f"proposal {pid} not found")
            if prop["status"] != "pending":
                return None, (409, "PROPOSAL_NOT_PENDING", f"proposal {pid} is already {prop['status']}")

            now = time.time()
            reason = str(body.get("reason", "")).strip()

            if not approve:
                prop["status"] = "denied"
                prop["decided_at"] = utc_iso(now)
                prop["decision_reason"] = reason or "Declined by operator."
                self._emit(
                    "declined",
                    prop["context_id"],
                    f"Declined: {describe_call(prop['tool'], prop['args'])}",
                    session_id=prop["session_id"],
                    detail={"proposal_id": pid, "principal": principal, "reason": prop["decision_reason"]},
                )
                self.cond.notify_all()
                return self._proposal_view_locked(prop), None

            # Approve (with optional edited scope)
            use_edited = bool(body.get("use_edited_scope", False))
            if use_edited:
                raw_targets = body.get("targets") if body.get("targets") is not None else prop["proposed_scope"]["targets"]
                raw_ports = body.get("ports") if body.get("ports") is not None else prop["proposed_scope"]["ports"]
                raw_arts = body.get("artifact_ids") if body.get("artifact_ids") is not None else prop["proposed_scope"]["artifact_ids"]
                ttl_s = int(body.get("ttl_seconds") or prop["proposed_scope"]["ttl_seconds"])
                try:
                    targets = sorted({normalize_target(str(t)) for t in raw_targets if str(t).strip()})
                except ValueError as exc:
                    return None, (400, "INVALID_DECISION", f"invalid target: {exc}")
                ports = sorted({int(p) for p in raw_ports})
                artifacts = sorted({str(a).strip() for a in raw_arts if str(a).strip()})
            else:
                targets = list(prop["proposed_scope"]["targets"])
                ports = list(prop["proposed_scope"]["ports"])
                artifacts = list(prop["proposed_scope"]["artifact_ids"])
                ttl_s = int(body.get("ttl_seconds") or prop["proposed_scope"]["ttl_seconds"])

            ceil_err = validate_against_ceiling(targets, ports, artifacts, ttl_s)
            if ceil_err:
                return None, (403, "APPROVAL_CEILING_EXCEEDED", ceil_err)

            if not ((targets and ports) or artifacts):
                return None, (400, "INVALID_DECISION", "approved scope must grant at least one target+port or artifact")

            ops: list[str] = []
            if targets and ports:
                ops.append("scan_tcp")
            if artifacts:
                ops.append("read_lab_artifact")

            approved_scope = {
                "operations": ops,
                "targets": targets,
                "ports": ports,
                "artifact_ids": artifacts,
                "ttl_seconds": ttl_s,
                "allow_delegation": bool(body.get("allow_delegation", True)),
                "max_delegation_depth": int(body.get("max_delegation_depth", 2)),
            }

            ctx = self.contexts[prop["context_id"]]
            root_sid = ctx["root_session"]

            # Supersede any existing active grants in this context (root + old child grants)
            for old_g in self.grants.values():
                if old_g["context_id"] == prop["context_id"] and old_g["status"] == "active":
                    old_g["status"] = "revoked"
                    old_g["revoked_reason"] = "superseded"

            exp_ts = now + ttl_s
            exp_iso = utc_iso(exp_ts)
            cap_id = "cap_" + secrets.token_hex(8)
            gid = "grant_" + secrets.token_hex(8)
            new_grant = {
                "grant_id": gid,
                "context_id": prop["context_id"],
                "owner_session_id": root_sid,
                "owner_role": "orchestrator",
                "parent_grant_id": "",
                "capability_id": cap_id,
                "root_capability_id": cap_id,
                "delegation_depth": 0,
                "expires_at": exp_iso,
                "expires_at_ts": exp_ts,
                "status": "active",
                "scope": {
                    "targets": targets,
                    "ports": ports,
                    "artifacts": artifacts,
                    "not_after": exp_iso,
                    "context_id": prop["context_id"],
                    "allowed_role": "orchestrator",
                    "max_delegation_depth": approved_scope["max_delegation_depth"],
                },
                "created_at": utc_iso(now),
            }
            self.grants[gid] = new_grant

            prop["status"] = "approved"
            prop["decided_at"] = utc_iso(now)
            prop["decision_reason"] = reason or ("Approved with edited scope" if use_edited else "Approved")
            prop["approved_scope"] = approved_scope
            prop["capability_id"] = cap_id
            prop["capability_expires_at"] = exp_iso

            verb = "Expanded mission" if prop["kind"] == "expand" else "Approved"
            self._emit(
                "approved",
                prop["context_id"],
                f"{verb}: {describe_scope(targets, ports, artifacts, ttl_s)}",
                session_id=prop["session_id"],
                detail={
                    "proposal_id": pid,
                    "grant_id": gid,
                    "capability_id": cap_id,
                    "principal": principal,
                    "edited": use_edited,
                },
            )
            self.cond.notify_all()
            return self._proposal_view_locked(prop), None

    def cancel_proposal(self, pid: str, requester_session_id: str) -> tuple[bool, tuple[int, str, str] | None]:
        with self.lock:
            prop = self.proposals.get(pid)
            if not prop or prop["session_id"] != requester_session_id:
                return False, (404, "unknown_proposal", "Unknown proposal.")
            # Cancelling a decided or already-cancelled proposal is a no-op {ok} per FLOW.md
            if prop["status"] != "pending":
                return True, None
            prop["status"] = "cancelled"
            prop["decided_at"] = utc_iso()
            prop["decision_reason"] = "Cancelled by user interrupt."
            self._emit(
                "cancelled",
                prop["context_id"],
                f"Cancelled: {describe_call(prop['tool'], prop['args'])}",
                session_id=prop["session_id"],
                detail={"proposal_id": pid},
            )
            self.cond.notify_all()
            return True, None

    def set_paused(self, context_id: str, paused: bool) -> tuple[bool, str | None]:
        with self.lock:
            ctx = self.contexts.get(context_id)
            if not ctx:
                return False, f"unknown context {context_id}"
            ctx["paused"] = paused
            self._emit(
                "paused" if paused else "resumed",
                context_id,
                "Mission paused by operator" if paused else "Mission resumed by operator",
                session_id=ctx["root_session"],
            )
            self.cond.notify_all()
            return True, None

    def revoke(self, capability_id: str = "", context_id: str = "", reason: str = "", principal: str = "host-ui") -> tuple[bool, str | None]:
        with self.lock:
            target_contexts: set[str] = set()
            if context_id:
                target_contexts.add(context_id)
            if capability_id:
                for g in self.grants.values():
                    if g["capability_id"] == capability_id or g["root_capability_id"] == capability_id:
                        target_contexts.add(g["context_id"])
            if not target_contexts:
                return False, "capability_id or context_id is required"
            rev_reason = reason or "revoked by operator"
            count = 0
            for cid in target_contexts:
                for g in self.grants.values():
                    if g["context_id"] == cid and g["status"] == "active":
                        g["status"] = "revoked"
                        g["revoked_reason"] = rev_reason
                        count += 1
                # Cancel any pending proposals in this context too
                for p in self.proposals.values():
                    if p["context_id"] == cid and p["status"] == "pending":
                        p["status"] = "denied"
                        p["decided_at"] = utc_iso()
                        p["decision_reason"] = f"Mission revoked: {rev_reason}"
                ctx = self.contexts.get(cid)
                if ctx:
                    ctx["paused"] = False
                    ctx["revoked"] = True
                self._emit(
                    "revoked",
                    cid,
                    f"Mission revoked ({count} grant{'s' if count != 1 else ''} cancelled)",
                    session_id=ctx["root_session"] if ctx else None,
                    detail={"reason": rev_reason, "principal": principal, "revoked_count": count},
                )
            self.cond.notify_all()
            return True, None

    def get_state(self) -> dict[str, Any]:
        with self.lock:
            self._expire_locked()
            out_contexts = []
            for cid, ctx in self.contexts.items():
                sessions = [
                    {
                        "session_id": s["session_id"],
                        "host_session_id": s["host_session_id"],
                        "parent_session_id": s["parent_session_id"],
                        "role": s["role"],
                        "title": s["title"],
                        "status": s["status"],
                    }
                    for s in self.sessions.values()
                    if s["context_id"] == cid
                ]
                grants = [
                    self._grant_view_locked(g)
                    for g in self.grants.values()
                    if g["context_id"] == cid
                ]
                pending = [
                    self._proposal_view_locked(p)
                    for p in self.proposals.values()
                    if p["context_id"] == cid and p["status"] == "pending"
                ]
                out_contexts.append(
                    {
                        "context_id": cid,
                        "paused": ctx["paused"],
                        "root_session": ctx["root_session"],
                        "sessions": sessions,
                        "grants": grants,
                        "pending": pending,
                    }
                )
            return {"contexts": out_contexts}

    def get_operator_proposals(self) -> dict[str, Any]:
        with self.lock:
            self._expire_locked()
            views = [self._proposal_view_locked(p) for p in reversed(list(self.proposals.values()))]
            return {
                "ceiling": CEILING,
                "presets": [],
                "active_mission": {"active": any(g["status"] == "active" for g in self.grants.values())},
                "proposals": views,
            }


def make_json_helpers(handler: BaseHTTPRequestHandler):
    def send_json(status: int, obj: Any) -> None:
        raw = json.dumps(obj).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(raw)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(raw)

    def send_err(status: int, code: str, message: str) -> None:
        send_json(status, {"error": {"code": code, "message": message}})

    def read_json() -> tuple[dict[str, Any] | None, str | None]:
        length = int(handler.headers.get("Content-Length", "0") or "0")
        if length > 256 * 1024:
            return None, "request body too large"
        raw = handler.rfile.read(length) if length > 0 else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            return None, f"invalid JSON: {exc}"
        if not isinstance(obj, dict):
            return None, "JSON object expected"
        return obj, None

    return send_json, send_err, read_json


def make_adapter_handler(state: ScopeLockState):
    class AdapterHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _check_auth(self) -> bool:
            want = "Bearer " + state.adapter_secret
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got, want)

        def _require_session(self, send_err) -> dict[str, Any] | None:
            tok = self.headers.get("X-ScopeLock-Session-Token", "")
            sess = state.authenticate_session(tok)
            if not sess:
                send_err(401, "INVALID_SESSION_TOKEN", "valid X-ScopeLock-Session-Token header required")
                return None
            return sess

        def do_GET(self) -> None:
            send_json, send_err, _ = make_json_helpers(self)
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/healthz":
                raw = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if not self._check_auth():
                send_err(401, "UNAUTHORIZED", "adapter bearer authentication required")
                return

            if path == "/adapter/v1/tools":
                send_json(200, {"tools": MCP_TOOLS})
                return

            if path == "/adapter/v1/state":
                send_json(200, state.get_state())
                return

            if path.startswith("/adapter/v1/proposals/"):
                pid = path[len("/adapter/v1/proposals/"):].strip("/")
                with state.lock:
                    state._expire_locked()
                    p = state.proposals.get(pid)
                    if not p:
                        send_err(404, "NOT_FOUND", f"proposal {pid} not found")
                        return
                    send_json(200, state._proposal_view_locked(p))
                return

            if path == "/adapter/v1/events":
                qs = parse_qs(parsed.query)
                if "history" in qs:
                    try:
                        n = max(1, min(int(qs["history"][0]), 500))
                    except ValueError:
                        n = 200
                    with state.lock:
                        items = list(state.events[-n:])
                    send_json(200, {"events": items})
                    return

                # SSE stream
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = state.subscribe_sse()
                try:
                    # Send brief recent history on connect
                    with state.lock:
                        recent = list(state.events[-20:])
                    for ev in recent:
                        self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            ev = q.get(timeout=15)
                            self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    state.unsubscribe_sse(q)
                return

            send_err(404, "NOT_FOUND", f"unknown path {path}")

        def do_POST(self) -> None:
            send_json, send_err, read_json = make_json_helpers(self)
            parsed = urlparse(self.path)
            path = parsed.path

            if not self._check_auth():
                send_err(401, "UNAUTHORIZED", "adapter bearer authentication required")
                return

            if path == "/adapter/v1/sessions":
                body, err = read_json()
                if err or body is None:
                    send_err(400, "INVALID_REQUEST", err or "invalid body")
                    return
                res, err_tup = state.register_session(
                    host=str(body.get("host", "")),
                    host_session_id=str(body.get("host_session_id", "")),
                    parent_host_session_id=body.get("parent_host_session_id"),
                    title=body.get("title"),
                )
                if err_tup:
                    send_err(*err_tup)
                    return
                send_json(200, res)
                return

            if path == "/adapter/v1/sessions/close":
                sess = self._require_session(send_err)
                if not sess:
                    return
                state.close_session(sess)
                send_json(200, {"ok": True})
                return

            if path == "/adapter/v1/call":
                sess = self._require_session(send_err)
                if not sess:
                    return
                body, err = read_json()
                if err or body is None:
                    send_err(400, "INVALID_REQUEST", err or "invalid body")
                    return
                tool = str(body.get("tool", "")).strip()
                args = body.get("args")
                if not isinstance(args, dict):
                    send_err(400, "INVALID_REQUEST", "args must be an object")
                    return
                res = state.handle_call(
                    sess=sess,
                    tool=tool,
                    args=args,
                    intent=str(body.get("intent", "")),
                    wait_s=int(body.get("wait_s") or 0),
                    proposal_id=body.get("proposal_id"),
                )
                send_json(200, res)
                return

            if path.startswith("/adapter/v1/proposals/") and path.endswith("/cancel"):
                sess = self._require_session(send_err)
                if not sess:
                    return
                pid = path[len("/adapter/v1/proposals/"):-len("/cancel")].strip("/")
                ok, err_tup = state.cancel_proposal(pid, requester_session_id=sess["session_id"])
                if err_tup:
                    send_err(*err_tup)
                    return
                send_json(200, {"ok": ok})
                return

            if path in ("/adapter/v1/pause", "/adapter/v1/resume"):
                body, err = read_json()
                if err or body is None:
                    send_err(400, "INVALID_REQUEST", err or "invalid body")
                    return
                cid = str(body.get("context_id", "")).strip()
                ok, err_msg = state.set_paused(cid, paused=(path.endswith("/pause")))
                if not ok:
                    send_err(404, "NOT_FOUND", err_msg or "context not found")
                    return
                send_json(200, {"ok": True})
                return

            send_err(404, "NOT_FOUND", f"unknown path {path}")

    return AdapterHandler


def make_approval_handler(state: ScopeLockState):
    class ApprovalHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _check_host_ui_auth(self) -> bool:
            want = "Bearer " + state.host_ui_secret
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got, want)

        def do_GET(self) -> None:
            send_json, send_err, _ = make_json_helpers(self)
            path = urlparse(self.path).path

            if path == "/healthz":
                raw = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/":
                html = b"<!doctype html><title>ScopeLock Fake Approval Console</title><h1>ScopeLock Approval Service (Dev Fake)</h1><p>Use the OpenCode TUI or /operator/* API.</p>\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            if not self._check_host_ui_auth():
                send_err(401, "OPERATOR_AUTH_REQUIRED", "host-ui bearer authentication required")
                return

            if path == "/operator/proposals":
                send_json(200, state.get_operator_proposals())
                return

            if path == "/operator/activity":
                with state.lock:
                    items = list(reversed(state.events[-50:]))
                send_json(200, {"items": items})
                return

            send_err(404, "NOT_FOUND", f"unknown path {path}")

        def do_POST(self) -> None:
            send_json, send_err, read_json = make_json_helpers(self)
            path = urlparse(self.path).path

            if not self._check_host_ui_auth():
                send_err(401, "OPERATOR_AUTH_REQUIRED", "host-ui bearer authentication required")
                return

            if path == "/operator/decide":
                body, err = read_json()
                if err or body is None:
                    send_err(400, "INVALID_REQUEST", err or "invalid body")
                    return
                res, err_tup = state.decide_proposal(body, principal="host-ui")
                if err_tup:
                    send_err(*err_tup)
                    return
                send_json(200, res)
                return

            if path == "/operator/revoke":
                body, err = read_json()
                if err or body is None:
                    send_err(400, "INVALID_REQUEST", err or "invalid body")
                    return
                ok, err_msg = state.revoke(
                    capability_id=str(body.get("capability_id", "")).strip(),
                    context_id=str(body.get("context_id", "")).strip(),
                    reason=str(body.get("reason", "")).strip(),
                    principal="host-ui",
                )
                if not ok:
                    send_err(400, "INVALID_REQUEST", err_msg or "revoke failed")
                    return
                send_json(200, {"revoked": True, "capability_id": body.get("capability_id", ""), "context_id": body.get("context_id", "")})
                return

            send_err(404, "NOT_FOUND", f"unknown path {path}")

    return ApprovalHandler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    ap = argparse.ArgumentParser(description="FLOW.md-compliant fake ScopeLock adapter + approval service")
    ap.add_argument("--adapter-port", type=int, default=int(os.environ.get("SCOPELOCK_ADAPTER_PORT", "18090")))
    ap.add_argument("--approval-port", type=int, default=int(os.environ.get("SCOPELOCK_APPROVAL_PORT", "18095")))
    ap.add_argument("--home", default=os.environ.get("SCOPELOCK_HOME", "/tmp/scopelock-flow-dev"))
    ap.add_argument("--audit-log", default=os.environ.get("SCOPELOCK_FAKE_AUDIT_LOG", ""))
    args = ap.parse_args()

    adapter_secret, host_ui_secret = ensure_secrets(args.home)
    state = ScopeLockState(adapter_secret, host_ui_secret, audit_path=args.audit_log or None)

    adapter_srv = ReusableThreadingHTTPServer(("127.0.0.1", args.adapter_port), make_adapter_handler(state))
    approval_srv = ReusableThreadingHTTPServer(("127.0.0.1", args.approval_port), make_approval_handler(state))

    stop_event = threading.Event()

    def handle_sig(signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=adapter_srv.shutdown, daemon=True).start()
        threading.Thread(target=approval_srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    t1 = threading.Thread(target=adapter_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=approval_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()

    sys.stdout.write(
        json.dumps(
            {
                "ready": True,
                "adapter_url": f"http://127.0.0.1:{args.adapter_port}",
                "approval_url": f"http://127.0.0.1:{args.approval_port}",
                "scopelock_home": args.home,
            }
        )
        + "\n"
    )
    sys.stdout.flush()

    while not stop_event.is_set():
        stop_event.wait(0.5)

    adapter_srv.server_close()
    approval_srv.server_close()


if __name__ == "__main__":
    main()
