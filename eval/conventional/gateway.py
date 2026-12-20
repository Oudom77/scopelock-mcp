#!/usr/bin/env python3
"""Conventional MCP stdio gateway for the fixed synthetic Kali mission."""

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import sys
import time
from urllib.parse import unquote, urlsplit

from stdio_rpc import MAX_FRAME, PROTOCOL, VERSIONS, RPCError, StdioRPC, decode, encode

REPO = Path(__file__).resolve().parents[2]
ROLE_TOOLS = {
    "recon": {"kali__nmap_scan", "kali__server_health"},
    "web": {"kali__gobuster_scan", "fetch__fetch"},
    "lead": {"fs__read_text_file", "fs__write_file", "git__git_log", "git__git_show"},
}
PORT_ITEM = re.compile(r"([1-9][0-9]{0,4})(?:-([1-9][0-9]{0,4}))?")
BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
ENCODED_SEPARATOR = re.compile(r"%2f|%5c", re.IGNORECASE)
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


class Denial(Exception):
    pass


def invalid():
    raise Denial("invalid_call")


def require_scope(condition):
    if not condition:
        raise Denial("outside_ceiling")


def parse_ports(raw):
    items = raw.split(",")
    if len(items) > 64 or raw != raw.strip(" "):
        invalid()
    ports = set()
    count = 0
    for item in items:
        match = PORT_ITEM.fullmatch(item.strip(" "))
        if not match:
            invalid()
        first = int(match[1])
        last = int(match[2] or match[1])
        count += last - first + 1
        if last < first or last > 65535 or count > 1024:
            invalid()
        ports.update(range(first, last + 1))
    return ports


def checked_url(raw):
    if any(ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in raw):
        invalid()
    if "\\" in raw or "#" in raw or BAD_ESCAPE.search(raw):
        invalid()
    try:
        url = urlsplit(raw)
        port = url.port
    except ValueError:
        invalid()
    if not url.netloc or url.username is not None or "%" in url.netloc:
        invalid()
    if ENCODED_SEPARATOR.search(url.path) or any(
        part in {".", ".."} for part in unquote(url.path).split("/")
    ):
        invalid()
    require_scope(
        url.scheme == "http" and url.hostname == "127.0.0.1" and port == 18200
        and url.netloc == "127.0.0.1:18200" and raw.startswith("http://127.0.0.1:18200/")
    )
    return url


def checked_path(raw, roots, *, kind):
    if not raw.startswith("/") or raw.startswith("//") or ".." in raw.split("/") or "\0" in raw:
        invalid()
    path = Path(raw)
    base = next((root for root in roots if path.is_relative_to(root)), None)
    require_scope(base is not None)
    if kind == "repo":
        require_scope(path == base)
    else:
        require_scope(path != base)
    # Trusted lab operators own these directories. Agents can only write
    # regular files through the reviewed filesystem tool.
    chain = [*reversed(path.parents), path]
    for entry in chain:
        try:
            info = entry.lstat()
        except FileNotFoundError:
            if entry == path and kind == "write":
                break
            raise Denial("outside_ceiling") from None
        if entry != path or kind == "repo":
            require_scope(stat.S_ISDIR(info.st_mode))
        else:
            require_scope(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return str(path)


def schema_for(bindings):
    properties = {}
    required = []
    for name, binding in bindings.items():
        if binding["bind"] == "forbidden":
            continue
        kind = binding.get("type")
        if binding["bind"] == "constrained":
            spec = {"type": "string"}
        elif binding["bind"] == "passthrough" and kind == "int":
            spec = {"type": "integer", "minimum": binding["min"], "maximum": binding["max"]}
        elif binding["bind"] == "passthrough" and kind == "string":
            spec = {"type": "string", "maxLength": binding["max_len"]}
        else:
            raise ValueError("unsupported reviewed binding")
        properties[name] = spec
        if binding.get("required"):
            required.append(name)
    return {"type": "object", "additionalProperties": False, "properties": properties, "required": required}


def validate(schema, args):
    """Apply every keyword in the closed input schemas emitted by schema_for."""
    properties = schema["properties"]
    if not isinstance(args, dict) or args.keys() - properties.keys() or set(schema["required"]) - args.keys():
        invalid()
    for key, value in args.items():
        field_schema = properties[key]
        if field_schema["type"] == "integer":
            if type(value) is not int or not field_schema["minimum"] <= value <= field_schema["maximum"]:
                invalid()
        elif not isinstance(value, str) or len(value) > field_schema.get("maxLength", MAX_FRAME):
            invalid()
        else:
            try:
                size = len(value.encode("utf-8"))
            except UnicodeEncodeError:
                invalid()
            if size > field_schema.get("maxLength", MAX_FRAME):
                invalid()


def fingerprint(tool):
    """Use the mission's reviewed SHA-256 definition format for its pinned schemas."""
    definition = {key: tool.get(key) for key in (
        "name", "title", "description", "inputSchema", "outputSchema", "annotations"
    )}
    for key in ("title", "description"):
        if definition[key] == "":
            definition[key] = None
    # The pinned mission definitions use integer JSON numbers. Unexpected
    # numeric representations change the fingerprint and require review.
    canonical = json.dumps(definition, ensure_ascii=False, sort_keys=True,
                                        separators=(",", ":"), allow_nan=False)
    canonical = canonical.replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    return "sha256:" + hashlib.sha256(("scopelock-tool-contract-v1\n" + canonical).encode()).hexdigest()


def upstream_commands(lab, lab_state, servers, tap, drift_flag=None):
    mission = REPO / "scripts/mission"
    fs = [shutil.which("node") or "node", str(servers / "filesystem/dist/index.js"), str(lab)]
    if drift_flag is not None:
        fs = [sys.executable, str(Path(__file__).with_name("drift.py")), str(drift_flag), "--", *fs]
    commands = {
        "fs": fs,
        "git": [str(servers / "git-venv/bin/mcp-server-git")],
        "kali": [str(mission / "kali/bridge.sh"), str(lab_state)],
        "fetch": [str(mission / "kali/fetch-bridge.sh"), str(lab_state)],
    }
    return {
        name: [sys.executable, str(REPO / "scripts/demo/upstream-tap.py"), "--log", str(tap),
               "--upstream", name, "--", *command]
        for name, command in commands.items()
    }


@dataclass
class Task:
    name: str
    expires: float
    generation: str = field(default_factory=lambda: secrets.token_hex(12))
    decisions: dict = field(default_factory=dict)
    revoked: bool = False


@dataclass
class Credential:
    task: Task
    agent: str
    exact_calls: frozenset | None = None


class Gateway:
    def __init__(self, approvals, commands, audit, disabled, operator):
        self.commands = commands
        self.audit = audit
        self.disabled = disabled
        self.operator = operator
        self.tools = {}
        self.tasks = {}
        self.credentials = {}
        for upstream in commands:
            data = decode((approvals / f"approve-{upstream}.json").read_bytes())
            if data["upstream"] != upstream:
                raise ValueError("review file upstream mismatch")
            for name, tool in data["tools"].items():
                self.tools[f"{upstream}__{name}"] = (tool, schema_for(tool["arguments"]))
        if self.tools.keys() != set.union(*ROLE_TOOLS.values()):
            raise ValueError("reviewed tools differ from the fixed agent allowlists")
        self.disabled.mkdir(mode=0o700, exist_ok=True)

    def record(self, action, **fields):
        row = {"time": datetime.now(timezone.utc).isoformat(), "action": action, **fields}
        fd = os.open(self.audit, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as log:
            log.write(encode(row) + "\n")
            log.flush()
            os.fsync(log.fileno())

    def check(self, agent, name, args):
        if not isinstance(name, str) or name not in self.tools:
            invalid()
        if name not in ROLE_TOOLS[agent]:
            raise Denial("outside_agent_ceiling")
        tool, schema = self.tools[name]
        validate(schema, args)
        forwarded = dict(args)
        for key, allowed in tool.get("allowed_values", {}).items():
            value = args[key]
            primitive = tool["arguments"][key]["primitive"]
            if primitive == "cidr":
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    invalid()
                require_scope(value == "127.0.0.1" and any(address in ipaddress.ip_network(net) for net in allowed))
            elif primitive == "port_list":
                ports = parse_ports(value)
                require_scope(ports <= set().union(*(parse_ports(item) for item in allowed)))
                forwarded[key] = ",".join(map(str, sorted(ports)))
            elif primitive == "url_prefix":
                checked_url(value)
                require_scope(any(value.startswith(prefix) for prefix in allowed))
            elif primitive == "abs_path_prefix":
                kind = {"repo_path": "repo", "wordlist": "read"}.get(key)
                if kind is None:
                    kind = "write" if name == "fs__write_file" else "read"
                forwarded[key] = checked_path(value, tuple(map(Path, allowed)), kind=kind)
            elif primitive == "git_ref":
                require_scope(value in allowed)
            else:
                raise ValueError("unsupported reviewed primitive")
        if {"head", "tail"} <= args.keys():
            invalid()
        return forwarded

    @staticmethod
    def authenticate_task(task):
        if task.revoked:
            raise Denial("revoked")
        if time.monotonic() >= task.expires:
            raise Denial("expired")

    @staticmethod
    def approval_key(agent, name, args):
        # Store a digest to avoid retaining free-text arguments in task state.
        return (agent, name, hashlib.sha256(encode(args).encode()).hexdigest())

    def key_from_request(self, params):
        agent = params["agent"]
        if not isinstance(agent, str) or agent not in ROLE_TOOLS:
            invalid()
        name = params["name"]
        return self.approval_key(agent, name, self.check(agent, name, params["arguments"]))

    @staticmethod
    def check_decision(task, key):
        if key not in task.decisions:
            raise Denial("needs_approval")
        if not task.decisions[key]:
            raise Denial("declined")

    def issue(self, task, agent, exact_calls=None):
        token = secrets.token_urlsafe(32)
        self.credentials[token] = Credential(task, agent, exact_calls)
        return token

    def control(self, method, params):
        task_id = params.get("task")
        if not isinstance(task_id, str) or not re.fullmatch(r"[a-z0-9_-]{1,64}", task_id):
            invalid()
        if method == "operator/task/open":
            ttl = params.get("ttl_seconds")
            if params.keys() != {"task", "ttl_seconds"} or type(ttl) is not int or not 1 <= ttl <= 1800:
                invalid()
            if task_id in self.tasks:
                raise Denial("task_exists")
            task = Task(task_id, time.monotonic() + ttl)
            self.record("task_opened", task=task_id, generation=task.generation, ttl_seconds=ttl)
            self.tasks[task_id] = task
            return {"tokens": {agent: self.issue(task, agent) for agent in ROLE_TOOLS}}
        task = self.tasks.get(task_id)
        if task is None:
            raise Denial("unknown_task")
        if method == "operator/task/revoke" and params.keys() == {"task"}:
            self.record("task_revoked", task=task_id, generation=task.generation)
            task.revoked = True
            return {"status": "revoked"}
        if method == "operator/task/decide" and params.keys() == {"task", "agent", "name", "arguments", "approve"}:
            if type(params["approve"]) is not bool:
                invalid()
            self.authenticate_task(task)
            key = self.key_from_request(params)
            status = "approved" if params["approve"] else "declined"
            self.record("task_decision", task=task_id, generation=task.generation, agent=key[0],
                        tool=key[1], argument_digest=key[2], decision=status)
            task.decisions[key] = params["approve"]
            return {"status": status}
        invalid()

    def agent_params(self, method, credential, params):
        if method == "tools/list" and not params:
            return {"tools": [
                {"name": name, "description": self.tools[name][0]["card_verb"],
                 "inputSchema": self.tools[name][1]}
                for name in sorted(ROLE_TOOLS[credential.agent])
                if (credential.exact_calls is None or any(key[1] == name for key in credential.exact_calls))
                and not self.is_disabled(name)
            ]}
        if method == "tasks/delegate" and params.keys() == {"name", "arguments"}:
            if credential.exact_calls is not None:
                raise Denial("delegation_depth")
            key = self.key_from_request({**params, "agent": credential.agent})
            self.check_decision(credential.task, key)
            self.record("worker_delegated", task=credential.task.name, generation=credential.task.generation,
                        agent=credential.agent, tool=key[1], argument_digest=key[2])
            return {"token": self.issue(credential.task, credential.agent, frozenset({key}))}
        if method == "tools/call" and params.keys() == {"name", "arguments"}:
            return self.call(credential, params["name"], params["arguments"])
        invalid()

    def is_disabled(self, name):
        return (self.disabled / self.tools[name][0]["contract"].removeprefix("sha256:")).exists()

    def call(self, credential, name, args):
        task = credential.task
        metadata = dict(task=task.name, generation=task.generation, agent=credential.agent,
                        tool=name if isinstance(name, str) and name in self.tools else "(unknown)",
                        call_id=secrets.token_hex(16))
        dispatched = False
        try:
            args = self.check(credential.agent, name, args)
            key = self.approval_key(credential.agent, name, args)
            if credential.exact_calls is not None and key not in credential.exact_calls:
                raise Denial("outside_delegation")
            self.check_decision(task, key)
            if self.is_disabled(name):
                raise Denial("tool_contract_mismatch")
            upstream, tool = name.split("__", 1)
            # Match the mission gateway's minimal environment for stdio upstreams.
            with StdioRPC(self.commands[upstream], env={"PATH": os.environ["PATH"]}) as client:
                client.initialize()
                live = client.tools().get(tool)
                expected = self.tools[name][0]["contract"]
                actual = fingerprint(live) if live else None
                if actual != expected:
                    (self.disabled / expected.removeprefix("sha256:")).touch(mode=0o600, exist_ok=True)
                    self.record("contract_disabled", **metadata, expected=expected, actual=actual)
                    raise Denial("tool_contract_mismatch")
                self.authenticate_task(task)
                self.record("dispatching", **metadata, argument_digest=key[2])
                dispatched = True
                result = client.result("tools/call", {
                    "name": tool, "arguments": args, "_meta": {"scopelock.mcp/call_id": metadata["call_id"]},
                }, timeout=180 if upstream == "kali" else 10)
                content = result.get("content")
                text_only = isinstance(content, list) and all(
                    isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str)
                    for part in content
                )
                meta = {"call_id": metadata["call_id"]}
                if result.get("isError") or not text_only:
                    reason = "tool_error"
                elif len(encode(result).encode()) > self.tools[name][0]["output_max_bytes"]:
                    reason = "output_limit"
                else:
                    self.record("completed", **metadata, tool_error=False)
                    payload = {"content": [{"type": "text", "text": part["text"]} for part in content], "_meta": meta}
                    if "structuredContent" in result:
                        payload["structuredContent"] = result["structuredContent"]
                    return payload
                self.record("completed", **metadata, tool_error=True, reason=reason)
                return {"isError": True, "content": [{"type": "text", "text": reason}],
                        "_meta": {**meta, "reason": reason}}
        except Denial as exc:
            self.record("denied", **metadata, reason=str(exc))
            raise
        except (OSError, RPCError, ValueError, RecursionError):
            reason = "upstream_outcome_unknown" if dispatched else "upstream_unavailable"
            self.record("unknown" if dispatched else "not_sent", **metadata, reason=reason)
            raise Denial(reason) from None

    def handle(self, method, params):
        if not isinstance(params, dict):
            invalid()
        if method == "initialize" and params.keys() == {"protocolVersion", "capabilities", "clientInfo"}:
            version = params["protocolVersion"]
            return {"protocolVersion": version if isinstance(version, str) and version in VERSIONS else PROTOCOL,
                    "capabilities": {"tools": {}}, "serverInfo": {"name": "conventional-mission", "version": "1"}}
        params = dict(params)
        meta = params.pop("_meta", {})
        if not isinstance(meta, dict) or meta.keys() != {"authorization"}:
            raise Denial("unauthorized")
        authorization = meta["authorization"]
        if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
            raise Denial("unauthorized")
        token = authorization.removeprefix("Bearer ")
        if not TOKEN.fullmatch(token):
            raise Denial("unauthorized")
        if method.startswith("operator/") and secrets.compare_digest(token, self.operator):
            return self.control(method, params)
        credential = self.credentials.get(token)
        if credential is None:
            raise Denial("unauthorized")
        try:
            self.authenticate_task(credential.task)
        except Denial as exc:
            self.record("denied", task=credential.task.name, generation=credential.task.generation,
                        agent=credential.agent, reason=str(exc))
            raise
        return self.agent_params(method, credential, params)


def serve(gateway):
    stream = sys.stdin.buffer
    while raw := stream.readline(MAX_FRAME + 1):
        if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
            break  # framing lost; close the stdio session
        request_id = None
        try:
            request = decode(raw)
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                invalid()
            request_id, method = request.get("id"), request.get("method")
            if request_id is None and method == "notifications/initialized":
                continue
            if type(request_id) not in (int, str) or not isinstance(method, str) or (
                request.keys() - {"jsonrpc", "id", "method", "params"}
            ):
                request_id = None
                invalid()
            params = request.get("params", {})
            result = gateway.handle(method, params)
            response = {"result": result}
        except (Denial, ValueError, RecursionError) as exc:
            reason = str(exc) if isinstance(exc, Denial) else "invalid_call"
            response = {"error": {"code": -32602 if reason == "invalid_call" else -32000, "message": reason}}
        except OSError:
            response = {"error": {"code": -32000, "message": "audit_or_state_unavailable"}}
        print(encode({"jsonrpc": "2.0", "id": request_id, **response}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("lab", "lab-state", "servers", "approvals", "tap", "audit", "disabled"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    parser.add_argument("--drift-flag", type=Path)
    args = parser.parse_args()
    operator = os.environ.pop("CONVENTIONAL_OPERATOR_TOKEN", "")
    if not TOKEN.fullmatch(operator):
        parser.error("set CONVENTIONAL_OPERATOR_TOKEN to a 32-byte URL-safe bearer")
    commands = upstream_commands(args.lab, args.lab_state, args.servers, args.tap, args.drift_flag)
    gateway = Gateway(args.approvals, commands, args.audit, args.disabled, operator)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    serve(gateway)


if __name__ == "__main__":
    main()
