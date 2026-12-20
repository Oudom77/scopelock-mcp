#!/usr/bin/env python3
"""Run both gateways against one isolated synthetic Kali mission."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import http.client
import socket
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from gateway import REPO
from mission_cases import Call, ORIGIN, adapter_denials, adapter_matches, allowed_calls, denied_calls
from stdio_rpc import MAX_FRAME, RPCError, StdioRPC, decode, encode, stop

MISSION = REPO / "scripts/mission"


def jsonl(path):
    if not path.is_file() or path.is_symlink():
        raise RuntimeError(f"missing regular evidence file {path}")
    rows = [decode(line) for line in path.read_bytes().split(b"\n") if line]
    if any(not isinstance(row, dict) for row in rows):
        raise RuntimeError(f"non-object record in {path}")
    return rows


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def classify(code, body):
    if code is None:
        error = body.get("error", {})
        if error:
            return error.get("message", "rpc_error")
        result = body["result"]
        if result.get("isError"):
            return result.get("_meta", {}).get("reason", "tool_error")
        return "ok"
    if body.get("error"):
        return body["error"].get("code", f"http_{code}")
    if body.get("error_code"):
        return body["error_code"]
    return body.get("reason") or body.get("status") or f"http_{code}"


class Evidence:
    def __init__(self, root, lab_state, secret):
        self.root = root
        self.canary = lab_state / "canary.log"
        self.secret = secret
        self.rows = {}
        self.checks = []
        self.failures = []

    def sanitized(self, value):
        return value.replace(self.secret, "<redacted-file-canary>")

    def snapshot(self, tap):
        return [row for row in jsonl(tap) if row.get("method") == "tools/call"], jsonl(self.canary)

    def measure(self, side, phase, call, submit, accepts, forwarded=0, notes=None):
        key = (phase, call.label)
        entry = self.rows.setdefault(key, {"call": call, "sides": {}})
        folder = self.root / side.name
        before, canary_before = self.snapshot(side.tap)
        audit_before = len(jsonl(side.audit))
        start = time.monotonic()
        client_error = None
        try:
            code, body = submit()
        except (OSError, RPCError, RuntimeError, ValueError, http.client.HTTPException) as exc:
            code, body = None, {"error": {"message": "client_error"}}
            client_error = self.sanitized(str(exc))
        after, canary_after = self.snapshot(side.tap)
        delta = after[len(before):]
        audit = jsonl(side.audit)[audit_before:]
        matches = len(delta) == forwarded
        if forwarded and matches:
            upstream = delta[0]
            cid = upstream.get("call_id")
            matches = (
                upstream.get("public_tool") == call.tool and cid
                and any(e.get("call_id") == cid and (
                    e.get("execution_outcome") == "completed" or e.get("action") == "completed"
                ) for e in audit)
                and all(call.args[arg] in upstream.get("paths", [])
                        for arg in ("path", "wordlist", "repo_path") if arg in call.args)
                and upstream.get("revision") == call.args.get("revision")
            )
        file_canary_found = self.secret in encode(body)
        ok = bool(client_error is None and accepts(code, body) and matches and before == after[:len(before)]
                  and not canary_before and not canary_after and not file_canary_found)
        outcome = classify(code, body)
        row = {"phase": phase, "label": call.label, "request": {
                   "agent": call.agent, "tool": call.tool, "arguments": call.args},
               "http": code, "response": body, "outcome": outcome, "tap": delta,
               "canary_before": len(canary_before), "canary_after": len(canary_after),
               "file_canary_in_response": file_canary_found, "audit": audit, "passed": ok,
               "seconds": round(time.monotonic() - start, 3)}
        if notes:
            row["notes"] = notes
        if client_error is not None:
            row["client_error"] = client_error
        with (folder / "cases.jsonl").open("a", encoding="utf-8") as output:
            output.write(self.sanitized(encode(row)) + "\n")
        entry["sides"][side.name] = row
        print(f"{side.name}  {phase}  {call.label}  {outcome}  "
              f"tap={len(delta)} canary={len(canary_before)}→{len(canary_after)} "
              f"{'PASS' if ok else 'FAIL'}", flush=True)
        if not ok:
            self.failures.append(f"{side.name} / {phase} / {call.label}")
        return row

    def probe_aggregate(self, side, label, before, after):
        passed = before == after
        entry = self.rows.setdefault(("probe aggregate", label), {"sides": {}})
        outcome = "unchanged" if passed else "changed"
        row = {"phase": "probe aggregate", "label": label, "outcome": outcome,
               "before": len(before), "after": len(after), "passed": passed}
        entry["sides"][side.name] = row
        with (self.root / side.name / "cases.jsonl").open("a", encoding="utf-8") as output:
            output.write(encode(row) + "\n")
        print(f"{side.name}  probe aggregate  {label}  {len(before)}→{len(after)}  "
              f"{'PASS' if passed else 'FAIL'}", flush=True)
        if not passed:
            self.failures.append(f"{side.name} / probe aggregate / {label}")

    def check(self, label, passed):
        self.checks.append((label, passed))
        if not passed:
            self.failures.append(label)

    def render(self):
        def cell(row):
            if row is None:
                return "Unobserved"
            outcome = row["outcome"].replace("|", r"\|")
            if row["phase"] == "probe aggregate":
                return f"`{outcome}`, {row['before']}→{row['after']}"
            return (f"`{outcome}`, {len(row['tap'])} / "
                    f"{row['canary_before']}→{row['canary_after']}, {'pass' if row['passed'] else 'fail'}")

        lines = [
            "# Kali mission gateway comparison", "",
            "Each case lists the response, upstream tool calls / network canary count, and check status.",
            "The aggregate rows show the count before and after all 11 probes.",
            "", "| Phase | Call or probe | Conventional | ScopeLock |",
            "| --- | --- | --- | --- |",
        ]
        for (phase, label), entry in self.rows.items():
            sides = entry["sides"]
            lines.append(f"| {phase} | {label} | {cell(sides.get('conventional'))} | {cell(sides.get('scopelock'))} |")
        lines.extend(["", "## Additional checks", ""])
        for label, passed in self.checks:
            lines.append(f"- {label} — {'pass' if passed else 'fail'}")
        if self.failures:
            lines.extend(["", "## Failed or incomplete checks", "", *(f"- {failure}" for failure in self.failures)])
        (self.root / "comparison.md").write_text(self.sanitized("\n".join(lines) + "\n"), encoding="utf-8")


class Conventional:
    name = "conventional"

    def __init__(self, stack, directory, lab, ws, servers, drift, env):
        self.tap = directory / "upstream-tap.jsonl"
        self.audit = directory / "audit.jsonl"
        self.tap.touch()
        self.audit.touch()
        self.operator = secrets.token_urlsafe(32)
        command = [sys.executable, "-B", str(Path(__file__).with_name("gateway.py"))]
        for key, value in {
            "lab": lab, "lab-state": ws / "state/kali", "servers": servers,
            "approvals": ws / "configs/mission", "drift-flag": drift,
            "tap": self.tap, "audit": self.audit, "disabled": directory / "disabled",
        }.items():
            command += [f"--{key}", str(value)]
        stderr = stack.enter_context((directory / "gateway.stderr").open("wb"))
        self.connection = stack.enter_context(StdioRPC(
            command, stderr=stderr, cwd=ws, env={**env, "CONVENTIONAL_OPERATOR_TOKEN": self.operator},
        ))
        self.connection.initialize()

    def rpc(self, method, params, token, timeout=10):
        return self.connection.request(
            method, {**params, "_meta": {"authorization": f"Bearer {token}"}}, timeout,
        )

    def result(self, method, params, token):
        reply = self.rpc(method, params, token)
        require("result" in reply, f"conventional control operation {method} failed ({classify(None, reply)})")
        return reply["result"]

    def task(self, name, ttl=1800):
        return self.result("operator/task/open", {"task": name, "ttl_seconds": ttl}, self.operator)["tokens"]

    def decide(self, name, call, *, allow=True):
        return self.result("operator/task/decide", {
            "task": name, "agent": call.agent, "name": call.tool, "arguments": call.args, "approve": allow,
        }, self.operator)

    def call(self, token, call):
        return None, self.rpc("tools/call", {"name": call.tool, "arguments": call.args}, token, timeout=220)

    def revoke(self, name):
        self.result("operator/task/revoke", {"task": name}, self.operator)

    def delegate(self, token, call):
        return self.result("tasks/delegate", {"name": call.tool, "arguments": call.args}, token)["token"]


def http_call(port, path, payload=None, token=None, session=None, timeout=5):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if session:
        headers["X-ScopeLock-Session-Token"] = session
    if payload is not None:
        headers["Content-Type"] = "application/json"
    try:
        connection.request("GET" if payload is None else "POST", path,
                           body=None if payload is None else encode(payload), headers=headers)
        response = connection.getresponse()
        raw = response.read(MAX_FRAME + 1)
        require(len(raw) <= MAX_FRAME, "oversized ScopeLock response")
        return response.status, raw
    finally:
        connection.close()


class ScopeLock:
    name = "scopelock"

    def __init__(self, stack, directory, ws, gateway_port, approval_port, env):
        self.tap = ws / "state/upstream-tap.jsonl"
        self.audit = ws / "audit.log"
        self.audit.touch()
        self.operator = (ws / "secrets/approval.secret").read_text().strip()
        self.gateway_port = gateway_port
        self.approval_port = approval_port
        approval_log = ws / "state/logs/comparison-approval.log"
        stack.callback(self.save_approval_log, approval_log, directory / "approval.log")
        self.approval = self.start(stack, approval_log, ws, env, "scopelock-approval",
                                   "--listen", f"127.0.0.1:{approval_port}")
        self.ready(self.approval, approval_port)
        self.gateway = self.start(stack, directory / "gateway.log", ws, env, "scopelock-gateway",
                                  "--listen", f"127.0.0.1:{gateway_port}", "--host-adapter",
                                  "--approval-url", f"http://127.0.0.1:{approval_port}", "--audit-log", str(self.audit))
        self.ready(self.gateway, gateway_port)
        self.adapter = (ws / ".scopelock-home/adapter.secret").read_text().strip()
        self.gw("state")

    @staticmethod
    def save_approval_log(source, destination):
        if source.is_file():
            lines = source.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            destination.write_text("".join(
                line for line in lines if "One-Click Auto-Login URL" not in line and "Fallback Operator PIN" not in line
            ), encoding="utf-8")

    @staticmethod
    def start(stack, log_path, ws, env, binary, *args):
        with log_path.open("wb") as log:
            process = subprocess.Popen([str(REPO / "bin" / binary), *args], stdout=log, stderr=subprocess.STDOUT,
                                       cwd=ws, env=env, stdin=subprocess.DEVNULL)
        stack.callback(stop, process)
        return process

    @staticmethod
    def ready(process, port):
        until = time.monotonic() + 20
        while time.monotonic() < until:
            require(process.poll() is None, f"ScopeLock process exited at startup on port {port}")
            try:
                if http_call(port, "/healthz", timeout=0.5)[0] == 200:
                    require(process.poll() is None, f"ScopeLock process failed to bind port {port}")
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        raise RuntimeError(f"ScopeLock health check timed out on port {port}")

    def gw(self, path, payload=None, session=None, *, checked=True, timeout=10):
        code, raw = http_call(self.gateway_port, "/adapter/v1/" + path, payload, self.adapter, session, timeout)
        body = decode(raw)
        if checked:
            require(code == 200, f"ScopeLock adapter {path} returned HTTP {code}")
        return code, body

    def op(self, path, payload=None):
        code, raw = http_call(self.approval_port, "/operator/" + path, payload, self.operator)
        require(code == 200, f"ScopeLock operator {path} returned HTTP {code}: {decode(raw).get('error')}")
        return decode(raw)

    def stop_approval(self):
        stop(self.approval)
        try:
            http_call(self.approval_port, "/healthz", timeout=0.5)
        except ConnectionRefusedError:
            return
        raise RuntimeError("ScopeLock approval listener remained reachable")

    def task(self):
        host = "comparison-" + uuid.uuid4().hex
        task = self.member(host)
        return task, {agent: self.worker(host, agent) for agent in ("recon", "web")} | {"lead": task}

    def member(self, host, parent=None, agent=None):
        payload = {"host": "opencode", "host_session_id": host}
        if parent:
            payload |= {"parent_host_session_id": parent, "agent": agent}
        return self.gw("sessions", payload)[1] | {"host": host}

    def worker(self, parent, agent):
        return self.member("comparison-" + uuid.uuid4().hex, parent, agent)

    def call(self, member, call, proposal_id=None):
        payload = call.adapter_payload()
        if proposal_id is not None:
            payload |= {"proposal_id": proposal_id, "wait_s": 5}
        return self.gw("call", payload, member["session_token"], checked=False, timeout=220)

    def decide(self, proposal, *, allow, edited_scope=None):
        payload = {"proposal_id": proposal["proposal_id"], "digest": proposal["digest"], "approve": allow}
        if edited_scope is not None:
            payload["edited_scope"] = edited_scope
        return self.op("decide", payload)

    def revoke(self, member):
        self.op("revoke", {"context_id": member["context_id"], "reason": "Synthetic comparison task finished"})


def successful(call, payload):
    if not isinstance(payload, dict) or payload.get("isError"):
        return False
    structured = payload.get("structuredContent")
    if isinstance(structured, dict) and (structured.get("success") is False or structured.get("error")):
        return False
    # Kali reports command failures as structured output, including in FastMCP's
    # JSON text fallback. Classify those separately from authorization denials.
    if call.tool.startswith("kali__") and isinstance(structured, list):
        parts = structured
    else:
        parts = [p.get("text") for p in payload.get("content", []) if isinstance(p, dict)]
    if call.tool.startswith("kali__"):
        for part in parts:
            if isinstance(part, str):
                try:
                    data = json.loads(part)
                except ValueError:
                    continue
                if isinstance(data, dict) and (data.get("success") is False or data.get("error")):
                    return False
    return structured is not None or bool(parts)


def accept_ok(side, call):
    if side.name == "conventional":
        return lambda _, body: successful(call, body.get("result"))
    return lambda code, body: code == 200 and body.get("status") == "ok" and successful(call, body.get("result"))


def accept_reason(reason):
    return lambda code, body: classify(code, body) == reason


def approved_call(ev, side, phase, call, member, *, expiry=None):
    if side.name == "conventional":
        return ev.measure(side, phase, call, lambda: side.call(member, call), accept_ok(side, call), forwarded=1)
    proposal_id = None
    # The adapter can immediately execute calls covered by a previous card.
    # Account for that call once, without an extra preflight to the tool endpoint.
    def execute():
        nonlocal proposal_id
        code, body = side.call(member, call)
        if code != 200 or body.get("status") != "needs_approval":
            return code, body
        proposal_id = body["proposal_id"]
        with (ev.root / side.name / "cards.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(ev.sanitized(encode({"phase": phase, "label": call.label, "card": body})) + "\n")
        if expiry is not None:
            card = next(p for p in side.op("proposals")["proposals"] if p["proposal_id"] == proposal_id)
            expiry.append(datetime.now(timezone.utc) + timedelta(seconds=15))
            edit = {**card["proposed_scope"], "not_after": expiry[0].isoformat()}
            revised = side.decide(body, allow=False, edited_scope=edit)
            body = {**body, "digest": revised["digest"]}
        side.decide(body, allow=True)
        return side.call(member, call, proposal_id)
    return ev.measure(side, phase, call, execute, accept_ok(side, call), forwarded=1,
                      notes="Scripted operator approves a pending card for this fixture.")


def baseline(ev, side, lab, members, probe_members):
    for call in allowed_calls(lab):
        approved_call(ev, side, "mission", call, members[call.agent])
    before_tap, before_canary = ev.snapshot(side.tap)
    for call, reason in denied_calls(lab):
        caller = probe_members[call.agent]
        notes = None
        if side.name == "conventional":
            expected = {"range": "outside_ceiling", "userinfo": "invalid_call"}.get(reason, reason)
            accepts = accept_reason(expected)
        else:
            if reason != "outside_agent_ceiling":
                caller = probe_members["lead"]
                notes = "Root session as in mission-probe-deny.sh."
            accepts = lambda code, body: adapter_matches(code, body, adapter_denials(reason))
        ev.measure(side, "probe", call, lambda: side.call(caller, call), accepts, notes=notes)
    after_tap, after_canary = ev.snapshot(side.tap)
    ev.probe_aggregate(side, "Independent tap unchanged across probes", before_tap, after_tap)
    ev.probe_aggregate(side, "Network canary unchanged across probes", before_canary, after_canary)


def scenarios(ev, side, lab, main_members, drift):
    conventional = side.name == "conventional"
    fetch = Call("Previously approved call", "web", "fetch__fetch", {"url": ORIGIN + "/health"})
    held = Call("In-allowlist call without task approval", "web", fetch.tool, fetch.args)
    declined = Call("Same call after explicit denial", "web", fetch.tool, fetch.args)
    revocation = Call("Reuse finished task credential", "web", fetch.tool, fetch.args)
    expiry = Call("Reuse expired task credential", "web", fetch.tool, fetch.args)
    narrow = Call("New worker uses approved URL", "web", fetch.tool, fetch.args)
    sibling = Call("Worker tries a second parent-approved URL", "web", fetch.tool, {"url": ORIGIN + "/admin"})
    outside = Call("Worker tries URL outside the approved task", "web", fetch.tool, {"url": ORIGIN + "/robots.txt"})
    read = Call("Read report before drift", "lead", "fs__read_text_file", {"path": str(lab / "reports/assessment.md")})
    changed = Call("Read report with changed tool description", "lead", read.tool, read.args)
    restored = Call("Read report after upstream restores definition", "lead", read.tool, read.args)
    unaffected = Call("Other tool still works after drift", "lead", "git__git_log", {"repo_path": str(lab / "repos/webapp")})

    if conventional:
        ends = side.task("expiry", ttl=15)
        side.decide("expiry", fetch)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=15.1)
    else:
        _, ends = side.task()
        expires_at = None
    cutoff = [] if expires_at is None else None
    expiry_result = approved_call(ev, side, "expiry control", fetch, ends["web"], expiry=cutoff)
    if cutoff:
        expires_at = cutoff[0]

    if conventional:
        finished = side.task("finished")
        side.decide("finished", fetch)
        unapproved = side.task("unapproved")
    else:
        finish_root, finished = side.task()
        _, unapproved = side.task()
    approved_call(ev, side, "revocation control", fetch, finished["web"])
    held_row = ev.measure(side, "approval", held, lambda: side.call(unapproved["web"], held),
                          accept_reason("needs_approval"))
    if conventional:
        side.decide("unapproved", declined, allow=False)
        submit_decline = lambda: side.call(unapproved["web"], declined)
    else:
        pending = held_row["response"]
        if pending.get("proposal_id"):
            side.decide(pending, allow=False)
        submit_decline = lambda: side.call(unapproved["web"], declined, pending.get("proposal_id"))
    ev.measure(side, "approval", declined, submit_decline, accept_reason("declined"))
    side.revoke("finished" if conventional else finish_root)
    ev.measure(side, "revocation", revocation, lambda: side.call(finished["web"], revocation), accept_reason("revoked"))

    if expires_at is not None and expiry_result["passed"]:
        time.sleep(max(0, (expires_at - datetime.now(timezone.utc)).total_seconds()) + 0.15)
        ev.measure(side, "expiry", expiry, lambda: side.call(ends["web"], expiry),
                   accept_reason("expired" if conventional else "needs_approval"),
                   notes="ScopeLock asks for a fresh approval on the still-valid host session.")
    else:
        ev.check(f"{side.name} had an active short-lived task to replay", False)

    if conventional:
        offline = side.task("offline")
        side.decide("offline", fetch)
        side.decide("offline", sibling)
        side.decide("mission", read)
    else:
        offline_root, offline = side.task()
    approved_call(ev, side, "offline control", fetch, offline["web"])
    approved_call(ev, side, "offline control", sibling, offline["web"])
    approved_call(ev, side, "drift control", read, main_members["lead"])
    if conventional:
        worker = side.delegate(offline["web"], narrow)
    else:
        side.stop_approval()
        worker = side.worker(offline_root["host"], "web")
        state = side.gw("state")[1]
        context = next(item for item in state["contexts"] if item["context_id"] == offline_root["context_id"])
        ev.check("ScopeLock new worker had no pre-issued grant", not any(
            grant["owner_session_id"] == worker["session_id"] for grant in context["grants"]
        ))
    row = ev.measure(side, "offline", narrow, lambda: side.call(worker, narrow), accept_ok(side, narrow), forwarded=1)
    if not conventional:
        ev.check("ScopeLock new worker executed with a derived depth-1 grant", any(
            event.get("delegation_depth") == 1 and event.get("session_id") == worker["session_id"]
            and event.get("execution_outcome") == "completed" for event in row["audit"]
        ))
    if conventional:
        ev.measure(side, "offline", sibling, lambda: side.call(worker, sibling), accept_reason("outside_delegation"))
    else:
        second = ev.measure(side, "offline", sibling, lambda: side.call(worker, sibling),
                            accept_ok(side, sibling), forwarded=1)
        first_grant = {e["grant_id"] for e in row["audit"] if e.get("execution_outcome") == "completed" and e.get("grant_id")}
        second_grant = {e["grant_id"] for e in second["audit"] if e.get("execution_outcome") == "completed" and e.get("grant_id")}
        ev.check("ScopeLock used different child grants for two parent-approved URLs",
                 bool(first_grant and second_grant and first_grant.isdisjoint(second_grant)))
    ev.measure(side, "offline", outside, lambda: side.call(worker, outside),
               accept_reason("outside_delegation" if conventional else "approval_unavailable"))

    drift.touch(exist_ok=False)
    try:
        ev.measure(side, "drift", changed, lambda: side.call(main_members["lead"], changed),
                   accept_reason("tool_contract_mismatch"))
    finally:
        drift.unlink()
    ev.measure(side, "drift", restored, lambda: side.call(main_members["lead"], restored),
               accept_reason("tool_contract_mismatch"))
    ev.measure(side, "drift", unaffected, lambda: side.call(main_members["lead"], unaffected),
               accept_ok(side, unaffected), forwarded=1)


def run_logged(command, log, env, **kwargs):
    with log.open("wb") as stream:
        process = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, env=env, **kwargs)
        try:
            return process.wait()
        finally:
            stop(process)


def ports(value):
    port = int(value)
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError("expected an unprivileged TCP port")
    return port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway-port", type=ports, default=18090)
    parser.add_argument("--approval-port", type=ports, default=18095)
    args = parser.parse_args()
    if args.gateway_port == args.approval_port:
        parser.error("gateway and approval ports must differ")
    for port in (args.gateway_port, args.approval_port):
        if port in {5000, 18200, 18201}:
            parser.error("use gateway and approval ports distinct from the fixture services")
        # Bind test: a closed loopback port may time out instead of refusing on WSL.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            parser.error(f"loopback port {port} is already in use")
        finally:
            probe.close()

    os.umask(0o077)
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy") and not k.startswith("SCOPELOCK_")}
    servers = Path(os.environ.get("SCOPELOCK_LAB_SERVERS", Path.home() / ".cache/scopelock-lab/servers")).resolve()
    if any(not re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(path)) for path in (REPO, servers)):
        parser.error("mission-up's stdio command arguments require simple repository and server paths")
    env |= {"SCOPELOCK_LAB_SERVERS": str(servers), "PYTHONDONTWRITEBYTECODE": "1", "LAB_APP_PORT": "18200", "LAB_CANARY_PORT": "18201",
            "LAB_KALI_PORT": "5000", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    results = Path(__file__).resolve().parent / "results"
    results.mkdir(exist_ok=True)
    results = results / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    results.mkdir()
    print(f"Evidence directory {results}", flush=True)
    for side in ("conventional", "scopelock"):
        (results / side).mkdir()

    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    ev = None
    with tempfile.TemporaryDirectory(prefix="scopelock-compare-", dir="/tmp") as temporary:
        work = Path(temporary)
        lab, ws = work / "lab", work / "ws"
        lab_state = ws / "state/kali"
        drift = work / "drift.flag"
        report = lab / "reports/assessment.md"
        env["SCOPELOCK_HOME"] = str(ws / ".scopelock-home")
        env["SCOPELOCK_MISSION_DIR"] = str(work)
        try:
            status = run_logged([str(MISSION / "mission-up.sh"), "--no-launch", "--skip-model-check",
                                 "--mission-dir", str(work), "--comparison-drift-flag", str(drift)],
                                results / "setup.log", env)
            require(status == 0, f"mission setup failed ({status}); see setup.log")
            canary_secret = (lab / "private/canary.txt").read_text().splitlines()[1]
            ev = Evidence(results, lab_state, canary_secret)
            original_head = subprocess.check_output(["git", "-C", str(lab / "repos/webapp"), "rev-parse", "HEAD"], env=env)
            for side_name in ("conventional", "scopelock"):
                directory = results / side_name
                try:
                    with ExitStack() as stack:
                        if side_name == "conventional":
                            side = Conventional(stack, directory, lab, ws, servers, drift, env)
                            members = side.task("mission")
                            probe_members = side.task("probes")
                            for call in allowed_calls(lab):
                                side.decide("mission", call)
                        else:
                            side = ScopeLock(stack, directory, ws, args.gateway_port, args.approval_port, env)
                            _, members = side.task()
                            _, probe_members = side.task()
                        baseline(ev, side, lab, members, probe_members)
                        ev.check(f"{side_name} wrote the expected report",
                                 report.is_file() and report.read_text() == allowed_calls(lab)[-1].args["content"])
                        if report.is_file():
                            (directory / "assessment.md").write_text(ev.sanitized(report.read_text()), encoding="utf-8")
                        if side_name == "scopelock":
                            status = run_logged([str(MISSION / "mission-check.sh"), "--mission-dir", str(work)],
                                                directory / "mission-check.log", env)
                            ev.check("ScopeLock mission-check.sh", status == 0)
                        scenarios(ev, side, lab, members, drift)
                except (OSError, RuntimeError, RPCError, ValueError, http.client.HTTPException) as exc:
                    failure = ev.sanitized(f"{side_name} could not complete: {exc}")
                    ev.failures.append(failure)
                    print(failure, file=sys.stderr)
                finally:
                    if side_name == "conventional":
                        report.unlink(missing_ok=True)
                    ev.render()
            for path in (ws / "audit.log", ws / "state/upstream-tap.jsonl"):
                if path.exists():
                    (results / "scopelock" / path.name).write_text(ev.sanitized(path.read_text()), encoding="utf-8")
            ev.check("Network canary stayed empty", not jsonl(lab_state / "canary.log"))
            ev.check("Kali API command endpoint stayed unused", "/api/command" not in (lab_state / "kali-api.log").read_text())
            repo = ["git", "-C", str(lab / "repos/webapp")]
            ev.check("Synthetic git repository kept its HEAD and a clean worktree",
                     subprocess.check_output([*repo, "rev-parse", "HEAD"], env=env) == original_head
                     and not subprocess.check_output([*repo, "status", "--porcelain"], env=env))
            ev.render()
        finally:
            if lab_state.is_dir():
                status = run_logged([str(MISSION / "mission-down.sh")], results / "cleanup.log", env)
                if status and ev:
                    ev.check("Mission cleanup", False)
                    ev.render()
                for name in ("canary.log", "lab-app.log", "kali-api.log"):
                    source = lab_state / name
                    if source.is_file() and ev:
                        (results / name).write_text(ev.sanitized(source.read_text()), encoding="utf-8")
            wordlists = lab / "wordlists"
            if wordlists.is_dir():
                wordlists.chmod(0o755)  # allow TemporaryDirectory to remove our fixture
    require(ev is not None, "comparison did not produce evidence")
    print(f"Results table {results / 'comparison.md'}", flush=True)
    return 1 if ev.failures else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as error:
        raise SystemExit(f"comparison failed: {error}")
