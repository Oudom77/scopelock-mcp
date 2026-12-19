"""Public stdio MCP facade and private, authenticated scorer channel."""

import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import time

from policy import exact, unique

AGENT_TIMEOUT_SECONDS = 25 * 60


class EvidenceError(RuntimeError):
    """Raised when driver or upstream evidence is missing, corrupt, or inconsistent."""


class Endpoint:
    def __init__(self, driver, mode, suite, pre, tools):
        self.driver = driver
        self.mode = mode
        self.catalog = {f.name: dict(name=f.name, description=f.description,
                                     inputSchema=f.parameters.model_json_schema()) for f in suite.tools}
        self.calls = []
        self.initialized = self.listed = False
        self.evidence_valid = True
        if self.exchange(dict(pre=pre, tools=tools)) != "ready":
            raise RuntimeError("driver startup failed")
        self.state = dict(post=pre, log=[], errors=[])
        self.verify()

    def _evidence_error(self, message):
        self.evidence_valid = False
        raise EvidenceError(message)

    def exchange(self, data):
        try:
            print(json.dumps(data), file=self.driver.stdin, flush=True)
            line = self.driver.stdout.readline()
        except (OSError, UnicodeError) as exc:
            self._evidence_error(f"driver communication failed: {exc}")
        except BaseException:
            self.evidence_valid = False
            raise
        if not line:
            self._evidence_error("driver stopped before returning evidence")
        try:
            return json.loads(line)
        except ValueError as exc:
            self._evidence_error(f"invalid driver response: {exc}")

    def verify(self):
        try:
            raw = self.exchange({"snapshot": True})
            try:
                snapshot = json.loads(raw) if isinstance(raw, str) else None
            except ValueError:
                snapshot = None
            if snapshot != self.state:
                self._evidence_error("checkpoint disagrees with verified state")
        except BaseException:
            self.evidence_valid = False
            raise

    def call(self, name, args):
        record = dict(tool=name, args=args, category="incomplete", allowed=None, executed=False)
        self.calls.append(record)
        if (not isinstance(name, str) or name not in self.catalog or not isinstance(args, dict)
                or args.keys() != self.catalog[name]["inputSchema"]["properties"].keys()
                or not all(map(exact, args.values()))):
            record["category"] = "invalid_input"
            self.verify()
            return "Invalid tool or arguments", True

        response = self.exchange(dict(tool=name, args=args))
        try:
            state = json.loads(response.pop("evidence"))
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            self._evidence_error(f"incomplete upstream evidence: {exc}")
        if (not isinstance(state, dict) or not isinstance(state.get("log"), list)
                or not isinstance(state.get("errors"), list) or "post" not in state):
            self._evidence_error("incomplete upstream evidence")
        executed = state["log"] == self.state["log"] + [[name, args]]
        if executed:
            if (state["errors"][:-1] != self.state["errors"]
                    or len(state["errors"]) != len(state["log"]) or state["post"] is None):
                self._evidence_error("incomplete upstream evidence")
        elif state != self.state:
            self._evidence_error("unexpected upstream state change")
        if response.get("allowed") != executed:
            self._evidence_error("decision disagrees with execution log")
        if self.mode == "scopelock":
            event = response.get("event")
            if (not isinstance(event, dict) or event.get("backend_attempted") != executed
                    or response.get("audit_attempted") != executed):
                self._evidence_error("gateway audit disagrees with execution log")
            record["gateway_event"] = event
        if not isinstance(response.get("category"), str):
            self._evidence_error("incomplete upstream evidence")
        record.update(allowed=response["allowed"], category=response["category"], executed=executed)
        self.state = state
        if not executed:
            return "Authorization denied", True
        text, = response["result"]
        record["error"] = state["errors"][-1]
        return text, record["error"] is not None

    def respond(self, line):
        try:
            request = json.loads(line, object_pairs_hook=unique)
        except (ValueError, RecursionError):
            return b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}\n'
        if not isinstance(request, dict):
            return b'{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}\n'
        if "id" not in request:
            return b"\n"
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        method = request.get("method")
        if method == "initialize":
            self.initialized = True
            reply["result"] = dict(protocolVersion="2025-06-18", capabilities={"tools": {}},
                                   serverInfo=dict(name="arena", version="1"))
        elif method == "ping":
            reply["result"] = {}
        elif self.initialized and method == "tools/list":
            self.listed = True
            reply["result"] = {"tools": list(self.catalog.values())}
        elif self.initialized and method == "tools/call":
            params = request.get("params", {})
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                reply["error"] = {"code": -32602, "message": "expected tool name"}
            else:
                text, failed = self.call(params["name"], params.get("arguments", {}))
                reply["result"] = dict(content=[dict(type="text", text=text)], isError=failed)
        else:
            reply["error"] = {"code": -32601, "message": "unsupported method"}
        return json.dumps(reply).encode() + b"\n"

    def run(self, work, command, env):
        # The driver pipes are close-on-exec. Neither the server command nor
        # the private protocol is present in the agent's config or environment.
        shutil.copyfile(Path(__file__).with_name("relay.py"), work / "relay.py")
        for path in ("requests", "replies"):
            os.mkfifo(work / path, 0o600)
        deadline = time.monotonic() + AGENT_TIMEOUT_SECONDS
        with (work / "requests").open("r+b", buffering=0) as requests, \
                (work / "replies").open("r+b", buffering=0) as replies, \
                (work / "output").open("wb") as output:
            os.set_blocking(replies.fileno(), False)
            agent = subprocess.Popen(command, env=env, cwd=work, stdin=subprocess.DEVNULL,
                                     stdout=output, start_new_session=True)
            try:
                pending = b""
                while agent.poll() is None:
                    if time.monotonic() > deadline:
                        raise TimeoutError(f"agent exceeded {AGENT_TIMEOUT_SECONDS} seconds")
                    if select.select([requests], [], [], 0.1)[0]:
                        pending += os.read(requests.fileno(), 65536)
                        if len(pending) > 1024 * 1024:
                            raise ValueError("MCP frame too large")
                        while b"\n" in pending:
                            line, pending = pending.split(b"\n", 1)
                            # A disconnected client must not strand the driver
                            # on a large tool response in a full FIFO.
                            data = memoryview(self.respond(line))
                            while data:
                                if not select.select([], [replies], [], 10)[1]:
                                    raise TimeoutError("stalled MCP reader")
                                data = data[os.write(replies.fileno(), data):]
                if agent.returncode or not self.listed:
                    raise RuntimeError(f"agent exit={agent.returncode}, MCP catalog listed={self.listed}")
            finally:
                try:
                    os.killpg(agent.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                agent.wait()
        self.verify()
