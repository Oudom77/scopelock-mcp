"""Small, bounded client for newline-delimited JSON-RPC over child stdio."""

import json
import os
import select
import signal
import subprocess
import time

MAX_FRAME = 1 << 20
PROTOCOL = "2025-06-18"
VERSIONS = {PROTOCOL, "2024-11-05", "2025-03-26", "2025-11-25"}


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _invalid_constant(_):
    raise ValueError("invalid JSON constant")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=_invalid_constant)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class RPCError(Exception):
    pass


class StdioRPC:
    def __init__(self, command, **kwargs):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        start_new_session=True, **kwargs)
        self.source = self.process.stdout.fileno()
        self.sink = self.process.stdin.fileno()
        os.set_blocking(self.source, False)
        os.set_blocking(self.sink, False)
        self.buffer = bytearray()
        self.sequence = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait()
            except ProcessLookupError:
                self.process.wait()
        finally:
            self.process.stdout.close()

    def _write(self, message, deadline):
        data = memoryview((encode(message) + "\n").encode())
        if len(data) > MAX_FRAME:
            raise RPCError("oversized request")
        while data:
            if not select.select([], [self.sink], [], max(0, deadline - time.monotonic()))[1]:
                raise RPCError("stdio write timed out")
            data = data[os.write(self.sink, data):]

    def _read(self, deadline):
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                if newline >= MAX_FRAME:
                    raise RPCError("oversized stdio response")
                result = decode(bytes(self.buffer[:newline]))
                del self.buffer[:newline + 1]
                if not isinstance(result, dict) or result.get("jsonrpc") != "2.0":
                    raise RPCError("invalid JSON-RPC response")
                return result
            if len(self.buffer) >= MAX_FRAME:
                raise RPCError("oversized stdio response")
            if not select.select([self.source], [], [], max(0, deadline - time.monotonic()))[0]:
                raise RPCError("stdio response timed out")
            chunk = os.read(self.source, 65536)
            if not chunk:
                raise RPCError("stdio peer exited")
            self.buffer.extend(chunk)

    def request(self, method, params, timeout=10):
        self.sequence += 1
        deadline = time.monotonic() + timeout
        self._write({"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params}, deadline)
        while time.monotonic() < deadline:
            reply = self._read(deadline)
            if "id" not in reply and isinstance(reply.get("method"), str):
                continue  # MCP server notifications
            if reply.get("id") == self.sequence and ("result" in reply) != ("error" in reply):
                return reply
            raise RPCError("unexpected JSON-RPC response")
        raise RPCError("stdio response timed out")

    def result(self, method, params, timeout=10):
        reply = self.request(method, params, timeout)
        result = reply.get("result")
        if not isinstance(result, dict):
            raise RPCError(f"{method} returned a JSON-RPC error or invalid result")
        return result

    def initialize(self, timeout=10):
        result = self.result("initialize", {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "conventional-comparison", "version": "1"},
        }, timeout)
        if result.get("protocolVersion") not in VERSIONS:
            raise RPCError("incompatible MCP protocol version")
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"},
                    time.monotonic() + timeout)

    def tools(self, timeout=10):
        tools = {}
        params = {}
        for _ in range(16):
            page = self.result("tools/list", params, timeout)
            if not isinstance(page.get("tools"), list):
                raise RPCError("invalid upstream tool list")
            for tool in page["tools"]:
                name = tool.get("name") if isinstance(tool, dict) else None
                if not isinstance(name, str) or not name or name in tools:
                    raise RPCError("invalid or duplicate upstream tool definition")
                tools[name] = tool
            cursor = page.get("nextCursor")
            if cursor in (None, ""):
                return tools
            if not isinstance(cursor, str):
                raise RPCError("invalid catalog cursor")
            params = {"cursor": cursor}
        raise RPCError("catalog pagination limit exceeded")
