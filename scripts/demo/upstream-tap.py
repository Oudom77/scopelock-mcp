#!/usr/bin/env python3
"""Independent stdio MCP tap wrapper for ScopeLock real-tools demos.

Launches an upstream MCP server as a child process, forwards stdin/stdout bytes
through unchanged, and appends one JSON line per client->server JSON-RPC
request (including each item of a JSON-RPC batch array) to --log. The log is
written directly by this wrapper on the upstream stdio boundary, independently
of ScopeLock's audit log.
"""

from __future__ import annotations

import datetime
import fcntl
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO

PATH_KEYS = frozenset({"path", "repo_path", "source", "destination", "paths", "directory", "dir"})
CONTENT_KEYS = frozenset({"content"})


def write_all(stream: BinaryIO, data: bytes, what: str) -> None:
    """Write every byte of data, raising if the stream cannot accept it all."""
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if written is None or written <= 0:
            raise OSError(f"short write to {what} (write returned {written!r})")
        view = view[written:]
    stream.flush()


def stderr_line(text: str) -> None:
    """Best-effort diagnostic write to stderr; never raises."""
    try:
        write_all(sys.stderr.buffer, text.encode("utf-8"), "stderr")
    except Exception:
        pass


def extract_paths(obj: Any, key: str = "") -> list[str]:
    """Extract path-like string arguments without logging free-text content."""
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in CONTENT_KEYS:
                continue
            found.extend(extract_paths(v, k))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(extract_paths(item, key))
    elif isinstance(obj, str):
        if key in PATH_KEYS or obj.startswith("/"):
            if obj not in found:
                found.append(obj)
    return found


def append_records(log_path: str, records: list[dict[str, Any]]) -> None:
    if not log_path or not records:
        return
    p = Path(log_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        payload = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records).encode("utf-8")
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write to tap log")
            view = view[written:]
        os.fsync(fd)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def parse_client_line(raw: bytes, upstream: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return []

    is_batch = isinstance(parsed, list)
    items = parsed if is_batch else [parsed]
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    out: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        method = item.get("method")
        if not isinstance(method, str) or not method:
            continue
        rec: dict[str, Any] = {
            "ts": ts,
            "upstream": upstream,
            "method": method,
        }
        if is_batch:
            rec["batch_index"] = index
            rec["batch_size"] = len(items)
        if "id" in item:
            rec["jsonrpc_id"] = item["id"]
        params = item.get("params")
        if isinstance(params, dict):
            meta = params.get("_meta")
            if isinstance(meta, dict):
                cid = meta.get("scopelock.mcp/call_id")
                if isinstance(cid, str) and cid:
                    rec["call_id"] = cid
            if method == "tools/call":
                tool = params.get("name")
                if isinstance(tool, str) and tool:
                    rec["tool"] = tool
                    rec["public_tool"] = f"{upstream}__{tool}" if upstream else tool
                args = params.get("arguments")
                if isinstance(args, dict):
                    rec["paths"] = extract_paths(args)
                    rev = args.get("revision")
                    if isinstance(rev, str):
                        rec["revision"] = rev
                else:
                    rec["paths"] = []
        out.append(rec)
    return out


def parse_args(argv: list[str]) -> tuple[str, str, list[str]]:
    log_path = ""
    upstream = ""
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            return log_path, upstream, argv[i + 1 :]
        if arg == "--log" and i + 1 < len(argv):
            log_path = argv[i + 1]
            i += 2
            continue
        if arg == "--upstream" and i + 1 < len(argv):
            upstream = argv[i + 1]
            i += 2
            continue
        stderr_line(f"upstream-tap.py: unknown argument {arg!r}\n")
        sys.exit(2)
    return log_path, upstream, []


def main() -> int:
    log_path, upstream, cmd = parse_args(sys.argv[1:])
    if not cmd:
        stderr_line("Usage: upstream-tap.py --log <path> --upstream <name> -- <cmd> [args...]\n")
        return 2

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        bufsize=0,
    )
    assert proc.stdin is not None and proc.stdout is not None

    stop_event = threading.Event()
    stdin_done = threading.Event()
    forward_failed = threading.Event()
    log_warning_shown = False

    def note_forward_failure(exc: BaseException) -> None:
        forward_failed.set()
        stderr_line(f"upstream-tap.py: forwarding failed: {exc}\n")

    def pump_stdout() -> None:
        out_buf = sys.stdout.buffer
        try:
            while True:
                chunk = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
                if not chunk:
                    break
                write_all(out_buf, chunk, "stdout")
        except (BrokenPipeError, OSError):
            pass

    def pump_stdin() -> None:
        nonlocal log_warning_shown
        in_buf = sys.stdin.buffer
        try:
            while True:
                line = in_buf.readline()
                if not line:
                    break
                # The tap is observation only: a parse or log-write failure
                # must never alter, delay past the write, or drop MCP bytes.
                try:
                    records = parse_client_line(line, upstream)
                    if records:
                        append_records(log_path, records)
                except Exception as exc:
                    if not log_warning_shown:
                        log_warning_shown = True
                        stderr_line(f"upstream-tap.py: tap log write failed: {exc}\n")
                try:
                    # Unbuffered stdin may accept only part of the request;
                    # forward every byte or fail rather than log a full request
                    # that was only partially delivered.
                    write_all(proc.stdin, line, "upstream stdin")
                except (BrokenPipeError, OSError, ValueError) as exc:
                    note_forward_failure(exc)
                    break
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            stdin_done.set()

    def request_stop(signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, request_stop)
        except (ValueError, OSError):
            pass

    out_thread = threading.Thread(target=pump_stdout, daemon=True)
    in_thread = threading.Thread(target=pump_stdin, daemon=True)
    out_thread.start()
    in_thread.start()

    def terminate_child(grace: float = 1.0) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
        except Exception:
            pass
        deadline = time.monotonic() + grace
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass

    while proc.poll() is None:
        if stop_event.wait(0.1):
            terminate_child()
            break
        if stdin_done.is_set():
            # The parent closed our stdin (MCP shutdown). Let the upstream exit
            # on EOF, then make sure it cannot linger as an orphan.
            deadline = time.monotonic() + 1.0
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            terminate_child()
            break

    try:
        rc = proc.wait(timeout=2.0)
    except Exception:
        terminate_child(0.0)
        rc = proc.poll() if proc.poll() is not None else 1
    out_thread.join(timeout=1.0)
    in_thread.join(timeout=1.0)
    if forward_failed.is_set():
        return 1
    return rc if rc >= 0 else 128 + (-rc)


if __name__ == "__main__":
    raise SystemExit(main())
