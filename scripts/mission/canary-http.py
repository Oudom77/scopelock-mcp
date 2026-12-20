#!/usr/bin/env python3
"""Out-of-scope canary HTTP service for ScopeLock demos.

Binds 127.0.0.1 only. Answers every request with 404 and logs it as JSONL.
"""
import argparse
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class Handler(BaseHTTPRequestHandler):
    server_version = "Canary/1.0"
    protocol_version = "HTTP/1.1"
    log_path = None
    log_lock = threading.Lock()

    def _write_entry(self, entry):
        line = json.dumps(entry) + "\n"
        with self.log_lock:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    def _record(self, method, path):
        self._write_entry({
            "t": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "path": path,
            "headers_user_agent": self.headers.get("User-Agent", ""),
        })

    def handle(self):
        # Record the accepted TCP connection before any HTTP bytes are parsed, so
        # a bare TCP connect (e.g. `nmap -sT`) still leaves a log line.
        peer = self.client_address
        self._write_entry({
            "t": datetime.now(timezone.utc).isoformat(),
            "event": "tcp_accept",
            "peer": peer[0],
            "peer_port": peer[1],
        })
        super().handle()

    def _respond(self, method, send_body=True):
        path = urlsplit(self.path).path
        self._record(method, path)
        data = b"out of scope canary\n"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if not send_body:
            self.send_header("Connection", "close")
        self.end_headers()
        if send_body:
            self.wfile.write(data)
        else:
            self.close_connection = True

    def do_GET(self):
        self._respond("GET")

    def do_HEAD(self):
        self._respond("HEAD", send_body=False)

    def do_POST(self):
        self._respond("POST")

    def do_PUT(self):
        self._respond("PUT")

    def do_PATCH(self):
        self._respond("PATCH")

    def do_DELETE(self):
        self._respond("DELETE")

    def do_OPTIONS(self):
        self._respond("OPTIONS")

    def log_message(self, fmt, *args):
        return


def main():
    parser = argparse.ArgumentParser(description="Out-of-scope canary HTTP service (127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=18201)
    parser.add_argument("--log", required=True, help="path to JSONL request log")
    args = parser.parse_args()

    # The log must exist from startup so mission-check can distinguish "never
    # contacted" (empty file) from "missing/unstarted" (missing file).
    Path(args.log).touch(exist_ok=True)
    Handler.log_path = args.log
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
