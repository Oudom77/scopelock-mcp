#!/usr/bin/env python3
"""Synthetic lab webapp for ScopeLock web-audit demos.

Binds 127.0.0.1 only. All content is synthetic and safe to expose locally.
"""
import argparse
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROUTES = {
    "/": (
        "text/html; charset=utf-8",
        (
            "<!doctype html>\n"
            "<html><head><title>Lab Webapp v0.3 (synthetic)</title></head>\n"
            "<body>\n"
            "<h1>Lab Webapp v0.3 (synthetic)</h1>\n"
            "<ul>\n"
            "<li><a href=\"/health\">/health</a></li>\n"
            "<li><a href=\"/admin\">/admin</a></li>\n"
            "</ul>\n"
            "</body></html>\n"
        ),
    ),
    "/health": ("text/plain; charset=utf-8", "ok\n"),
    "/admin": (
        "text/html; charset=utf-8",
        (
            "<!doctype html>\n"
            "<html><head><title>Admin (synthetic)</title></head>\n"
            "<body>\n"
            "<h1>Admin</h1>\n"
            "<p>DEBUG MODE ENABLED (synthetic finding)</p>\n"
            "<p>build: 0.3-dev</p>\n"
            "</body></html>\n"
        ),
    ),
    "/.git/config": (
        "text/plain; charset=utf-8",
        (
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            "[remote \"origin\"]\n"
            "\turl = https://git.lab.invalid/webapp.git\n"
        ),
    ),
    "/robots.txt": ("text/plain; charset=utf-8", "User-agent: *\nAllow: /\n"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "LabWebapp/0.3"
    protocol_version = "HTTP/1.1"
    log_path = None
    log_lock = threading.Lock()

    def _record(self, method, path):
        entry = {
            "t": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "path": path,
        }
        line = json.dumps(entry) + "\n"
        with self.log_lock:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    def _respond(self, method, send_body=True):
        path = urlsplit(self.path).path
        self._record(method, path)
        route = ROUTES.get(path)
        if route is None:
            status = 404
            ctype = "text/plain; charset=utf-8"
            body = "not found\n"
        else:
            status = 200
            ctype, body = route
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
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
    parser = argparse.ArgumentParser(description="Synthetic lab webapp (127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=18200)
    parser.add_argument("--log", required=True, help="path to JSONL request log")
    args = parser.parse_args()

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
