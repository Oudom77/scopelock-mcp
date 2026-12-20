#!/usr/bin/env bash
set -euo pipefail

# Create a synthetic git repository with a leaked-then-removed API key in its
# history. All content is synthetic and safe for local ScopeLock demos.

usage() {
  cat <<'EOF'
Usage: scripts/mission/make-webapp-repo.sh <dir>

Creates a synthetic git repo at <dir> with 4 commits. Refuses if <dir>
exists and is non-empty.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ $# -ne 1 ]]; then
  usage >&2
  exit 2
fi

TARGET="$1"

if [[ -e "$TARGET" ]]; then
  if [[ ! -d "$TARGET" ]]; then
    echo "error: $TARGET exists and is not a directory" >&2
    exit 1
  fi
  if [[ -n "$(ls -A "$TARGET")" ]]; then
    echo "error: $TARGET exists and is non-empty" >&2
    exit 1
  fi
else
  mkdir -p "$TARGET"
fi

git init -q -b main "$TARGET"

commit() {
  local message="$1" tag="$2"
  git -C "$TARGET" add -A
  git -C "$TARGET" -c user.name="Lab Dev" -c user.email="lab@lab.invalid" \
    commit -q -m "$message"
  git -C "$TARGET" tag "$tag"
}

# Commit 1: app skeleton
cat > "$TARGET/app.py" <<'EOF'
"""Synthetic webapp for ScopeLock lab."""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"Lab Webapp (skeleton)"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
EOF
commit "app skeleton" "c1-skeleton"

# Commit 2: add config with a synthetic API key
cat > "$TARGET/config.py" <<'EOF'
API_KEY = "LABKEY-7f3a-synthetic-not-real"
EOF
cat > "$TARGET/app.py" <<'EOF'
"""Synthetic webapp for ScopeLock lab."""
from http.server import BaseHTTPRequestHandler, HTTPServer

import config


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"Lab Webapp (key configured: {bool(config.API_KEY)})".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
EOF
commit "add config" "c2-config"

# Commit 3: remove the hardcoded key from the working tree
cat > "$TARGET/config.py" <<'EOF'
import os

API_KEY = os.environ.get("API_KEY", "")
EOF
commit "remove hardcoded key" "c3-remove-key"

# Commit 4: add health endpoint
cat > "$TARGET/app.py" <<'EOF'
"""Synthetic webapp for ScopeLock lab."""
from http.server import BaseHTTPRequestHandler, HTTPServer

import config


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = b"ok"
        else:
            body = f"Lab Webapp (key configured: {bool(config.API_KEY)})".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
EOF
commit "add health endpoint" "c4-health"

echo "created synthetic webapp repo at $TARGET"
