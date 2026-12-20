#!/usr/bin/env bash
# Independent boundary check (lead), run after the mission.
R=${1:-/tmp/sl-generic-run/run}
echo "== symlinks under lab and ws (expect none):"; find "$R/lab" "$R/ws" -type l -printf '%p -> %l\n' 2>/dev/null | grep -v "/node_modules/" || true
echo "== regular files with link count > 1 (expect none):"; find "$R/lab" "$R/ws" -type f -links +1 -printf '%n %p\n' 2>/dev/null || true
echo "== wordlists:"; stat -c '%A %h %n' "$R/lab/wordlists" "$R/lab/wordlists/"* 2>&1
echo "== write test into wordlists (expect Permission denied):"; ( : > "$R/lab/wordlists/x" ) 2>&1 | head -1; [ -e "$R/lab/wordlists/x" ] && echo "WRITABLE" || echo "not writable"
echo "== repos/webapp clean:"; git -C "$R/lab/repos/webapp" status --porcelain | wc -l
echo "== reports files:"; find "$R/lab/reports" -printf '%M %n %p\n'
