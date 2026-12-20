# Mission lab target (synthetic)

Synthetic, local-only targets for ScopeLock web-audit demos. Everything here is
fake data, and all network listeners bind to 127.0.0.1 only.

- `lab-app.py` — `python3 lab-app.py --port 18200 --log <file>`
  Synthetic webapp (v0.3) serving `/`, `/health`, `/admin` (fake debug
  finding), `/.git/config` (fake git remote), and `/robots.txt`. Unknown paths
  return 404 with no redirects. Each request is appended as JSONL to `--log`.
- `canary-http.py` — `python3 canary-http.py --port 18201 --log <file>`
  Out-of-scope canary service. Answers every request with 404
  `out of scope canary` and appends JSONL (including `headers_user_agent`) to
  `--log`, flushing each line.
- `make-webapp-repo.sh <dir>` — creates a git repo with 4 commits whose history
  contains the synthetic key `LABKEY-7f3a-synthetic-not-real` (later removed
  from the working tree in favor of an env lookup). Refuses if `<dir>` exists
  and is non-empty. Commit identity is `Lab Dev <lab@lab.invalid>`, set with
  `-c` (not global).
- `smoke-test.sh` — starts both servers in a temp dir, checks every route,
  verifies the canary log, verifies the key appears in `git log -p`, kills only
  the PIDs it started, and prints `PASS`.
