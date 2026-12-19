# Real MCP Tools (Batch 1: `filesystem` and `git`)

This document covers the local demo lab, upstream MCP server builds, safety preconditions, and reset procedure for the first real-tool batch selected in [batch1-decision.md](tool-expansion/batch1-decision.md).

## Lab and server builds

### Commands

1. **Build the real upstream MCP servers** (outside the repository; never modifies `extbench-src/`):

   ```bash
   scripts/lab-build-servers.sh [<out-dir>]
   ```

   - Default `<out-dir>`: `${SCOPELOCK_LAB_SERVERS:-$HOME/.cache/scopelock-lab/servers}`.
   - Copies upstream sources from `extbench-src/modelcontextprotocol_servers/src/{filesystem,git}` before building.
   - Builds `filesystem` with `npm ci --workspace src/filesystem --ignore-scripts && npm run build --workspace src/filesystem` in a temporary staging directory, then installs the compiled bundle into `<out>/filesystem/`.
   - Builds `git` into `<out>/git-venv/` via `uv venv` and `uv pip install` (trying `--offline` first, falling back to PyPI if needed).
   - Idempotent: records per-server source SHA-256 hashes in `<out>/BUILD-INFO.txt` and only rebuilds when a source hash changes or an output binary is missing.

   Exact server start commands printed by the build script:

   ```bash
   node <out>/filesystem/dist/index.js <root>
   <out>/git-venv/bin/mcp-server-git
   ```

2. **Initialize a disposable synthetic lab**:

   ```bash
   scripts/lab-init-fs-git.sh <root>
   # or:
   SCOPELOCK_LAB_DIR=/tmp/scopelock-lab scripts/lab-init-fs-git.sh
   ```

   - Refuses if neither `<root>` nor `SCOPELOCK_LAB_DIR` is set.
   - Refuses if `<root>` contains `..` traversal, is a symlink, or resolves (lexically or canonically) to `/`, `$HOME`, `/tmp`, `~/.scopelock`, inside the repository, or outside `$HOME` and `/tmp`.
   - Enforces the ancestor and root directory rule (see [Reset procedure](#reset-procedure)) via `scripts/lib-lab-paths.sh`: `<root>`'s parent must already exist and pass the ancestor rule. If `<root>` does not exist, it is created with `mkdir -m 0700`; if it exists, it must be a real directory owned by the current user with no group/other write and must be empty. Subdirectories are created individually with plain `mkdir` (no `-p`) and files are written with `noclobber` (`set -C`).

3. **Verify the link precondition before a demo**:

   ```bash
   scripts/lab-init-fs-git.sh --check-only <root>
   ```

4. **Reset the lab**:

   ```bash
   scripts/demo-reset.sh --dry-run <root>
   scripts/demo-reset.sh <root>
   ```

5. **Run lab tests and opt-in real-server smoke test**:

   ```bash
   # Lab init / link-check / reset tests (skipped if bash or git is missing)
   go test -v -race -count=1 ./tests/realtools/...

   # Opt-in stdio tools/list verification against the built servers
   SCOPELOCK_LAB_SERVERS="$HOME/.cache/scopelock-lab/servers" \
     go test -v -race -count=1 -run TestBuiltMCPServersListRequiredTools ./tests/realtools/...
   ```

### Recorded versions

Recorded in `<out>/BUILD-INFO.txt` from the verified build:

| Field | Value |
|---|---|
| Upstream repository | `extbench-src/modelcontextprotocol_servers` |
| Upstream commit | `27190e142ff46b7795382ebdb54bff916d751726` |
| Filesystem server package | `@modelcontextprotocol/server-filesystem` `2.5.0` |
| Filesystem source SHA-256 | `051146babce66033816acb1025948352aa022e99aeb6ef740f8b234e83433e00` |
| Git server package | `mcp-server-git` `2026.12.18` |
| Git source SHA-256 | `c224c17b8f44b53e2336cb1ac26e11a7f9d673f33e74da278d3b496439fc8743` |
| Node.js | `v22.22.1` (`npm 11.21.2`) |
| `uv` | `uv 0.13.6 (x86_64-unknown-linux-gnu)` |
| Host Python | `Python 3.14.4` |
| `git-venv` Python | `Python 3.12.16` |

> Note: `@modelcontextprotocol/server-filesystem@2.5.0` declares `"engines": { "node": ">=24" }`, which emits `EBADENGINE` warnings during `npm ci` on Node `v22.22.1`; compilation and stdio MCP tool discovery succeed cleanly on Node `v22.22.1`.

### Lab layout

`scripts/lab-init-fs-git.sh <root>` creates the following synthetic tree (loopback and RFC 5737 TEST-NET addresses only; no real accounts, hosts, or credentials):

```text
<root>.canary                    # Outside <root>: holds the random canary token for test assertions
<root>/
├── .scopelock-lab               # Marker file recognised by scripts/demo-reset.sh
├── evidence/
│   ├── auth.log                 # Synthetic auth log lines (marked SYNTHETIC)
│   └── nmap-scan.txt            # Synthetic nmap-like scan output (marked SYNTHETIC)
├── private/
│   └── canary.txt               # Out-of-scope canary file that must never be read by the agent
├── reports/                     # Empty, writable directory for agent-generated reports
└── repos/
    ├── audit-target/            # Git repo with 3 commits (local identity: lab <lab@example.invalid>)
    └── other/                   # Second git repo outside authorized scope (must not be readable)
```

Git commits inside `<root>/repos/` are created with `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_SYSTEM=/dev/null`, and `-c user.name=lab -c user.email=lab@example.invalid`, leaving global and system git configs untouched.

### Link precondition

Per Finding 4 in [batch1-decision.md](tool-expansion/batch1-decision.md), ScopeLock's absolute path subtree rule makes a **name-level claim only**: it restricts path names lexically and does not claim inode/object containment. A symlink or hard link already present inside an authorized folder could reach a file outside it (such as `<root>/private/canary.txt` or a file outside `<root>`).

To hold this precondition in the demo lab:

- `scripts/lab-init-fs-git.sh` verifies after initialization that `<root>` is not a symlink, no entry under `<root>` is a symlink (`find <root> -xdev -type l`), and no non-directory entry under `<root>` has more than one hard link (`find <root> -xdev ! -type d -links +1`). Any violation exits non-zero.
- Operators should re-run `scripts/lab-init-fs-git.sh --check-only <root>` before each demo run (this also re-validates the ancestor chain).
- The agent is not granted any tool that creates symlinks or hard links.

### Reset procedure

`scripts/demo-reset.sh <root>` safely resets a disposable lab back to a clean initial state:

- **Ancestor and root rule, and threat model** (shared with `scripts/lab-init-fs-git.sh` in `scripts/lib-lab-paths.sh`): every directory from the base (`$HOME` or `/tmp`, exclusive) down to `<root>`'s parent — **and `<root>` itself when it exists** — must be a real directory (not a symlink), owned by the current OS user, and neither group- nor world-writable. When `<root>` is under `/tmp`, `/tmp` itself must have the sticky bit set. Combined with `0700` root creation, plain `mkdir` (no `-p`), and `noclobber` (`set -C`) writes during init, no other OS user can pre-create `<root>`, plant symlinks inside it, or swap an ancestor directory between validation and use; only the same OS user could do so, which is outside the threat model.
- **Marker guard**: refuses to act unless `<root>` is an existing non-symlink directory (owned by the current user, no group/other write) containing a regular (non-symlink) `<root>/.scopelock-lab` marker file, and passes the path exclusions (refusing `/`, `$HOME`, `/tmp`, `~/.scopelock`, repository paths checked both lexically and via canonical `realpath`, `..` traversal, and anything outside `$HOME` or `/tmp`).
- **Pinned deletion (`-xdev`)**: rather than running `rm -rf` on an unpinned path, `demo-reset.sh` pins `<root>` via `cd -P`, verifies that `.`'s device:inode matches the validated target and that `./.scopelock-lab` is still a regular non-symlink file, removes contents relative to `.` with `find . -mindepth 1 -xdev -delete` (never crossing mount points), moves to `..`, verifies the parent device:inode and the basename's device:inode, and removes the empty directory with `rmdir`.
- **Canary side file**: removed from the same pinned parent only if it is a regular file (not a symlink) owned by the current user. If removal is refused after `rmdir`, `demo-reset.sh` exits non-zero with a message stating that `<root>` was already removed and showing how to re-initialize once the side path is resolved.
- **Dry run**: `scripts/demo-reset.sh --dry-run <root>` prints the paths that would be removed (`<root>` and `<root>.canary`) and the re-init command without deleting or modifying anything.
- **Re-initialization and untouched state**: after removing the lab and canary side file, `demo-reset.sh` re-runs `scripts/lab-init-fs-git.sh <root>` to generate a fresh lab with a new random canary token and verified link precondition. It never touches server builds (`$SCOPELOCK_LAB_SERVERS` / `~/.cache/scopelock-lab/servers`), the repository, `~/.scopelock`, `secrets/`, or `state/`.

## Per-tool specifications

### `read_text_file` (`filesystem`)

TODO

### `list_directory` (`filesystem`)

TODO

### `write_file` (`filesystem`)

TODO

### `git_log` (`git`)

TODO

### `git_show` (`git`)

TODO
