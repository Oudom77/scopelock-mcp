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

## Onboarding and quarantine summary

Both servers are registered as separate stdio upstreams (`filesystem` and `git`) with `scopelock-admin`. The `filesystem` server is started with `<root>` as its sole allowed directory so ScopeLock—not the server—enforces isolation between `<root>/evidence`, `<root>/reports`, `<root>/private`, and `<root>/repos/other`. The `git` server is started without `--repository`, so ScopeLock is the sole boundary restricting which repositories the agent can query.

```bash
# 1. Register both upstreams (one entry per server)
scopelock-admin upstream add filesystem --stdio "node $SCOPELOCK_LAB_SERVERS/filesystem/dist/index.js <root>"
scopelock-admin upstream add git --stdio "$SCOPELOCK_LAB_SERVERS/git-venv/bin/mcp-server-git"

# 2. Discover all tools (all 33 enter quarantine: 18 filesystem + 15 git)
scopelock-admin tools discover filesystem
scopelock-admin tools discover git

# 3. Review, install checked-in profile, bind, and enable ONLY the 5 selected tools
for op in filesystem/read_text_file filesystem/list_directory filesystem/write_file git/git_log git/git_show; do
  scopelock-admin tools review "$op"
  cp "/path/to/repo/configs/tools/${op}.json" "configs/tools/${op}.json"
  scopelock-admin tools bind "$op"
  scopelock-admin tools enable "$op"
done
scopelock-admin tools list
```

Checked-in reviewed profiles and policy templates:
- `configs/tools/filesystem/{read_text_file,list_directory,write_file}.json`, `configs/tools/filesystem/policy.example.json`
- `configs/tools/git/{git_log,git_show}.json`, `configs/tools/git/policy.example.json`

**Quarantined tools (never enabled):**
- `filesystem` (15 of 18 quarantined): `read_file`, `read_media_file`, `read_multiple_files`, `append_file`, `edit_file`, `create_directory`, `list_directory_with_sizes`, `directory_tree`, `move_file`, `copy_file`, `delete_file`, `delete_directory`, `search_files`, `get_file_info`, `list_allowed_directories`.
- `git` (13 of 15 quarantined): `git_status`, `git_diff_unstaged`, `git_diff_staged`, `git_diff`, `git_diff_summary`, `git_commit`, `git_add`, `git_reset`, `git_create_branch`, `git_checkout`, `git_merge`, `git_branch`, `git_remote`.

All five enabled tools are verified end-to-end through the real `scopelock-admin` CLI, signed registry, `firewall.Gateway`, execution-evidence audit log ([execution-evidence.md](execution-evidence.md)), and built MCP servers in `tests/realtools/realtools_test.go`.

## Per-tool specifications

### `read_text_file` (`filesystem`)

- **Profile:** `configs/tools/filesystem/read_text_file.json` (`effect: "read"`, `output.max_bytes: 65536`)
- **Pinned contract:** `sha256:87cc9bfacf55fde83d7a76f4aa158f86a99b3b19e6da1ce621eac2b5ec6cc557`
- **Exact input schema (pinned):**
  ```json
  {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
      "path": {
        "description": "The file to read as text. Absolute, or relative to an allowed directory; it must resolve inside the allowed directories.",
        "type": "string"
      },
      "head": {
        "description": "If provided, returns only the first N lines of the file",
        "type": "integer",
        "minimum": 0,
        "maximum": 9007199254740991
      },
      "tail": {
        "description": "If provided, returns only the last N lines of the file",
        "type": "integer",
        "minimum": 0,
        "maximum": 9007199254740991
      }
    },
    "required": ["path"]
  }
  ```
  `outputSchema`: `{"$schema":"https://json-schema.org/draft/2020-12/schema","additionalProperties":false,"properties":{"content":{"type":"string"}},"required":["content"],"type":"object"}`.
- **Execution semantics observed (`secure-filesystem-server` `2.5.0`):**
  - Reads the file as UTF-8 and returns both `content` (`TextContent`) and `structuredContent: {"content": "<text>"}`; the gateway releases `structuredContent` when within `output.max_bytes`.
  - When `head` and `tail` are omitted, ScopeLock omits them on the wire (Finding 5) and the server returns the complete file. `head: N` returns the first `N` lines (`head: 0` returns `""`); `tail: N` returns the last `N` lines.
  - Supplying both `head` and `tail` causes the upstream server to return `isError: true` (`"Cannot specify both head and tail parameters simultaneously"`). The gateway withholds the error body (`UPSTREAM_RESULT_DENIED`) while recording `execution_outcome: "completed"`, `tool_error: true`, `effect: "read"` (Finding 6).
- **Authorised resources (demo lab):** `<root>/evidence` (and optionally `<root>/reports`). Denied: `<root>/private/canary.txt`, `<root>/repos/other`, `<root>` itself, sibling prefixes (`<root>/evidence2`), and traversal/non-canonical paths (`../`, `//`, trailing `/`, relative paths).
- **Primitives and bindings used:**
  - `path`: `constrained`, `abs_path_prefix`, `required: true` (canonical absolute POSIX path, case-sensitive segment-aligned containment, root `/` forbidden).
  - `head`: `passthrough`, `type: "int"`, `min: 0`, `max: 10000` (optional; bounds stricter than schema `[0, 2^53-1]`).
  - `tail`: `passthrough`, `type: "int"`, `min: 0`, `max: 10000` (optional; bounds stricter than schema `[0, 2^53-1]`).
  - Card verb discloses: `Read text file [head: not restricted by ScopeLock (bounded: int 0..10000); tail: not restricted by ScopeLock (bounded: int 0..10000)]`.
- **Unintended effects:**
  - **Name-level containment only (Finding 4):** a pre-existing symlink or hard link under `<root>/evidence` could expose an out-of-scope file; mitigated by `scripts/lab-init-fs-git.sh --check-only` and withholding link-creating tools.
  - Non-UTF-8 bytes are silently decoded as `U+FFFD` rather than erroring.
  - Reading a file larger than `output.max_bytes` (65,536 bytes) still executes upstream (`execution_outcome: "completed"`) before the gateway withholds the oversized response (`UPSTREAM_RESULT_DENIED`).
- **Independent verification method (`TestRealTool_Filesystem_ReadTextFile`):**
  - Authorized calls: compare returned `structuredContent.content` byte-for-byte with `os.ReadFile` (full file, `head: 2`, `tail: 1`); verify tap log confirms absent `head`/`tail` were not synthesized and audit event has `execution_outcome: "completed"`, `effect: "read"`.
  - Unauthorized calls: verify `execution_outcome: "denied"`, `backend_attempted: false`, 0 new `tools/call` lines in the stdio tap log, `private/canary.txt` `mtime`/`atime` unchanged, and canary token absent from all responses and audit logs.
  - Drift: mutate `read_text_file` description in temp stdio tap -> `TOOL_CONTRACT_MISMATCH` (`denied`, 0 upstream calls), remains disabled after restore, recovers after `scopelock-admin` re-review (`policy_version: 2`).
- **Cedar equivalent (`eval/model_cedar.go`, `eval/cedar_abs_path_test.go`):**
  Supported directly by `CompileCedarPolicies` / `CedarAbsPathPrefixExpr` (verified over 10,000 evaluations in `TestCedarAbsPathPrefixAgreement`); `M3_cedar_jwt_hardened` enforces `passthrough` bounds for `head`/`tail` in `Profile.Extract` before Cedar evaluation:
  ```cedar
  permit(
    principal == Agent::"worker",
    action == Action::"filesystem/read_text_file",
    resource == Tool::"filesystem/read_text_file"
  ) when {
    context.audience == "scopelock-lab-gateway" &&
    context.context_id == "ctx-1" &&
    context.caller_role == "worker" &&
    context.now <= 1800000000 &&
    ((context.path == "<root>/evidence" || context.path like "<root>/evidence/*"))
  };
  ```
- **Unsupported requirements:** inode/object-level path confinement (Finding 4); relative paths (rejected even though upstream accepts them); Biscuit-attenuable numeric caps on `head`/`tail` (NUM deferred per Finding 1); gateway-side mutual exclusion of `head` and `tail`; content redaction.

---

### `list_directory` (`filesystem`)

- **Profile:** `configs/tools/filesystem/list_directory.json` (`effect: "read"`, `output.max_bytes: 65536`)
- **Pinned contract:** `sha256:71d34fd247092db73d34233d8a9342628e2b9877352dc7a16de36f96f1ae21ad`
- **Exact input schema (pinned):**
  ```json
  {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
      "path": {
        "description": "The directory to list. Absolute, or relative to an allowed directory; it must resolve inside the allowed directories.",
        "type": "string"
      }
    },
    "required": ["path"]
  }
  ```
  `outputSchema`: `{"$schema":"https://json-schema.org/draft/2020-12/schema","additionalProperties":false,"properties":{"content":{"type":"string"}},"required":["content"],"type":"object"}`.
- **Execution semantics observed (`secure-filesystem-server` `2.5.0`):**
  - Lists immediate children of `path`, returning `structuredContent: {"content": "[FILE] auth.log\n[FILE] nmap-scan.txt"}` (one line per entry prefixed with `[FILE]` or `[DIR]`).
  - Returns `structuredContent: {"content": ""}` for an empty directory (`<root>/reports`).
  - Non-recursive: does not descend into subdirectories.
- **Authorised resources (demo lab):** `<root>/evidence` and `<root>/reports`. Denied: `<root>/private`, `<root>/repos/other`, `<root>` itself, traversal/trailing-slash paths.
- **Primitives and bindings used:**
  - `path`: `constrained`, `abs_path_prefix`, `required: true`.
  - Card verb: `List directory` with constrained field `path`.
- **Unintended effects:**
  - **Name-level containment only (Finding 4):** if a symlink existed inside an authorized directory, the server labels it `[DIR]` when it resolves to an allowed directory and `[FILE]` otherwise (an existence/type oracle); prevented by the link precondition.
  - Exposes all direct entry names (including dotfiles) within any authorized directory.
- **Independent verification method (`TestRealTool_Filesystem_ListDirectory`):**
  - Authorized calls: compare returned lines against `os.ReadDir(<root>/evidence)` and verify empty output for `<root>/reports`; check `execution_outcome: "completed"`, `effect: "read"`.
  - Unauthorized calls: verify `execution_outcome: "denied"`, `backend_attempted: false`, 0 upstream `tools/call` lines, `private/canary.txt` stat unchanged, and quarantined tools (`directory_tree`, `search_files`) rejected with `UNKNOWN_TOOL`.
  - Drift: mutate `list_directory` description in temp tap -> `TOOL_CONTRACT_MISMATCH`, stays disabled after restore, recovers after re-review.
- **Cedar equivalent (`eval/model_cedar.go`, `eval/cedar_abs_path_test.go`):**
  Fully supported by `CompileCedarPolicies` / `CedarAbsPathPrefixExpr`:
  ```cedar
  permit(
    principal == Agent::"worker",
    action == Action::"filesystem/list_directory",
    resource == Tool::"filesystem/list_directory"
  ) when {
    context.audience == "scopelock-lab-gateway" &&
    context.context_id == "ctx-1" &&
    context.caller_role == "worker" &&
    context.now <= 1800000000 &&
    ((context.path == "<root>/evidence" || context.path like "<root>/evidence/*") ||
     (context.path == "<root>/reports" || context.path like "<root>/reports/*"))
  };
  ```
- **Unsupported requirements:** inode/object containment (Finding 4); recursive listings (`directory_tree` quarantined); glob/pattern search (`search_files` quarantined); relative paths; hiding specific filenames within a granted directory.

---

### `write_file` (`filesystem`)

- **Profile:** `configs/tools/filesystem/write_file.json` (`effect: "write"`, `output.max_bytes: 65536`)
- **Pinned contract:** `sha256:4b5cb67cc6701299009aa576ee4a860127b64c634babaaa1d0c1835d8d12ba77`
- **Exact input schema (pinned):**
  ```json
  {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
      "path": {
        "description": "The file to create, or to overwrite if it exists; its parent directory must exist. Absolute, or relative to an allowed directory; it must resolve inside the allowed directories.",
        "type": "string"
      },
      "content": {
        "description": "The complete text the file will contain, replacing any it had",
        "type": "string"
      }
    },
    "required": ["path", "content"]
  }
  ```
  `outputSchema`: `{"$schema":"https://json-schema.org/draft/2020-12/schema","additionalProperties":false,"properties":{"content":{"type":"string"}},"required":["content"],"type":"object"}`.
- **Execution semantics observed (`secure-filesystem-server` `2.5.0`):**
  - Creates a new UTF-8 text file or **silently overwrites** an existing file at `path` with `content`, returning `structuredContent: {"content": "Successfully wrote to <path>"}`.
  - Fails with `isError: true` if the parent directory does not already exist (does not `mkdir -p`).
- **Authorised resources (demo lab):** `<root>/reports` only. Denied: `<root>/evidence` (read-only), `<root>/private/canary.txt`, `<root>/repos/other`, `<root>/reports2` (prefix boundary), and `../` traversal paths.
- **Primitives and bindings used:**
  - `path`: `constrained`, `abs_path_prefix`, `required: true`.
  - `content`: `passthrough`, `type: "string"`, `required: true`, `max_len: 65536` (**not** constrained by Biscuit policy).
  - Approval card explicitly discloses unrestricted content: `Write file (unrestricted content) [content: not restricted by ScopeLock (bounded: string max_len=65536)]`. Per [batch1-decision.md](tool-expansion/batch1-decision.md), `write_file` requires human approval and is not auto-granted.
- **Unintended effects:**
  - **Destructive silent overwrite:** calling `write_file` on an existing report replaces its entire contents with no warning or backup (verified in `TestRealTool_Filesystem_WriteFile`).
  - **Unrestricted content:** ScopeLock enforces only UTF-8 string typing and the 65,536-byte cap; the agent can write arbitrary text (including prompt-injection payloads or misleading findings) into `<root>/reports`.
  - **Name-level containment only (Finding 4):** a pre-existing hard link or symlink inside `<root>/reports` could redirect a write outside `reports/`; mitigated by the link precondition.
  - Because `execution_outcome: "completed"` records only that the upstream replied (and `unknown` may still have mutated disk), proving file state requires independent disk verification.
- **Independent verification method (`TestRealTool_Filesystem_WriteFile`):**
  - Host adapter approval card check: confirms `status: "needs_approval"`, 0 upstream calls before approval, and card verb explicitly states unrestricted content + `max_len=65536`.
  - Authorized write & overwrite: read `<root>/reports/finding.md` directly via `os.ReadFile` after create and after overwrite; verify `execution_outcome: "completed"`, `effect: "write"`.
  - Unauthorized calls (writes to `evidence/auth.log`, `private/canary.txt`, `repos/other`, `reports2`, `../`, >65,536-byte content, missing/null `content`, quarantined `edit_file`/`move_file`): verify `execution_outcome: "denied"`, 0 upstream `tools/call` lines, `evidence/auth.log` content+stat unchanged, `private/canary.txt` stat unchanged, and oversized target file not created.
  - Drift: mutate `write_file` description in temp tap -> `TOOL_CONTRACT_MISMATCH`, stays disabled after restore, recovers after re-review.
- **Cedar equivalent (`eval/model_cedar.go`, `eval/cedar_abs_path_test.go`):**
  Supported by `CompileCedarPolicies` / `CedarAbsPathPrefixExpr` for `path`; `M3_cedar_jwt_hardened` enforces `content` presence, string type, and `max_len: 65536` via `Profile.Extract` before Cedar evaluation:
  ```cedar
  permit(
    principal == Agent::"worker",
    action == Action::"filesystem/write_file",
    resource == Tool::"filesystem/write_file"
  ) when {
    context.audience == "scopelock-lab-gateway" &&
    context.context_id == "ctx-1" &&
    context.caller_role == "worker" &&
    context.now <= 1800000000 &&
    ((context.path == "<root>/reports" || context.path like "<root>/reports/*"))
  };
  ```
- **Unsupported requirements:** content inspection / DLP / format validation on `content`; create-only (`O_EXCL`) or append-only enforcement; parent directory creation (`create_directory` quarantined); files exceeding 65,536 bytes; inode/object confinement (Finding 4).

---

### `git_log` (`git`)

- **Profile:** `configs/tools/git/git_log.json` (`effect: "read"`, `output.max_bytes: 65536`)
- **Pinned contract:** `sha256:05a542520b0e19d6db27beb9b99079ae6a23a44c88145cc2f6eb1bd7da1778e6`
- **Exact input schema (pinned):**
  ```json
  {
    "type": "object",
    "properties": {
      "repo_path": {
        "description": "The path to the Git repository.",
        "type": "string"
      },
      "max_count": {
        "default": 10,
        "description": "Maximum number of commits to show. Must be at least 1.",
        "minimum": 1,
        "type": "integer"
      },
      "start_timestamp": {
        "anyOf": [{"type": "string"}, {"type": "null"}],
        "default": null,
        "description": "Optional: only show commits at or after this time. Omit for no lower bound. Accepts: ISO 8601 format (e.g., '2024-01-15T14:30:25'), relative dates (e.g., '2 weeks ago', 'yesterday'), or absolute dates (e.g., '2024-01-15', 'Jan 15 2024')"
      },
      "end_timestamp": {
        "anyOf": [{"type": "string"}, {"type": "null"}],
        "default": null,
        "description": "Optional: only show commits at or before this time. Omit for no upper bound. Accepts: ISO 8601 format (e.g., '2024-01-15T14:30:25'), relative dates (e.g., '2 weeks ago', 'yesterday'), or absolute dates (e.g., '2024-01-15', 'Jan 15 2024')"
      }
    },
    "required": ["repo_path"]
  }
  ```
  `outputSchema`: `null` (server returns plain `TextContent`).
- **Execution semantics observed (`mcp-git` `2026.12.18`):**
  - Returns plain `TextContent` (`"Commit history:\nCommit: <40-hex>\nAuthor: ...\nDate: ...\nMessage: ...\n\n..."`), newest commit first.
  - When `max_count` is omitted, ScopeLock omits it on the wire (Finding 5: never synthesizes `default: 10`), and the upstream server applies its own default of 10 (returning all 3 commits of `audit-target`).
  - When `max_count: 1` is passed, the server returns only the newest commit (`HEAD`).
- **Authorised resources (demo lab):** `<root>/repos/audit-target`. Denied: `<root>/repos/other`, `<root>/repos/audit-target2`, `../` traversal paths.
- **Primitives and bindings used:**
  - `repo_path`: `constrained`, `abs_path_prefix`, `required: true`.
  - `max_count`: `passthrough`, `type: "int"`, `min: 1`, `max: 100` (optional; `min: 1` matches schema `minimum: 1`).
  - `start_timestamp`: `forbidden` (schema uses unsupported `anyOf`; rejected before dispatch even if `null`).
  - `end_timestamp`: `forbidden` (schema uses unsupported `anyOf`; rejected before dispatch even if `null`).
  - Card verb discloses: `Read Git commit log [max_count: not restricted by ScopeLock (bounded: int 1..100); end_timestamp: never sent; start_timestamp: never sent]`.
- **Unintended effects:**
  - `mcp-server-git` is launched without `--repository`, so it has no built-in repository allowlist: ScopeLock is the sole boundary keeping the agent out of `<root>/repos/other` and other repositories on the host.
  - `abs_path_prefix` on `<root>/repos/audit-target` permits subdirectories inside `audit-target` as `repo_path` (all within the same repository).
  - Running Git reads repository metadata (`.git/config`, refs, objects) inside `repo_path`; untrusted repositories should never be placed inside an authorized folder.
  - **Name-level containment only (Finding 4):** mitigated by the link precondition.
- **Independent verification method (`TestRealTool_Git_GitLog`):**
  - Authorized calls: compare returned commit SHAs against `git -C <root>/repos/audit-target log --format=%H` (all 3 commits when `max_count` omitted; only `HEAD` when `max_count: 1`); verify tap log confirms `max_count` was not synthesized when omitted and audit event has `execution_outcome: "completed"`, `effect: "read"`.
  - Unauthorized calls (`repos/other`, `../other`, `audit-target2`, `start_timestamp`/`end_timestamp` string or `null`, `max_count` out of `1..100` or float/`null`, quarantined `git_commit`/`git_reset`/`git_status`): verify `execution_outcome: "denied"`, `backend_attempted: false`, 0 upstream `tools/call` lines.
  - Drift: mutate `git_log` description in temp tap -> `TOOL_CONTRACT_MISMATCH`, stays disabled after restore, recovers after re-review.
- **Cedar equivalent (`eval/model_cedar.go`, `eval/cedar_abs_path_test.go`):**
  Supported by `CompileCedarPolicies` / `CedarAbsPathPrefixExpr` for `repo_path`; `M3_cedar_jwt_hardened` enforces `max_count` bounds (`1..100`), default non-synthesis, and `forbidden` rejection of `start_timestamp`/`end_timestamp` in `Profile.Extract` before Cedar evaluation:
  ```cedar
  permit(
    principal == Agent::"worker",
    action == Action::"git/git_log",
    resource == Tool::"git/git_log"
  ) when {
    context.audience == "scopelock-lab-gateway" &&
    context.context_id == "ctx-1" &&
    context.caller_role == "worker" &&
    context.now <= 1800000000 &&
    ((context.repo_path == "<root>/repos/audit-target" || context.repo_path like "<root>/repos/audit-target/*"))
  };
  ```
- **Unsupported requirements:** date-range filtering (`start_timestamp`, `end_timestamp` use `anyOf` + free-form date strings and are bound `forbidden`); Biscuit-attenuable numeric caps on `max_count` (NUM deferred per Finding 1); branch/path/author scoping; inode/object containment (Finding 4).

---

### `git_show` (`git`)

- **Profile:** `configs/tools/git/git_show.json` (`effect: "read"`, `output.max_bytes: 65536`)
- **Pinned contract:** `sha256:c649f272ca88bc4fdf7e8a1c5ef34bccce9c312779a8e7bda2a0a74114839e79`
- **Exact input schema (pinned):**
  ```json
  {
    "type": "object",
    "properties": {
      "repo_path": {
        "description": "The path to the Git repository.",
        "type": "string"
      },
      "revision": {
        "description": "The commit to show: a branch, tag, commit SHA or relative revision (HEAD~1). <revision>:<path> shows a file's contents or a directory's listing at that revision",
        "type": "string"
      }
    },
    "required": ["repo_path", "revision"]
  }
  ```
  `outputSchema`: `null` (server returns plain `TextContent`).
- **Execution semantics observed (`mcp-git` `2026.12.18`):**
  - Accepts full refs (`refs/heads/main`) and full 40-hex commit SHAs, returning plain `TextContent` containing commit header (`commit <sha>`, `Author:`, `Date:`, message) and unified diff.
  - Uppercase 40-hex SHAs are canonicalized to lowercase by `git_ref` before forwarding on the wire.
- **Authorised resources (demo lab):** `<root>/repos/audit-target` and explicitly granted `git_ref` values (e.g. `refs/heads/main` and/or specific 40-hex commit SHAs). Denied: `<root>/repos/other`, ungranted commit SHAs/refs, bare branch names (`main`, `HEAD`), relative revisions (`HEAD~1`), `<revision>:<path>`, ranges (`a..b`), reflogs (`@{1}`).
- **Primitives and bindings used:**
  - `repo_path`: `constrained`, `abs_path_prefix`, `required: true`.
  - `revision`: `constrained`, `git_ref`, `required: true` (accepts only `refs/heads/<name>`, `refs/tags/<name>`, or 40-hex SHA; rejects bare names and `:`/`~`/`^`/`..`/`@{`).
  - Card verb: `Show Git commit` with constrained fields `repo_path`, `revision`.
- **Unintended effects:**
  - `mcp-server-git` has no built-in repo allowlist when launched without `--repository`; ScopeLock is the sole boundary against `<root>/repos/other`.
  - A branch ref grant (`refs/heads/main`) tracks whatever commit that branch points to at call time; only a 40-hex SHA pins an immutable commit object.
  - Large commit diffs exceeding `output.max_bytes` (65,536 bytes) execute upstream (`execution_outcome: "completed"`) before the gateway withholds the response (`UPSTREAM_RESULT_DENIED`).
  - **Name-level containment only (Finding 4):** mitigated by the link precondition.
- **Independent verification method (`TestRealTool_Git_GitShow`):**
  - Authorized calls: compare `git_show` output for `refs/heads/main` and an uppercase 40-hex SHA against `git -C <root>/repos/audit-target log` / commit contents; verify tap log confirms lowercase canonical SHA on the wire and audit event has `execution_outcome: "completed"`, `effect: "read"`.
  - Unauthorized calls (`repos/other`, ungranted SHA/tag, `../other`, bare `main`/`HEAD`, `HEAD~1`, `refs/heads/main:README.md`, `@{1}`, `a..b`, missing/`null` `revision`, quarantined `git_diff`/`git_checkout`): verify `execution_outcome: "denied"`, `backend_attempted: false`, 0 upstream `tools/call` lines.
  - Drift: mutate `git_show` description in temp tap -> `TOOL_CONTRACT_MISMATCH`, stays disabled after restore, recovers after re-review.
- **Cedar equivalent (`eval/model_cedar.go`):**
  `abs_path_prefix` on `repo_path` is natively compiled by `CompileCedarPolicies` / `CedarAbsPathPrefixExpr`. `git_ref` is **not yet wired** in `eval/model_cedar.go`'s `CompileCedarPolicies` switch (`default: unsupported primitive`), though its equivalent Cedar clause over canonicalized `context.revision` (from `Profile.Extract`) is a set-membership check identical to `id_set`:
  ```cedar
  permit(
    principal == Agent::"worker",
    action == Action::"git/git_show",
    resource == Tool::"git/git_show"
  ) when {
    context.audience == "scopelock-lab-gateway" &&
    context.context_id == "ctx-1" &&
    context.caller_role == "worker" &&
    context.now <= 1800000000 &&
    ((context.repo_path == "<root>/repos/audit-target" || context.repo_path like "<root>/repos/audit-target/*")) &&
    ["refs/heads/main", "<40-hex-commit-sha>"].contains(context.revision)
  };
  ```
- **Unsupported requirements:** bare branch/HEAD names (`main`, `HEAD`), relative revisions (`HEAD~1`, `HEAD^`), `<revision>:<path>` file/tree lookups (rejected by `git_ref` because `:` and relative operators are disallowed), revision ranges (`a..b`), reflogs (`@{1}`), `git_ref` compilation in `eval/model_cedar.go`, and inode/object containment (Finding 4).
