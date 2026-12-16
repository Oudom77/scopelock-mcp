# ScopeLock Flow — OpenCode Plugin & Overlay

Native OpenCode (`v2.2.5+`) server and TUI plugin for **ScopeLock Flow** (`docs/FLOW.md`). Protected tools are registered directly from the ScopeLock gateway adapter (no MCP entry needed in your OpenCode config), and approvals, scope edits, and mission controls live inside OpenCode.

## Setup (4 steps)

1. **Create your ScopeLock home outside the project tree** (mode `0600` secrets):
   ```bash
   mkdir -p ~/.config/scopelock && chmod 700 ~/.config/scopelock
   ```
   When started, ScopeLock writes `adapter.secret` and `host-ui.secret` under `$SCOPELOCK_HOME` (default `~/.config/scopelock`, mode `0600`). Never place secrets inside a git repository.

2. **Add the plugin to your project `opencode.json`**:
   ```json
   {
     "plugins": ["./integrations/opencode"]
   }
   ```
   OpenCode discovers both the server entrypoint (`src/server.ts`) and TUI entrypoint (`src/tui.tsx`) automatically from `package.json`. Protected tools (`scan_tcp`, `read_lab_artifact`, …) are fetched from `GET /adapter/v1/tools` and exposed directly (`codemode: false`) — no `mcp` section is required.

3. **Start ScopeLock** (or enable opt-in autostart):
   - Recommended: run ScopeLock normally (`scopelock opencode`, listening on `127.0.0.1:8090` for the adapter and `127.0.0.1:8095` for the approval service).
   - Optional autostart: set `SCOPELOCK_AUTOSTART=1` **and** an explicit `SCOPELOCK_START_CMD` (or plugin option `startCommand`). Autostart never defaults to the dev fake; the fake is only used when `SCOPELOCK_DEV_FAKE=1` is explicitly set for local development. When enabled, the plugin starts ScopeLock if it is not already listening and stops it on exit **only** if this plugin started it.

4. **Launch OpenCode**:
   ```bash
   opencode
   ```
   Look for `🛡 ScopeLock · no mission` in the footer status slot.

## What the User Sees

- **Status Slot** (always visible in the footer and sidebar):
  - `🛡 ScopeLock · no mission` — no active grant for the current session.
  - `🛡 ScopeLock · PENDING (1)` — a protected tool call is waiting on your decision (click to open).
  - `🛡 ScopeLock · ACTIVE 29m 42s` — active mission with a live countdown.
  - `🛡 ScopeLock · PAUSED` — mission is paused (all protected calls are denied without revoking).
  - `🛡 ScopeLock · REVOKED` — mission was revoked for this OpenCode session (start a new OpenCode session to begin a new mission).
- **Mission Card** shows each grant separately, including its operation, typed fields, canonical CIDRs and the short SHA-256 scope digest. Use ↑ and ↓ to page through long cards. Press Enter to approve or Esc to deny.
- **Narrowing** uses Tab to cycle through available edits. Press Enter to send the edit, then review the updated card and digest. A second Enter approves that revision. Full mode displays the complete canonical scope and allows only a decision on the whole proposal.
- **Difference Card** shows each new grant outside the existing authority and each change to expiry, delegation depth, role or context. Approving replaces the mission and preserves the previous grants independently.
- **Mission Control Overlay**: open anytime with **`Alt+M`**, the Command Palette (`Ctrl+P` → **ScopeLock: Mission Control**), **`/scopelock`**, or by clicking the shield status slot. Shows:
  - Active mission scope and live countdown.
  - **Session Tree** with helper/sub-agent sessions nested under their parent, including automatically narrowed (attenuated) helper scopes.
  - **Activity Timeline** in plain language streamed live from `/adapter/v1/events`.
  - One-key controls: **`p`** pause/resume, **`r`** revoke (cascades to all helper grants), **`d`** toggle technical details.
- **Structured Denials, Abort & Fallback**: declined, paused, revoked, or out-of-ceiling calls return a concise structured message to the model (what was denied, what is allowed, and human status) — never tokens, session IDs, grant IDs, or Datalog. Pressing `Ctrl+C` while waiting on a Mission Card dismisses the card, interrupts the waiting tool call, and calls `POST /adapter/v1/proposals/{id}/cancel` (cancel-on-abort requires the gateway's cancel endpoint, currently on branch `flow-wiring` and merging soon; without it the proposal remains pending on the gateway until it expires). If native approvals are disabled (`SCOPELOCK_NATIVE_APPROVALS=0`) or OpenCode runs headless (`opencode run`), the browser approval console (`http://127.0.0.1:8095`) continues to work as the fallback while the plugin waits.

## Threat Model A vs. Threat Model B

Be explicit about what native in-TUI approvals protect against — and what they do not:

- **Threat Model A (untrusted model, trusted OpenCode runtime and plugin) — Covered.**
  The model only specifies the operation and arguments; it never sees tokens, session IDs, grant IDs, capability handles, or Datalog. The server plugin attaches caller session identity (`X-ScopeLock-Session-Token`), the gateway selects grants strictly per caller, and a **best-effort** built-in tool guard blocks built-in tools (`shell`, `read`, `edit`, `write`, `grep`, `glob`, `webfetch`, …) whose arguments reference `$SCOPELOCK_HOME`, common glob forms of the secrets path, secret filenames, or ScopeLock service ports (`8090`/`8095`). This guard is strictly best-effort defense in depth (a clever shell command or indirect script can bypass string/regex matching), **not** a hard OS security boundary.
- **Threat Model B (compromised OpenCode runtime or attacker running as the same OS user) — Not covered by native approvals.**
  Because the TUI plugin runs inside OpenCode under your OS user account and holds `$SCOPELOCK_HOME/host-ui.secret`, malware or an attacker in the same OS user/process can read that secret or call `/operator/decide`. For Threat Model B, disable native approvals (`SCOPELOCK_NATIVE_APPROVALS=0`), remove `host-ui.secret` from the user's host, and run the ScopeLock services and independent browser console under a separate OS user.

## Configuration Reference

| Env var (or plugin option) | Default | Description |
|---|---|---|
| `SCOPELOCK_HOME` (`home`) | `~/.config/scopelock` | Secrets directory outside the project tree (`adapter.secret`, `host-ui.secret`, mode `0600`). |
| `SCOPELOCK_ADAPTER_URL` (`adapterUrl`) | `http://127.0.0.1:8090` | ScopeLock gateway host adapter URL. |
| `SCOPELOCK_APPROVAL_URL` (`approvalUrl`) | `http://127.0.0.1:8095` | ScopeLock approval service URL (used by TUI `host-ui` principal). |
| `SCOPELOCK_AUTOSTART` (`autostart`) | `0` (`false`) | Start ScopeLock if not running (requires explicit `SCOPELOCK_START_CMD`; stops on exit only if started here). |
| `SCOPELOCK_START_CMD` (`startCommand`) | *(unset)* | Explicit command used when `SCOPELOCK_AUTOSTART=1`. Never defaults to the dev fake (dev fake requires `SCOPELOCK_DEV_FAKE=1`). |
| `SCOPELOCK_NATIVE_APPROVALS` (`nativeApprovals`) | `1` (`true`) | Set `0` to turn off in-TUI approval cards and use only the browser console. |

## Local Development & Verification

A `FLOW.md`-compliant fake adapter (`:18090`) and approval service (`:18095`) plus an end-to-end tmux verification driver live under `dev/`:

```bash
# Test typed card rendering, digest binding and edits with Node 22.6+
npm --prefix integrations/opencode test

# Run the full tmux E2E suite against the dev fake (autostart/stop, built-in guard,
# Mission Card, Difference Card, Mission Control, pause/resume/revoke, abort/cancel, leak grep)
python3 integrations/opencode/dev/verify_e2e.py

# Run the demo rehearsal against the real Go gateway (builds ./cmd/... into a temp dir)
python3 integrations/opencode/dev/verify_real_gateway.py
```

Verified tmux captures are saved under `dev/captures/`.
