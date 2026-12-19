# First implementation batch: decision (2026-12-19)

Status: lead decision under the user's mission brief of 2026-12-19. The
eight-primitive expansion is still not approved. No security finding is waived.

## Tools selected first (security-assessment workflow, local lab only)

Chosen for evidence access, log inspection, report writing and repository
audit, from servers that are already independently implemented
(`modelcontextprotocol/servers`, sources in `extbench-src/`):

| Tool | Effect | Argument handling |
|---|---|---|
| filesystem `read_text_file` | read | `path`: absolute path subtree. `head`, `tail`: optional integers, passed through with bounds |
| filesystem `list_directory` | read | `path`: absolute path subtree |
| filesystem `write_file` | write | `path`: absolute path subtree (reports folder only). `content`: free text, passed through with a size cap, **not** restricted |
| git `git_log` | read | `repo_path`: absolute path subtree. `max_count`: optional integer, passed through with bounds. `start_timestamp`, `end_timestamp`: forbidden |
| git `git_show` | read | `repo_path`: absolute path subtree. `revision`: git ref |

## What these tools actually require

Checked against their real input schemas (`docs/research/real-mcp/servers.json`):

1. **Schema compatibility (part of OPT's A3 schema widening).** All five
   schemas carry descriptive keywords (`$schema`, `title`) and validating
   keywords (`minimum`, `maximum`, `default`, `anyOf`). Today the loader
   rejects them. Needed now.
2. **Absolute path subtree.** Every path argument is absolute. The existing
   `path_prefix` is repository-relative. Needed now.
3. **Optional *constrained* arguments (rest of OPT).** Not needed: every
   constrained argument above is schema-required. Optional arguments are
   pass-through or forbidden. Deferred.
4. **Collection rules (COL).** Not needed: no selected tool restricts a list
   (`read_multiple_files`, `git_add` are not selected). Deferred, with its
   COL-Q gate kept open.
5. **Numeric limits (NUM).** Not needed. Stays disabled until blocker 1
   (overflow and numeric representation) is independently reviewed.

So the first batch is **schema compatibility plus an absolute path subtree
rule**, not `{OPT, COL}` or `{COL, NUM}`. The cost-benefit ranking
(`cost-benefit.md`) stays valid for later batches. This choice follows the
selected tools' needs, not coverage counts.

## Findings and how this batch treats them

| Finding | Kind | Treatment now |
|---|---|---|
| 1 Numeric overflow | NUM-specific | Excluded: NUM not implemented or enabled. Pass-through integers keep the existing strict integer checks and must not be scaled. |
| 2 URL semantics | URL-specific | Excluded: no URL primitive. |
| 3 Authorization timeout | Shared | Fixed first: one deadline for the whole authorization, failing closed (task `sec-deadline`). |
| 4 Hard-link escape | Path-specific | **Name-level claim only.** The absolute path rule restricts path *names* lexically. It does not claim object containment: a hard link or symlink already inside the granted folder can reach a file outside it. The lab is initialised by a trusted script with no cross-boundary links, checked before each demo, and the agent has no tool that creates links. Stated as a limitation wherever the tool is documented. |
| 5 Defaults on replay | Shared | Fixed with schema compatibility: the gateway never fills in defaults. Absent stays absent in the forwarded bytes, and extraction of the forwarded arguments must equal extraction of the original (round-trip test). |
| 6 Execution evidence for reads | Shared | Fixed first: a durable completion record for every call, reads included, separate from state changes and from unknown delivery (task `exec-evidence`). |

## Free-text arguments

`write_file.content` is not authorised by content. A grant for `write_file`
means "may write any text up to the cap into these paths". Cards and docs say
so. That is approval-required territory, not autonomous auto-grant.
