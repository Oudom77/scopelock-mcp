# Onboarding MCP tools

Run the admin commands as the operator from one ScopeLock workspace. Use a separate working directory per deployment. The gateway and the approval service read the signed registry at startup. Stop them before changing the registry, use one admin writer at a time, and restart both after publishing changes. Restart OpenCode too if a host has cached its tool catalog.

## First setup

Build with `make build` and put the resulting executables on the operator's PATH. For a new workspace, generate the issuer key and local connection secrets once.

```sh
scopelock-admin keygen --dir secrets
scopelock-admin secrets --dir secrets
```

For the bundled lab, `scopelock setup` in a fresh project workspace performs this setup and installs the two pre-reviewed profiles for the local mock. Set any port overrides before setup. The explicit equivalent after key generation is

```sh
scopelock-admin upstream add lab --url http://127.0.0.1:9000/mcp --credential backend.secret --lab-profiles
```

The lab option uses only the embedded definitions and reviewed profiles. Additional live tools require the normal review process. Existing deployments using an unsigned pin file must set up a signed registry and reissue capabilities.

## Guided onboarding (`scopelock-admin add`)

`scopelock-admin add` replaces the five manual registry steps (`upstream add`, `tools discover`, `tools review`, `tools bind`, `tools enable`) with one guided command per upstream while keeping the exact same signed registry, quarantine workflow, and drift protection underneath.

### 5-step walkthrough

1. **Preview with `--dry-run` (optional, changes nothing).** Inspect what an upstream advertises, the deterministic binding proposals, and any unrestricted arguments before touching `state/registry.json`:
   ```sh
   scopelock-admin add fs --stdio "/usr/local/bin/mcp-server-filesystem /workspace/demo" \
     --allow-root /workspace/demo --dry-run
   ```
   Or for a Streamable HTTP server:
   ```sh
   scopelock-admin add lab --url http://127.0.0.1:9000/mcp --credential backend.secret --dry-run
   ```
   HTTP upstreams require `--credential <name>.secret` unless `--allow-anonymous` is explicitly passed (or confirmed during the interactive prompt); anonymous HTTP upstreams are recorded with `allow_anonymous: true` in the signed manifest and highlighted with `ANONYMOUS UPSTREAM (no credential)` during onboarding and review.

2. **Connect and quarantine.** Run `scopelock-admin add` interactively (TTY required). Every discovered tool enters `quarantined` in the signed registry immediately, and a status table is printed:
   ```sh
   scopelock-admin add fs --stdio "/usr/local/bin/mcp-server-filesystem /workspace/demo" \
     --allow-root /workspace/demo --write-approve-file configs/tools/fs/reviewed.json
   ```
   Select the tools to review (`all` or comma-separated names; leave empty to exit with everything quarantined).

3. **Review the definition, proposed bindings, and unrestricted arguments.** For each selected tool, ScopeLock prints the exact fingerprinted definition and JSON Schema (the same data as `tools review`), followed by deterministic binding suggestions labelled `suggestion, not a decision`:
   * Known arguments map to typed primitives (for example `path`/`repo_path` → `abs_path_prefix`, `revision`/`ref` → `git_ref`, `owner`+`repo` → `repo` composite, bounded `head`/`tail`/`max_count` → integer `passthrough`, file `content` → bounded string `passthrough`).
   * Any argument without a confident rule defaults to `forbidden` (never silently `passthrough`). Required unknown or unsupported arguments block approval so the tool stays quarantined.
   * All pass-through and free-text arguments are highlighted in a prominent **`NOT RESTRICTED by ScopeLock`** list.

4. **Supply allowed values and confirm effective authority.** Allowed directory prefixes come from `--allow-root <dir>` or are prompted; ScopeLock never guesses allowed values. Before enabling, ScopeLock prints the effective authority in plain words (tool, `read`/`write` effect, each restricted argument with its allowed values, each unrestricted argument, and forbidden arguments) and requires you to type `yes` or the exact tool name per tool (or `read`/`write` to override the suggested effect before confirming). If `configs/tools/<upstream>/<tool>.json` already exists and differs, interactive mode shows the diff and requires overwrite confirmation while `--approve-file` refuses unless the file matches. Any other input declines the tool and leaves it quarantined. All selected tools are validated and staged before applying; if any enable or policy write fails, every tool enabled in that run is disabled automatically.

5. **Issue a capability or replay non-interactively.** Approved tools are written to `configs/tools/<upstream>/<tool>.json`, bound and enabled via the standard registry commands, and collected into `configs/tools/<upstream>/policy.json`:
   ```sh
   scopelock-admin issue --policy configs/tools/fs/policy.json --out state/task.cap
   ```
   Non-interactive stdin is refused unless `--approve-file <reviewed.json>` is provided (written by `--write-approve-file` or by hand). Every entry in `--approve-file` is re-validated against the live tool definitions, schema rules, and contract hashes; if an upstream contract changes, approval is refused and all discovered tools remain quarantined.

## Tools page

Mission Control includes a read-only **Tools** tab backed by `GET /operator/tools` (behind the same operator and host-UI authentication as `/operator/activity`). It renders directly from the signed registry manifest the approval service already trusts at startup (as of service start; restart to refresh)—never reading unsigned files—and checks runtime drift markers in `state/disabled/` when configured.

- **Status table:** shows each upstream tool's operation (`upstream/tool`), public name, status (`quarantined`, `enabled`, `disabled`, `drifted`, or `reviewed`), effect (`read`/`write`), argument counts, contract hash, and profile digest.
- **Authority / proposed-bindings panel:** selecting a tool displays its authority in the same plain words as `scopelock-admin add`—labelled **Effective authority** for active/reviewed tools and **Proposed bindings (not active)** for quarantined tools—including restricted arguments (with allowed values from the active mission or root policy when available), a prominent **Not restricted by ScopeLock** list for pass-through bounds and free-text `exact` literals, forbidden arguments (`never sent`), and any blocking/unsupported schema reasons.
- **Read-only by design:** no write operations are available from the browser. Approving, binding, or enabling tools always happens from the operator terminal with `scopelock-admin add <upstream> --tools <tool>` (and `scopelock-admin tools disable <upstream/tool>` first for a drifted tool). Upstream-derived text is sanitized against control and bidi characters and rendered as plain text (`textContent`), never raw HTML.

## Connect a server

Choose one transport per upstream. The following examples use a local echo fixture and an illustrative Streamable HTTP endpoint.

```sh
scopelock-admin upstream add demo --stdio "/absolute/path/to/mock-security-server --log /tmp/demo-calls.jsonl"
scopelock-admin upstream add team --url https://mcp.example.invalid/mcp --credential team.secret
```

* Use a stable lowercase upstream name containing letters, digits, dots, hyphens or underscores. Avoid double underscores and trailing underscores. Operations use `upstream/tool`. The agent sees `upstream__tool`, with short names reserved for the original lab. Tool names are case-sensitive. The combined public name is limited to 128 bytes.
* HTTP upstreams require `--credential <name>.secret` unless `--allow-anonymous` is explicitly set (reviewed, signed in `state/registry.json` as `allow_anonymous: true`, and surfaced on `upstream add`, `tools review`, `tools bind`, and `scopelock-admin add` output). For stdio upstreams, omit `--credential` if unauthenticated (isolation relies on OS exec permissions under Threat Model A). Otherwise provision a private file such as `secrets/team.secret` using the connection secret format. Supply only its basename. The gateway and discovery client pass it as an HTTP bearer token or as `MCP_TOKEN` for stdio. Never include credentials in the URL, command, profile, grant, or tool arguments. The command and endpoint are visible in the signed manifest.
* A stdio command is a program followed by whitespace-separated literal arguments. There is no shell expansion or embedded quoting. Prefer absolute executable paths. Use a trusted launcher for more complex configurations. Child processes receive PATH and the optional named credential. A new process can start for discovery, notifications and each call. Only run trusted executables with appropriate OS isolation. Quarantine prevents agent tool calls but starting a program already executes its code. Keep signing keys and unrelated files inaccessible to that process.
* Use HTTPS for remote traffic. HTTP redirects, URL user info, query strings and fragments are rejected. Catalog discovery is bounded to four pages and 512 tools per upstream. Server identity includes the configured transport, endpoint or argv, credential reference and upstream name. Pinning detects advertised definition changes. It cannot detect a replaced executable or changed implementation advertising an identical contract.

## Discover, review, bind and enable

```sh
scopelock-admin tools discover demo
scopelock-admin tools list
scopelock-admin tools review demo/scan
```

Discovery calls MCP `tools/list`. New tools enter quarantine immediately. Agents cannot see or invoke them. Review prints the name, title, description, input and output schemas, annotations and fingerprint, followed by the proposed profile. Metadata and icons are excluded from the fingerprint and stripped before exposure. Treat all upstream text as untrusted.

Edit `configs/tools/demo/scan.json`. Review creates this file when absent and preserves existing work. Compare any existing profile with the new preview, including the contract hash. Confirm the effect, output byte limit, card verb and all fields. Each suggested binding starts as `UNREVIEWED`. For the echo fixture the reviewed `arguments` object could be

```json
{
  "target": {"bind":"constrained","primitive":"cidr","required":true},
  "ports": {"bind":"constrained","primitive":"int_set","required":true},
  "flags": {"bind":"constrained","primitive":"exact","required":true}
}
```

```sh
scopelock-admin tools bind demo/scan
scopelock-admin tools enable demo/scan
scopelock-admin tools list
```

Binding validates the reviewed file and saves the review in the signed manifest. Enabling checks the file still matches. A working copy edit alone has no effect on a running service. Every argument needs an explicit binding. Keep tools with unsupported schemas or arguments quarantined. Constrained fields generally become mandatory even when the upstream treats them as optional. Formats guide suggestions. Constraints come from the reviewed bindings. Worker credentials reserve `grant_id` and `capability`.

### Input schema keyword classification

ScopeLock classifies every JSON Schema keyword in a tool's `inputSchema` explicitly and fails closed on anything unlisted. Contract fingerprints still hash the full original `inputSchema` (descriptive keywords and `default` included), so any change triggers drift.

| Class | Keywords | Load-time & runtime rule |
| --- | --- | --- |
| **Descriptive** | `$schema` (string), `title`, `description`, `format`, `examples` (array), `$comment` | No effect on validation. Accepted at any schema nesting level after basic type checks. Still covered by the contract fingerprint. |
| **Validating (enforced by gateway)** | `type`, `properties`, `items`, `required`, `additionalProperties` (`false` only), `enum` (strings), `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `maxLength`, `minItems`, `maxItems` | Accepted only where the gateway enforces the constraint itself with a profile bound at least as strict as the schema's; otherwise refused at load. `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum` require an integer `passthrough` (`type: "int"`) property with schema `type: "integer"` and exact integer bounds within `[-(2^53-1), 2^53-1]` (no float rounding). `maxLength` requires a string `passthrough` (`type: "string"`) with `max_len <= maxLength`. `enum` requires a constrained `enum` or string `passthrough` whose profile `enum` is a non-empty subset of the schema's. `minItems`/`maxItems` are accepted only on array `int_set` properties when enforced (`minItems <= 1`, `maxItems >= 64`). |
| **`default`** | `default` | Accepted only as documentation. The gateway never fills defaults in: absent stays absent in the forwarded call, and explicit `null` is rejected. A constrained argument whose schema declares `default` must have `required: true` in the profile or load fails (no silent default authority). |
| **Validating on constrained strings** | `minLength` | Accepted as a non-negative safe integer on a top-level string property bound directly to a constrained primitive. ScopeLock checks the character count of both the supplied and forwarded strings. |
| **Unsupported** | `anyOf`, `oneOf`, `allOf`, `$ref`, `$dynamicRef`, `$recursiveRef`, `$defs`, `definitions`, `pattern`, `const`, `not`, `if`, `then`, `else`, `multipleOf`, `uniqueItems`, `contains`, `prefixItems`, `minProperties`, `maxProperties`, `propertyNames`, `patternProperties`, `dependencies`, `dependentRequired`, `dependentSchemas`, `unevaluatedProperties`, `unevaluatedItems`, and any unlisted keyword | Refused at load at every nesting level, **except** inside a top-level property bound as `forbidden`. Because the gateway rejects any call that includes a `forbidden` property, its schema shape cannot affect what the gateway accepts. |

Integer bounds above `2^53-1` (`9007199254740991`) or below `-(2^53-1)` (`-9007199254740991`), floats, and scientific-notation literals are refused in both `inputSchema` and profile `passthrough` integer `min`/`max` specs.

| Input | Binding guidance |
| --- | --- |
| IP address, target or host | Use `cidr` for IP literals. Approve addresses or scoped networks. |
| Integer ports | Use `int_set` for arrays. Keep `"type":"int"` on a scalar port. Values are 1–65535. |
| Port list string | Use `port_list` for comma-separated decimal ports or inclusive ranges such as `80-90,443`. Spaces are allowed beside commas. Each request and allowed set is limited to 64 items and 1024 ports before deduplication. Every requested port must be approved. |
| Path (relative) | Use `path_prefix` only for compatible relative paths. |
| Path (absolute POSIX) | Use `abs_path_prefix` for canonical absolute POSIX paths (single leading `/`, no trailing `/`, no `//`, no `.` or `..` segments, printable ASCII only, no `\`, `%`, or `~`, no leading/trailing spaces in segments, ≤1024 bytes, ≤32 segments; `/` itself is forbidden). Containment is case-sensitive and segment-aligned (`/lab/ev` does not cover `/lab/evidence`). |
| HTTP(S) URL | Use `url_prefix` to approve sites such as `http://127.0.0.1:18200/` or paths such as `https://docs.lab.invalid/api/`. Onboarding suggests this binding for string fields named `url` or `uri` or with either format. The operator chooses the binding and allowed prefixes. |
| Fixed string modes | Use `enum` with a reviewed `"enum":["fast","slow"]` allowlist. A grant can select a subset. |
| DNS host | Use `hostname`. Names normalize to lowercase IDNA ASCII, up to 32 labels. IPs and wildcard call arguments are rejected. A grant for `*.example.org` covers descendants and excludes the apex. |
| Literal flags or a free-form string | Use `exact` for byte equality of the decoded UTF-8 string. Case, whitespace and Unicode composition matter. Review the entire full-mode card. |

For `url_prefix`, the scheme, lowercase host, and effective port must match exactly. The gateway compares hosts without DNS resolution. Path matching is case-sensitive. A prefix ending in `/` covers paths starting with that prefix. Other prefixes cover the exact path and descendants at a slash boundary. For example, `/api` covers `/api` and `/api/x` but excludes `/apiX`. An empty path becomes `/`. A request query is forwarded unchanged and ignored for matching. Allowed prefixes cannot contain queries. Delegation applies the same matching rule to every child prefix.

**Name-level path claim (`abs_path_prefix`).** `abs_path_prefix` restricts path *names* lexically, not underlying file objects. Symlinks and hard links already inside a granted folder can reach files outside it. Operators must use a trusted-initialised folder with no cross-boundary links, and should also confine the upstream server independently (for the filesystem server, configure its own allowed-directories list).

**Known limitation and disadvantage.** ScopeLock cannot interpret shell syntax, flag combinations or the downstream effects of a command. The scaffolder suggests `exact` for free-form strings, including flags and commands. A free-form command or shell argument requires an explicit `exact` binding. A separate mode with a fixed set of choices still uses `enum`. Name and description heuristics cannot identify every such argument. Review the actual semantics yourself. Even one approved literal can have dangerous effects. Leave the tool quarantined if you cannot safely approve an entire value. The fixture's `run_command` only echoes JSON and never runs the supplied text.

### Reviewed `forbidden` and bounded `passthrough` bindings

`scopelock-admin tools review` always scaffolds `UNREVIEWED` bindings with constrained/exact suggestions and never defaults to `forbidden` or `passthrough`. Operators may explicitly write either binding in a reviewed profile when needed (and omit those fields from `card.fields`, which lists only constrained fields):

* **`bind: "forbidden"`** excludes an optional property of any schema shape (including unsupported keywords such as `anyOf` or nested objects/arrays). The gateway rejects any call that includes a forbidden property before dispatch (0 upstream calls). Binding a schema-required property as `forbidden` is refused at review time. Review output and approval cards list forbidden arguments as `never sent`.
* **`bind: "passthrough"`** forwards an argument without Biscuit scope constraints — **pass-through values are not restricted by ScopeLock** beyond static type and bounds checks. Every pass-through binding requires explicit bounds matching its schema type:
  * `type: "int"` (schema `"integer"`): explicit `min` and `max` (`min <= max`) within the schema's own bounds (`minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`) and `[-(2^53-1), 2^53-1]`.
  * `type: "string"` (schema `"string"`): explicit `max_len` in `1..65536` (and `<= maxLength` when declared). String properties with a schema `enum` still require a reviewed subset `enum` allowlist.
  * `type: "bool"` (schema `"boolean"`): allowed with no extra bounds.
  * Arrays, objects, and command/shell/script fields stay refused as `passthrough` (command fields require `constrained` with `exact`).

Review output (`tools bind`) and approval cards explicitly mark pass-through arguments as `not restricted by ScopeLock (bounded: …)` and forbidden arguments as `never sent`. Both bindings and their bounds are covered by the profile digest and the signed registry manifest: tampering with any bound in `state/registry.json` causes gateway startup to fail closed, and changing a bound in a new review invalidates previously issued capabilities.

## Grant access

The launcher starts the bundled mock only for the local `lab` endpoint configured with `backend.secret`. Run external HTTP servers separately. The gateway starts stdio programs itself.

Enabling exposes the tool for requests. Each call still requires a covering Biscuit grant. The OpenCode adapter creates proposals from validated canonical arguments. Review each upstream, operation, constraint, expiry and delegation limit. Unknown primitives block approval. A full card shows the complete scope and disables partial edits.

Submitting an edit does not issue a grant. Review the updated card and approve its new digest separately. The issuer requires full review when an edit exceeds the active mission, or the agent's original request for a first mission. Expanding a mission preserves its existing grants. The administrator ceiling applies throughout.

For the normal launcher, update the maximum policy in `configs/root-policy.json` before starting `scopelock opencode`. Use `tools list` to obtain the operation, status, public name, profile digest and contract hash in that order. Replace the two placeholders below. With a custom registry, omit the old lab selections unless the corresponding reviewed lab profiles are enabled.

```json
{
  "audience": "scopelock-lab-gateway",
  "ttl": "30m",
  "grants": [{
    "tool": {"upstream": "demo", "tool": "scan"},
    "profile": "REPLACE_WITH_PROFILE_DIGEST",
    "contract": "REPLACE_WITH_CONTRACT_HASH",
    "constraints": {
      "target": {"primitive":"cidr","values":["192.0.2.1/32"]},
      "ports": {"primitive":"int_set","values":["80","443"]},
      "flags": {"primitive":"exact","values":["-demo"]}
    }
  }]
}
```

For static access, `scopelock-admin issue --policy configs/root-policy.json --out state/task.cap` signs the specified grants. The MCP management calls accept the same independent grants array. For a dynamic rehearsal request `demo__scan` with `{"target":"192.0.2.1","ports":[443],"flags":"-demo"}`. Changing the flags, host or port outside this ceiling must leave the echo log unchanged. Review, bind and enable `lookup` and `mode` separately. Their suggested primitives are `hostname` and `enum`. Leave `run_command` quarantined unless you have reviewed and confirmed `exact` for `command`. Add each permitted operation separately to the policy.

## GitHub example

Use a fresh workspace with the built binaries in `bin/` and the issuer keys from first setup. Set `fixture` to the bundled GitHub directory in your source checkout. Compare the review preview and contract hash with the bundled profile before replacing the generated scaffold. The stdio fixture reads only in-memory files. Generate a disposable token locally and keep it out of the shell environment.

```sh
fixture=/absolute/path/to/scopelock-mcp/configs/tools/github
(umask 077 && set -C && openssl rand -hex 32 > secrets/github.secret)
scopelock-admin upstream add github --stdio './bin/mock-github-server --log state/github-calls.jsonl' --credential github.secret
scopelock-admin tools discover github
scopelock-admin tools review github/get_file_contents
# After comparing the preview and pin with "$fixture/get_file_contents.json"
cp "$fixture/get_file_contents.json" "$fixture/policy.json" configs/tools/github/
scopelock-admin tools bind github/get_file_contents
scopelock-admin tools enable github/get_file_contents
scopelock-admin tools list
scopelock-admin issue --policy configs/tools/github/policy.json --out state/task.cap
```

Discovery quarantines all four tools. Enable only the read. Leave both writes and `search_code` quarantined. The fixture's search pagination schema uses `maximum` on a constrained integer field (only integer pass-through bindings enforce numeric schema bounds). Repository-scoped search would also need a dedicated query qualifier validator.

Try `github__get_file_contents` with `{"owner":"acme","repo":"site","path":"docs/README.md","ref":"refs/heads/main"}`. The `repo` composite lowercases owner and name. The `path_prefix` grant covers `docs` and its descendants, case-sensitively. The fixture defaults an omitted ref to `refs/heads/main`, but the reviewed profile **requires an explicit ref**. Missing refs and bare names are denied. The `git_ref` grant allows only that branch, `refs/tags/v1` and the full SHA in `policy.json`. A denial adds no line to `state/github-calls.jsonl`.

**Real GitHub repositories.** ScopeLock checks the requested path against the allowed prefix. If the server follows a symlink under `docs/`, it can return a file outside that directory. Verify the server’s symlink handling before relying on this grant for isolation.

`manifest.json` is a review snapshot including the upstream command and credential filename. Always generate the signed registry locally. Run `GOPROXY=off go test -count=1 ./tests/github` with cached dependencies to replay the example offline. For the integration branch, run `tests/github/config_only_test.sh generic` to check changed paths.

## Drift, retirement and trust

A changed or missing definition disables just that tool. The gateway checks notifications and rechecks the live definition on the call session before dispatch. Runtime disablement is recorded under `state/disabled/` by profile digest and survives restoration of the previous definition. To re-review an enabled entry after a runtime disablement, first record the disable action in the signed registry. If discovery already recorded it as disabled, proceed to rediscovery.

```sh
scopelock-admin tools disable demo/scan
scopelock-admin tools discover demo
scopelock-admin tools review demo/scan
# Compare and edit the working profile, then bind and enable again.
```

A new review increments that operation's policy version. Update its ceiling entry and reissue its grants. Other tools keep their original identities. To retire a tool use `tools disable demo/scan` followed by `tools remove demo/scan`. To retire a whole server use `scopelock-admin upstream remove demo`. Keep the version history in the registry even when reusing a name.

The first upstream addition generates an independent Ed25519 admin key pair under `secrets/registry-admin/`. Only the admin needs its `issuer.key`. The approval service uses the separate Biscuit issuer key. Protect the admin public key and `latest` checkpoint against replacement and rollback independently of `state/registry.json`. Give the gateway read-only access to these trust files, the issuer public key, the manifest and its required transport credentials, plus write access for disable markers. A missing or mismatched checkpoint, signature or key stops startup. An interrupted two-file update may require restoring the latest matching, trusted publication. Never recreate the checkpoint from an untrusted manifest. Rolling back the entire trust store is outside this protection.
