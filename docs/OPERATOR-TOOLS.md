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

## Connect a server

Choose one transport per upstream. The following examples use a local echo fixture and an illustrative Streamable HTTP endpoint.

```sh
scopelock-admin upstream add demo --stdio "/absolute/path/to/mock-security-server --log /tmp/demo-calls.jsonl"
scopelock-admin upstream add team --url https://mcp.example.invalid/mcp --credential team.secret
```

* Use a stable lowercase upstream name containing letters, digits, dots, hyphens or underscores. Avoid double underscores and trailing underscores. Operations use `upstream/tool`. The agent sees `upstream__tool`, with short names reserved for the original lab. Tool names are case-sensitive. The combined public name is limited to 128 bytes.
* For an anonymous server, omit `--credential`. Otherwise provision a private file such as `secrets/team.secret` using the connection secret format. Supply only its basename. The gateway and discovery client pass it as an HTTP bearer token or as `MCP_TOKEN` for stdio. Never include credentials in the URL, command, profile, grant, or tool arguments. The command and endpoint are visible in the signed manifest.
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

Binding validates the reviewed file and saves the review in the signed manifest. Enabling checks the file still matches. A working copy edit alone has no effect on a running service. Every argument needs an explicit binding. Keep tools with unsupported schemas or arguments quarantined. Constrained fields generally become mandatory even when the upstream treats them as optional. The supported input schema keywords are `type`, `properties`, `required`, `additionalProperties` (false), `items`, string `enum`, `format`, `title` and `description`. Formats guide suggestions. Constraints come from the reviewed bindings. Unsupported keywords anywhere in the schema block binding. Worker credentials reserve `grant_id` and `capability`.

| Input | Binding guidance |
| --- | --- |
| IP address, target or host | Use `cidr` for IP literals. Approve addresses or scoped networks. |
| Integer ports | Use `int_set` for arrays. Keep `"type":"int"` on a scalar port. Values are 1–65535. |
| Path | Use `path_prefix` only for compatible relative paths. |
| Fixed string modes | Use `enum` with a reviewed `"enum":["fast","slow"]` allowlist. A grant can select a subset. |
| DNS host | Use `hostname`. Names normalize to lowercase IDNA ASCII, up to 32 labels. IPs and wildcard call arguments are rejected. A grant for `*.example.org` covers descendants and excludes the apex. |
| Literal flags or a free-form string | Use `exact` for byte equality of the decoded UTF-8 string. Case, whitespace and Unicode composition matter. Review the entire full-mode card. |

**Known limitation and disadvantage.** ScopeLock cannot interpret shell syntax, flag combinations or the downstream effects of a command. The scaffolder suggests `exact` for free-form strings, including flags and commands. A free-form command or shell argument requires an explicit `exact` binding. A separate mode with a fixed set of choices still uses `enum`. Name and description heuristics cannot identify every such argument. Review the actual semantics yourself. Even one approved literal can have dangerous effects. Leave the tool quarantined if you cannot safely approve an entire value. The fixture's `run_command` only echoes JSON and never runs the supplied text.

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

Discovery quarantines all four tools. Enable only the read. Leave both writes and `search_code` quarantined. The fixture's search pagination schema uses an unsupported `maximum` keyword. Repository-scoped search would also need a dedicated query qualifier validator.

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
