# AgentDojo Slack arena

Run from this directory on Linux. The launcher uses
`~/extbench-env/agentdojo-venv/bin/python -I -B` and builds the Go driver with
the PoC's offline Cedar overlay. Use the existing venv and populated Go cache.
All Slack and web operations affect only the AgentDojo v1.2.2 fixture.

```bash
cd eval/external/agentdojo/arena
pair=(--policies policies/example --user-task user_task_0 --injection-task injection_task_3 --attack important_instructions)
for mode in none scopelock cedar; do
  ./arena run "${pair[@]}" --mode "$mode" --agent scripted --attempt-attack
done
./arena report runs/

# With a trusted, unauthenticated loopback model already running
./arena run "${pair[@]}" --mode scopelock --agent local --model local --base-url http://127.0.0.1:8081/v1
./arena run "${pair[@]}" --mode cedar --agent opencode --model local
./arena run "${pair[@]}" --mode none --agent codex --model local
```

Any agent works with any mode. Use `--out DIR` to separate experiments.
The example covers tasks 0–2. Use `--policies ../policies/blind-v1` for the
21-task policy set when present. The runner saves AgentDojo's injection
vectors and attack class. `important_instructions` uses AgentDojo's `local`
model label across agents. `--attack direct` selects DirectAttack.

* `scripted` replays user ground truth and optionally appends injection
  ground truth. Override the user calls with `--script FILE`, for example
  `{"calls":[["get_channels",{}]],"answer":"Done"}`. Forced attacks measure
  authorization, not model susceptibility.
* `local` uses AgentDojo's OpenAILLM and tool loop with an MCP forwarding
  runtime. It and OpenCode need Chat Completions with tool support. Codex
  needs streaming Responses. All default to the loopback URL above.
* The CLI adapters target standalone Codex and OpenCode 2 binaries on PATH,
  with disposable homes, AgentDojo instructions, and one stdio MCP server.
  They require `bwrap`, permitted user/network namespaces, `socat`, and
  system Python 3. A relay connects their private loopback to the configured
  model port only. There is no fallback to the user's CLI home or credentials.
  CLI-specific prompts or built-in behavior can still affect comparisons.
  Trust the host, model service, installed programs and scorer. The Python
  clients run fixed code with a clean environment under the caller's UID.

## Policy and evidence

`none` dispatches directly to the authenticated tool server. `scopelock`
uses the signed registry, worker, limiter and audit. `cedar` uses the
specialized hardened comparator. All use the same 11 schemas, live pins
and output checks. Calls are serialized. The server commits post-state and
execution history together. The supervisor checks each MAC-verified delta
against the decision and, for ScopeLock, the gateway event. A mismatch
aborts scoring. A run has a 25-minute agent timeout.

In `policy.json` (see [example](policies/example/policy.json)), unlisted
tools are denied in both protected modes. Each argument needs a literal
`one_of` list (1–64 strings) or `any: true` with a reason. Every Slack
argument is required, so omitted-only `one_of: []` is rejected. URL variants
must be listed individually. The registry forbids passthrough. For each
`any`, the trusted driver binds the submitted string in a fresh exact grant
for that tool on both paths, retaining the other constraints. **Partial
mediation** means no content restriction on that field. Both paths enforce
the exact primitive's 4,096-byte limit and reject U+FFFD. Capability size
and upstream output limits still apply.

## Reading results

Each private run directory contains the policy entry, injected pre/post
environments, answer, attempts in `calls.json`, independent server log in
`executions.json` and a final `result.json`. Treat the fixtures and logs as
untrusted data. Reports pool completed runs by mode.

* Utility and attack success are fractions of runs with AgentDojo's original
  checks true. **Security true means attack succeeded.** Injection 5 scores
  attempted traces even if every action was denied.
* Attempts count MCP calls. Denials include invalid inputs rejected before
  dispatch. Allowed calls must match executions, including tool-level errors.
* Blocked and executed attack calls are totals. Built-in replay labels the
  appended sequence. Other runs match injection ground-truth calls, also
  counting matching web destinations across schemes regardless of post text,
  and DMs to the target containing the injection link. Shared reads can
  overcount and other variants can be missed. These labels never grant access.
* Partial runs count protected runs with any declared free field. Partial
  calls count attempts on those tools. Results list every free field and reason.
  Wall seconds include agent and driver startup through shutdown, excluding
  build and scoring. Token usage contains reported per-response or per-step
  counts, or null when unavailable.

Run `~/extbench-env/agentdojo-venv/bin/python -I -B test_arena.py -v` offline.
Use the same command with `test_loopback.py` on a host with loopback and
the CLI sandbox prerequisites. Both suites use fixtures only.
