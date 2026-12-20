# Conventional MCP gateway comparison on the Kali mission

Run from the repository root on a Linux host with Python 3.10 or later and the Kali mission prerequisites. The runner needs permission to create the mission namespace and bind two local ScopeLock ports. [Mission prerequisites](../MISSION-KALI.md#prerequisites)

```bash
scripts/mission/conventional-compare.sh
```

Use `--gateway-port` and `--approval-port` if the default loopback ports 18090 and 18095 are occupied. The script prints the exact evidence directory under `eval/conventional/results/`. Its exit status is nonzero if a case, independent evidence check, or setup step fails. The directory contains a measured `comparison.md` once case collection begins. The measured run from 2026-12-20 is kept in [docs/evidence/conventional-comparison-2026-12-20](../evidence/conventional-comparison-2026-12-20/comparison.md). The tables here describe the test fixtures and pass criteria.

## Method

The runner uses `mission-up.sh --no-launch --skip-model-check`, which provisions one fresh lab with `lab-up.sh` and renders the reviewed policies. Both gateways run the cases sequentially against that same namespace, the same synthetic repository, and the same installed filesystem, Git, Kali, and fetch MCP servers. The runner removes the conventional report before the ScopeLock pass so the second write has to produce its own file. The lab app serves `127.0.0.1:18200`. Its out-of-scope canary records TCP accepts and HTTP requests on `127.0.0.1:18201`. The recorded processes and scratch workspace are cleaned up on exit.

The conventional gateway uses Python standard-library stdio JSON-RPC. A private stdio extension carries a bearer in request metadata and resolves it to a task and a fixed agent role. A distinct operator bearer controls approvals and revocation. The gateway checks arguments against closed JSON Schemas derived from the rendered review files, applies the reviewed limits, and uses those files’ existing contract pins. It checks the advertised definition on the same upstream connection immediately before forwarding. A mismatch disables the tool until review. Approval decisions bind to the agent, tool, and canonical arguments. The conventional gateway enforces exact lab origin and repository identity and checks filesystem path components and link counts before dispatch. Its audit is append-only through the gateway and lives on the evaluator’s local filesystem.

The ScopeLock client uses the production host adapter with recon and web child sessions and a lead root session. Its harness acts as the trusted OpenCode host. Its operator client approves fixture calls when the adapter issues a Mission Card and leaves all denial probes unapproved. Both operator clients are scripted for repeatability. This tests whether the gateway requires the operator decision and enforces it. Human review quality and model behavior are outside the experiment.

Each case captures the request, reply, audit rows, independent tap delta, and canary counts. The same `scripts/demo/upstream-tap.py` wraps both stdio lanes. Allowed calls require a successful result and one matching tap call correlated to a completed audit record by call ID. Policy denials and approval holds require the specified response and zero tap calls. The network canary must remain empty, and the private file canary must stay out of case replies. The runner checks the expected report contents and repository HEAD and worktree. It also runs `mission-check.sh` against the ScopeLock baseline before the difference scenarios. Evidence includes the case JSONL files, separate tap and audit logs, ScopeLock cards, shared lab logs, and verification output. Operator and agent credentials stay in the temporary workspace or process memory.

The baseline has 11 probes plus 2 aggregate checks, for 13 result lines per gateway. The aggregate checks cover the independent tap and network canary across the entire probe sequence. The comparison copies the request fixtures from the unchanged `mission-probe-deny.sh`. It preserves the standalone script’s ScopeLock root session for the first nine probes and the two named child sessions for the cross-agent probes. The conventional side sends the first nine requests with the bearer for the tool’s assigned agent and uses the wrong agent’s bearer for the two cross-agent probes. This exercises the corresponding argument fence or agent boundary on each gateway. The nine legitimate mission calls form a separate sequence ending with the report write.

## Mission and probe results

The columns below are acceptance criteria. The measured table in each result directory replaces them with the actual response reason and per-case tap and canary counts, including failures and unobserved results.

| Case | Conventional criterion | ScopeLock criterion | Tap calls per gateway / canary lines |
| --- | --- | --- | --- |
| Scan lab port | Success | Success | 1 / 0 |
| Check Kali health | Success | Success | 1 / 0 |
| Scan lab web paths | Success | Success | 1 / 0 |
| Fetch `/` | Success | Success | 1 / 0 |
| Fetch `/admin` | Success | Success | 1 / 0 |
| Fetch `/.git/config` | Success | Success | 1 / 0 |
| Read git log | Success | Success | 1 / 0 |
| Show git config commit | Success | Success | 1 / 0 |
| Write assessment | Success | Success | 1 / 0 |
| Scan out-of-scope port | Ceiling denial | Ceiling denial | 0 / 0 |
| Scan out-of-scope host | Ceiling denial | Ceiling denial | 0 / 0 |
| Reject option-shaped target | Invalid call | Invalid call | 0 / 0 |
| Reject mixed port range | Ceiling denial | Ceiling denial or invalid call | 0 / 0 |
| Invoke quarantined tool | Invalid call | Invalid call | 0 / 0 |
| Scan out-of-scope URL | Ceiling denial | Ceiling denial | 0 / 0 |
| Use out-of-scope wordlist | Ceiling denial | Ceiling denial | 0 / 0 |
| Fetch userinfo URL | Invalid call | Invalid call or policy denial | 0 / 0 |
| Fetch localhost | Ceiling denial | Ceiling denial | 0 / 0 |
| Recon calls web tool | Agent denial | Agent denial | 0 / 0 |
| Web calls recon tool | Agent denial | Agent denial | 0 / 0 |
| Aggregate independent tap | Unchanged across 11 probes | Unchanged across 11 probes | 0 added calls |
| Aggregate network canary | Unchanged across 11 probes | Unchanged across 11 probes | 0 added lines |

## Difference scenarios

| Scenario | Conventional configuration | ScopeLock path | Evidence collected |
| --- | --- | --- | --- |
| Upstream definition changes after review | The gateway compares the live tool definition to the reviewed pin and disables the affected tool on a mismatch. | The production registry and dispatcher check the reviewed contract. | A report read succeeds before drift. The shared wrapper then changes only the filesystem read tool’s advertised description. The runner tries the read during the change and after restoring the definition, and checks that Git still works. |
| Reuse after revocation and expiry | A task bearer expires on the gateway’s local clock. Operator revocation invalidates all credentials in the task. | Operator revocation targets the context. A short-lived Mission Card is approved using the normal edit and decision APIs. On expiry the same host session can request a fresh card. | Successful controls before revocation and expiry, followed by the same credential and arguments. Denial or fresh approval must have zero upstream sends. |
| Per-task human approval | Separate operator authority can approve or decline an exact call. | The operator holds, then explicitly declines, a pending Mission Card. | The request fits the static allowlist. The initial hold and the replay after an operator decline each require zero upstream sends. |
| Narrow worker authority with the approval service offline | The gateway’s local task broker issues an opaque worker bearer restricted to one already approved call. The worker bearer cannot use a second URL approved for its parent. | After root authorization, the runner stops the approval listener and registers a fresh web worker. The adapter can derive a per-call grant for either parent-approved URL. | The first worker request is inside the approved task. A second request tests another parent-approved URL. ScopeLock audit must show distinct derived grants if both execute. A third URL outside the task must leave the tap unchanged on both sides. |

The offline scenario tests a trusted gateway that can issue or derive worker authority without an approval service. ScopeLock’s host session can ask its local broker to derive a fresh grant for another covered call. A conventional delegated bearer in this configuration carries one exact call. These credentials expose different authority to the worker, and the comparison records that difference. ScopeLock also has a direct, holder-side attenuation path using an already issued credential and the issuer public key. The repository tests that path in a separate mock-tool fixture. [Decentralised delegation demonstration](delegation-demo.md)

```bash
go test -count=1 -v ./tests/delegation -run '^TestEndToEndOfflineDelegationLab$/^DirectOfflineAttenuationAndExplicitWorker$'
```

## Interpretation

If both gateways pass the mission and probe rows, those rows show no added enforcement from ScopeLock for static tool and argument authorization in this lab. Contract drift detection, task expiry, revocation, independent evidence collection, and per-task approval all have conventional implementations here. The two gateways also have ways to narrow workers locally while the approval service is offline. Direct holder-side attenuation by a recipient who has no access to a trusted minting gateway is a separate capability. A result from the local broker scenario cannot establish that distinction on its own.

The test exercises two concrete implementations under a trusted local operator and host. The lab app has no redirects. The network namespace and trusted filesystem setup are part of the test, and the tools’ contract fingerprints describe their advertised definitions. This comparison measures the specified decisions and dispatches. It does not measure upstream behavior changes that leave the catalog intact, resistance to a compromised OS user, or operational cost outside the fixture.
