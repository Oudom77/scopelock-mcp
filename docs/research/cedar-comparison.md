# Cedar and ScopeLock on the Kali mission

Run from the repository root on a Linux host with the existing Kali mission prerequisites, prebuilt MCP servers, and cedarpy 4.12.2 at `/home/catcado/.cache/scopelock-cedar/venv/bin/python`. The runner uses the locally available Go toolchain and modules. It needs permission to create the lab namespace and bind two loopback ports. [Kali mission prerequisites](../MISSION-KALI.md#prerequisites)

```bash
scripts/mission/cedar-compare.sh
```

Use `--gateway-port` and `--approval-port` if the default ports 18090 and 18095 are occupied. The runner prints a timestamped directory under `eval/cedar/results/` and exits nonzero if a case, benchmark, evidence check, or setup step fails. `comparison.md` contains the per-case results. `measurements.json` and `measurements.md` contain the enforcement totals, timings, sizes, and delegation observations. The harness stores Cedar evidence under `conventional/`, including the exact generated Cedar source, schema, and entities under `conventional/policy/`.

## Method

The runner uses the conventional comparison's setup, cases, and assertions. Each side runs nine mission calls and 11 denial probes with two aggregate checks for the independent stdio tap and network canary. The difference scenarios exercise operator approval and decline, revocation, expiry, tool contract drift, and offline worker delegation. Allowed calls require a successful reply and a matching dispatch in the independent tap and gateway audit. Denials and approval holds require zero dispatches. The harness also checks the assessment, repository, and private-file canary. [Conventional comparison method](conventional-comparison.md)

The Cedar lane subclasses the conventional stdio gateway. It loads the same rendered review files through the original gateway constructor. The Cedar schema, policies, and tool-to-agent entities implement the static role and reviewed argument rules, including port-set containment, reviewed URL prefixes and Git refs, and path scope. The gateway keeps the original closed JSON Schema validation, exact origin checks, filesystem path-component and link-count checks, reviewed contract pins, bearer authentication, task approvals, and execution boundary. Cedar handles the role and static scope decisions in operator review, delegation, and dispatch.

The latency workload uses nine allowed mission calls and three parseable scan requests outside the reviewed scope. Each request reaches both authorizers. The engines receive the same call arguments and expected outcome, for 100 cycles in each runtime. The Cedar timer wraps one `cedarpy.is_authorized` call using pre-parsed policy, entity, and schema handles. Each timed Cedar query includes its role and scope predicates. The Go timer wraps the production `Verifier.Authorize` on a serialized Biscuit, including token parsing, signature checks, and Datalog authorization. Argument preparation, Cedar's separate gateway role preflight, I/O, dispatch rechecks, and tool execution are outside the timers. The benchmark revalidates definitions from the mission's stdio catalogs against the rendered reviews and uses `auth.Issue`, the same issuer path the approval service calls. Each runner checks every sampled decision. The implementations differ in runtime and in the work they perform.

Credential sizes count the Cedar mission and worker bearer strings, the serialized Cedar policy, entity and schema inputs, and the raw and unpadded base64url forms of both Biscuits. The Go benchmark mints a synthetic root with all the reviewed mission grants, then narrows it to the worker's fetch scope and verifies an allowed request and a denied sibling request. These Biscuit sizes describe the benchmark credentials. The live host adapter typically issues credentials through per-call Mission Cards. Cedar's policy and entity sizes cover its static authorization inputs. Its in-memory credential map, task approvals, and revocations also require central state.

The delegation measurements count contacts after parent approval. Cedar's gateway issues an opaque bearer for one exact approved call through a single stdio request while the operator is idle. The harness repeats that request after stopping the gateway that holds the task broker. The ScopeLock host adapter registers a worker and derives a grant on its first call with the approval listener stopped and the gateway running. A separate Go check derives a narrower Biscuit from an existing root, the issuer public key, and the reviewed profiles, with neither an issuer nor a broker process running.

## Measured results

| Measurement | Cedar | ScopeLock |
| --- | --- | --- |
| Legitimate calls allowed, out of 9 | pending live run | pending live run |
| Unauthorized calls blocked, out of 11 | pending live run | pending live run |
| Aggregate tap and canary checks, out of 2 | pending live run | pending live run |
| Approval, revocation, expiry, drift, and offline case results | pending live run | pending live run |
| Authorization samples, median, and p95 | pending live run | pending live run |
| Root or mission credential bytes | pending live run | pending live run |
| Attenuated worker credential bytes | pending live run | pending live run |
| Cedar policy plus entity bytes, and schema bytes | pending live run | — |
| Brokered delegation, issuer and gateway contact counts and result with issuer offline | pending live run | pending live run |
| Delegation with both issuer and broker unavailable | pending live run | pending live run |

## Interpretation and threats to validity

The enforcement and latency conclusions are pending live run. Equal mission and probe outcomes would show that Cedar matches ScopeLock for the exercised enforcement cases. A lower measured median or p95 would establish the faster timed implementation for that metric on this fixture. Holder-side attenuation tests a separate property from static enforcement and brokered delegation. The live host adapter can issue distinct worker grants for different parent-approved calls. A Cedar worker bearer here covers one exact call.

The results describe one mission, one gateway configuration per side, a trusted operator and host, and synthetic data. The latency workload excludes ingress rejections and uses warm policy inputs and a reused Biscuit. It measures serial calls on one host, including the Python binding overhead and Go verifier bookkeeping. The credential table counts serialized bytes and omits transport framing and the full storage footprint of either service. An upstream can retain its advertised definition while changing its behavior. The independent tap and canaries cover the observed dispatches and fixture targets.
