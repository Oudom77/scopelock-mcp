# Cedar and ScopeLock on the Kali mission

Run from the repository root on a Linux host with the existing Kali mission prerequisites, prebuilt MCP servers, and cedarpy 4.12.2 at `/home/catcado/.cache/scopelock-cedar/venv/bin/python`. The runner uses the locally available Go toolchain and modules. It needs permission to create the lab namespace and bind two loopback ports. [Kali mission prerequisites](../MISSION-KALI.md#prerequisites)

```bash
scripts/mission/cedar-compare.sh
```

Use `--gateway-port` and `--approval-port` if the default ports 18090 and 18095 are occupied. The runner prints a timestamped directory under `eval/cedar/results/` and exits nonzero if a case, benchmark, evidence check, or setup step fails. `comparison.md` contains the per-case results. `measurements.json` and `measurements.md` contain the enforcement totals, timings, sizes, and delegation observations. The harness stores Cedar evidence under `conventional/`, including the exact generated Cedar source, schema, and entities under `conventional/policy/`.

## Method

The runner uses the conventional comparison's setup, cases, and assertions. Each side runs nine mission calls and 11 denial probes with two aggregate checks for the independent stdio tap and network canary. The difference scenarios exercise operator approval and decline, revocation, expiry, tool contract drift, and offline worker delegation. Allowed calls require a successful reply and a matching dispatch in the independent tap and gateway audit. Denials and approval holds require zero dispatches. The harness also checks the assessment, repository, and private-file canary. [Conventional comparison method](conventional-comparison.md)

The Cedar lane subclasses the conventional stdio gateway. It loads the same rendered review files through the original gateway constructor. The Cedar schema, policies, and tool-to-agent entities implement the static role and reviewed argument rules, including port-set containment, reviewed URL prefixes and Git refs, and path scope. The gateway keeps the original closed JSON Schema validation, exact origin checks, filesystem path-component and link-count checks, reviewed contract pins, bearer authentication, task approvals, and execution boundary. Cedar handles the role and static scope decisions in operator review, delegation, and dispatch.

The latency workload uses nine allowed mission calls and three parseable scan requests outside the reviewed scope. Each request reaches both authorizers. The engines receive the same call arguments and expected outcome for 100 cycles in each runtime. Both benchmarks prepare requests and warm up before sampling. Both check the decision after stopping the per-sample timer.

- **Cedar.** Each sample times one `cedarpy.is_authorized` call with a prebuilt request and pre-parsed schema, policy set, and entity graph. The call evaluates the role and scope predicates and includes Python binding overhead. The gateway's bearer lookup and separate role preflight are outside the timer. [Cedar benchmark](../../eval/cedar/measure.py#L47)
- **ScopeLock.** Each sample times one production `Verifier.Authorize` call with a pre-extracted request, the same full-mission serialized root Biscuit, and a reused verifier with its issuer public key already in memory. Key generation, loading or parsing an issuer key file, verifier construction, issuance, worker attenuation, and request extraction are all outside the samples. Each call includes the production deadline wrapper, token copying and parsing, signature verification, reconstruction and checking of signed scope, authorization diagnostics, and Datalog evaluation. The three scope denials also take the production retry path that distinguishes expiry from a scope denial. The returned dispatch recheck is outside the timed path. [Go benchmark](../../tests/bench/mission_authorization_test.go#L117) · [Production verifier](../../internal/auth/capability.go#L420)

Both timers exclude transport, operator approval, revocation, live contract checks, and tool execution. The Go benchmark revalidates the mission catalog against the reviews before timing and issues the token through the same `auth.Issue` path the approval service uses. The benchmark adds no per-sample setup to the reported Go median and p95. The figures compare the code paths as implemented in Python and Go, including credential verification work on the ScopeLock side.

Credential sizes count the Cedar mission and worker bearer strings, the serialized Cedar policy, entity and schema inputs, and the raw and unpadded base64url forms of both Biscuits. The Go benchmark mints a synthetic root with all the reviewed mission grants, then narrows it to the worker's fetch scope and verifies an allowed request and a denied sibling request. These Biscuit sizes describe the benchmark credentials. The live host adapter typically issues credentials through per-call Mission Cards. Cedar's policy and entity sizes cover its static authorization inputs. Its in-memory credential map, task approvals, and revocations also require central state.

The delegation measurements count contacts after parent approval. Cedar's gateway issues an opaque bearer for one exact approved call through a single stdio request while the operator is idle. The harness repeats that request after stopping the gateway that holds the task broker. The ScopeLock host adapter registers a worker and derives a grant on its first call with the approval listener stopped and the gateway running. A separate Go check derives a narrower Biscuit from an existing root, the issuer public key, and the reviewed profiles, with neither an issuer nor a broker process running.

## Measured results

The live run exited 0 and wrote its evidence to `eval/cedar/results/20261220T194841.000233Z/` (gitignored); a copy is kept in `docs/evidence/cedar-kali-2026-12-21/run-20261220T194841Z/`. [Case-by-case results](../evidence/cedar-kali-2026-12-21/run-20261220T194841Z/comparison.md) · [Measurements](../evidence/cedar-kali-2026-12-21/run-20261220T194841Z/measurements.md) · [Measurements JSON](../evidence/cedar-kali-2026-12-21/run-20261220T194841Z/measurements.json)

| Enforcement check | Cedar | ScopeLock |
| --- | --- | --- |
| Legitimate calls allowed | 9/9 | 9/9 |
| Unauthorized probes blocked | 11/11 | 11/11 |
| Aggregate tap and network canary checks | 2/2 | 2/2 |
| Approval, revocation, expiry, drift, and offline scenarios, including controls | 15/15 | 15/15 |

Each legitimate call produced one upstream tool call. Across all 11 probes the upstream count stayed at 9 and the network canary count stayed at 0 on each side. Both gateways required approval, enforced explicit decline and revocation, and kept the drifted tool disabled after its original definition returned. On expired authority, Cedar returned `expired` and ScopeLock requested fresh approval. Both sent zero upstream calls. The Cedar worker bearer covered one exact call. The ScopeLock host derived a second grant for another parent-approved URL. Both blocked the URL outside the parent's approved task.

| Authorization path | Runtime | Samples | Median (ns) | p95 (ns) |
| --- | --- | ---: | ---: | ---: |
| Cedar | Python 3.14.4, cedarpy 4.12.2 | 1,200 | 37,130 | 92,352 |
| ScopeLock | Go 1.27.4 | 1,200 | 6,059,433 | 7,554,194 |

| Credential | Cedar bearer (ASCII bytes) | ScopeLock Biscuit (raw bytes) | ScopeLock Biscuit (base64url bytes) |
| --- | ---: | ---: | ---: |
| Mission/root | 43 | 6,474 | 8,632 |
| Narrowed worker | 43 | 7,362 | 9,816 |

Cedar's central service used 4,909 bytes of policy source plus 2,147 bytes of entity JSON, for 7,056 bytes together. The schema added 2,598 bytes.

| Delegation path | Approval or issuer contacts | Gateway or broker contacts | Approval or issuer offline | Broker stopped or absent |
| --- | ---: | ---: | --- | --- |
| Cedar task broker | 0 | 1 | Succeeded with the operator idle | Failed on one attempt after stopping the broker |
| ScopeLock host adapter | 0 | 2 | Succeeded with the approval listener stopped | Not measured |
| ScopeLock holder-side attenuation | 0 | 0 | Succeeded with issuer absent | Succeeded with broker absent |

## Interpretation and threats to validity

Cedar matched ScopeLock on every enforcement check and had lower measured decision latency at both the median and p95. Its median was 37.130 µs versus ScopeLock's 6.059433 ms, and its opaque mission and worker bearers were smaller. Cedar gets those smaller bearers by keeping authorization data at the gateway. ScopeLock's measured advantage was holder-side attenuation. A holder narrowed an existing Biscuit without contacting the issuer or the broker, and the resulting credential allowed the intended URL while rejecting the sibling URL. Cedar needed its gateway's broker to issue the narrower bearer.

The results describe one mission, one gateway configuration per side, a trusted operator and host, and synthetic data. The latency workload excludes ingress rejections and measures serial calls on one host. The tested Biscuit carries all reviewed mission grants, so the figures describe that token shape. They measure an implementation-level difference between a Cedar policy decision with preloaded state and ScopeLock's verification and decision on a self-contained credential. Credential sizes omit transport framing and full service storage. An upstream can retain its advertised definition while changing its behavior. The independent tap and canaries cover the observed dispatches and fixture targets.
