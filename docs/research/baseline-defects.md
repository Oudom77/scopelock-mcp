# Lab authorization baseline

Snapshot `4437300`, before the generic tool rewrite. The [corpus](../../internal/conformance/testdata/) now records 444 baseline decisions and five defects. Run from the repository root.

```sh
go test -count=1 ./internal/conformance
go test -count=1 -v ./internal/conformance -run '^TestKnownDefects$'
go test -count=1 -v ./internal/conformance -run '^TestKnownDefects$/^adapter$/^adapter-cross-product$'
```

`TestBaseline` compares each result to `expected`. For defects, `expected` describes the secure outcome and `TestKnownDefects` requires the exact, distinct `observed` result. A passing defect test confirms reproduction. When a fix lands, change the test to require the secure behavior. For expansions, “deny” applies to granting the **undisclosed change**. A replacement limited to the reviewed request can still proceed.

The tests use generated keys, a fixed clock starting at 2030-01-01 00:00:00 UTC, in-memory HTTP and simulated tools. The auth and firewall fixtures use 120-second roots. The signed time check accepts the last second at `NotAfter`. Broker resolution requires time strictly before the grant deadline. Auth reasons group verifier errors by kind, with a separate fact-limit reason. Firewall reasons include the audit category and, for worker denials, the exact response reason. Firewall cases also check the mock's independent execution records.

The IPv6 fact probes use 129 prefixes, six ambient facts (time, audience, depth, operation, context and role), one port set and two issuer rights. Inert holder facts bring that block's world from 138 to 254–257 facts. The verifier accepts 255 and rejects 256. The byte probes pad the outer protobuf envelope without changing signed blocks. The block cases cover both ScopeLock's append guard and verification of a chain extended independently by the holder.

## Counting cases

Count each unique JSON case ID once, grouped by `layer` and `class`. At `cc7fb21` there were 410 rows. Three adapter and two contract rows specify both a secure expectation and a distinct observation. Those five count only as defects, leaving **405 baseline** rows. The follow-up added 39 baseline rows and preserved all original rows. The counts exclude individual probes, mutation runs and the rest of the Go suite.

| Layer | Baseline at cc7fb21 | Added | Current baseline | Defects |
| --- | ---: | ---: | ---: | ---: |
| auth | 152 | 0 | 152 | 0 |
| firewall | 93 | 21 | 114 | 0 |
| adapter | 26 | 0 | 26 | 3 |
| approval | 32 | 0 | 32 | 0 |
| delegation | 27 | 14 | 41 | 0 |
| contract | 24 | 0 | 24 | 2 |
| session | 51 | 4 | 55 | 0 |
| **Total** | **405** | **39** | **444** | **5** |

The runner rejects duplicate IDs. To reproduce the class counts from the committed files or the current checkout, run the corresponding command.

```sh
git ls-tree -r --name-only cc7fb21 internal/conformance/testdata | while read -r file; do git show "cc7fb21:$file"; done | jq -r '.[] | [.layer,.class] | @tsv' | sort | uniq -c
jq -r '.[] | [.layer,.class] | @tsv' internal/conformance/testdata/*.json | sort | uniq -c
```

## Checks added after mutation review

The [worker tests](../../internal/conformance/worker_test.go) send stateless MCP calls through the authenticated worker route. Raw tokens and legacy handles carry no authenticated session ancestry. For the ancestor and context cases, the broker resolves a valid worker grant against its own clean store. Only the firewall's separate temporary store contains the revocation. This isolates [the final check](../../internal/firewall/firewall.go#L241-L275). Corruption and removal happen after the store opens.

The [delegation tests](../../internal/conformance/capability_test.go) give both TTL caps a 600-second parent so the parent's signed expiry cannot reject the 301-second request first. Successful lifetime cases compare the stored scope, grant expiry and actual verifier results at the deadline and one second later. The legacy default uses the **handle's** remaining lifetime minus one second when this yields a positive duration below the cap. These fixtures set the handle deadline equal to the signed parent's deadline. An explicit overlong request fails subset validation.

The following representative mutations each caused a named case to fail in a temporary Go build overlay. The exact reviewer patches were unavailable.

| Mutation | Example case IDs |
| --- | --- |
| Skip the final check, drop block IDs, check only the leaf session, omit context, or continue on a store error | `firewall-raw-revoked`, `firewall-handle-root`, `firewall-worker-ancestor`, `firewall-worker-context`, `firewall-raw-corrupt` |
| Disable implicit selection, skip tracking, select the oldest child, ignore the mode flag, or skip the newest handle's expiry check | `firewall-implicit-newest`, `firewall-implicit-disabled`, `firewall-implicit-handle-gone` |
| Remove the worker endpoint role guard on an otherwise usable, role-neutral root | `firewall-worker-orchestrator` |
| Remove the broker TTL cap, ordinary delegation role guard, or direct-parent check | `delegation-broker-over-cap`, `delegation-broker-worker`, `delegation-broker-grandchild` |
| Ignore the parent grant deadline or worker session deadline when binding an existing worker | `delegation-broker-parent-deadline`, `delegation-broker-worker-deadline` |
| Remove the legacy TTL cap, skip the handle clamp, or omit its one-second margin | `delegation-service-over-cap`, `delegation-service-handle-default` |
| Treat a revoked session as closed, map it to generic unauthorized grant, or return generic worker authentication failure | `session-registry-authenticate-0`, `session-registry-resolve-2`, `firewall-worker-revoked` |

## How the expansion evidence works

The [adapter runner](../../internal/conformance/adapter_test.go) registers real sessions, requests a mission, decides it through the approval service and resumes the original call. It reads the subsequent expansion proposal, approves it unchanged, and verifies that the old root is revoked. Each successful expansion below signs a fresh root. Existing Biscuit attenuation checks remain in force on the old chain.

The [integrity helper](../../internal/conformance/integrity_test.go) resolves each active root through the broker before and after review. It checks all 12 host-port tuples and both artifacts in the small test ceiling with `Verifier.Authorize`. It checks signed expiry at the deadline and a second later, then appends real blocks until the depth check fails. The clock stays fixed, so reusing the same TTL preserves the deadline. It compares the authorized sets with `diff.current`, the full proposed fields and the additions explicitly paired in `diff.add`. The artifact-only control `adapter-artifact-integrity` agrees on every dimension.

The Go tests exercise the card payload. The rendering details below come from reading [format.ts, lines 113–136](../../integrations/opencode/src/format.ts#L113-L136) and [MissionCard.tsx, lines 432–539](../../integrations/opencode/src/components/MissionCard.tsx#L432-L539). The live UI was not run.

## A. A new host and port also authorize two other pairs

**Case** `adapter-cross-product` in [adapter.json](../../internal/conformance/testdata/adapter.json).

1. Approve `scan_tcp` for A (`192.0.2.1`) on 80.
2. Request B (`192.0.2.2`) on 443. The difference adds only B/32 and 443. The formatter pairs them on one line.
3. Approve unchanged. Probe each pair against the old and replacement roots.

| Pair | Before | After | Explicit addition |
| --- | --- | --- | --- |
| A on 80 | allow | allow | already held |
| B on 443 | deny | allow | yes |
| A on 443 | deny | allow | no |
| B on 80 | deny | allow | no |

The editable fields contain both hosts and both ports. A reviewer relying on the difference panel can grant two additional pairs beyond the requested one. All remain within the ceiling.

[Scope construction, lines 35–62](../../internal/adapter/scope.go#L35-L62) separates target and port additions. [Proposal creation, lines 194–226](../../internal/adapter/proposal.go#L194-L226) appends each list independently. [Issuer checks, lines 193–219](../../internal/auth/capability.go#L193-L219) use the same port set for every network. [Decision and issuance, lines 280–348](../../internal/approval/service.go#L280-L348) and [binding, lines 341–399](../../internal/adapter/proposal.go#L341-L399) make the replacement effective.

## B. A port requested inside one network applies across every network

**Case** `adapter-port-only` in [adapter.json](../../internal/conformance/testdata/adapter.json).

1. Edit the initial mission to cover `192.0.2.0/30` and `198.51.100.1/32` on 80.
2. Request `192.0.2.2` on 443. The address is covered, so `diff.add.targets` is empty and `diff.add.ports` contains only 443.
3. Approve unchanged. All four addresses in the /30 and the separate /32 now pass on 443, including four addresses outside the individual request.

[Containment and port comparison, lines 43–62](../../internal/adapter/scope.go#L43-L62), [the list merge, lines 205–210](../../internal/adapter/proposal.go#L205-L210) and [the shared port check, lines 196–207](../../internal/auth/capability.go#L196-L207) explain the result. The addition names no host. The [port-only formatter, lines 124–131](../../integrations/opencode/src/format.ts#L124-L131) can append **all current targets** as a hint. The defect is the scope of the grant relative to the single-host request. The broader networks can be visible during review.

## C. A higher delegation limit has an empty resource diff

**Case** `adapter-depth-only` in [adapter.json](../../internal/conformance/testdata/adapter.json).

1. Approve `read_lab_artifact` for `auth-log-01` at the default depth of one.
2. Have a grandchild two sessions below the root request the same ID. All three addition lists are empty. The proposed maximum depth is two.
3. Approve unchanged. The resource set and expiry stay equal. A second attenuation now passes and the grandchild call succeeds.

[Coverage, lines 243–253](../../internal/adapter/call.go#L243-L253) includes depth. [Proposal creation, lines 211–226](../../internal/adapter/proposal.go#L211-L226) raises it to the caller's distance from the root. [The diff type, lines 13–23](../../internal/adapter/scope.go#L13-L23) has no depth field. The [signed check, lines 228–231](../../internal/auth/capability.go#L228-L231) enforces the new limit. The card may indicate a helper request, but the difference panel omits the extra level of delegation.

## D. One pin invocation accepts every advertised tool

**Case** `contract-bulk-pin` in [contract.json](../../internal/conformance/testdata/contract.json).

1. Start the in-memory mock advertising both lab tools.
2. Invoke the real `pin` function with the mock endpoint and a temporary output path. Supply no per-tool choices.
3. Load the written pins. Both `read_lab_artifact` and `scan_tcp` are present.

[Admin pin, lines 186–229](../../cmd/scopelock-admin/main.go#L186-L229) lists and prints definitions, then saves the whole set. [NewPins, lines 230–245](../../internal/toolcontract/toolcontract.go#L230-L245) fingerprints each entry. The command provides no per-tool acceptance step. A pin alone grants no call authority, and the [current dispatch switch, lines 339–399](../../internal/firewall/firewall.go#L339-L399) rejects unsupported names.

Go cannot import a command package. The test-only symlink `internal/conformance/admin_test.go` compiles the actual command source into the test package so the test calls its unexported function in-process. Preserve the symlink on checkout. The serial test temporarily supplies an in-memory HTTP transport and restores it afterward. No production hooks were added.

## E. One changed definition prevents discovery of both tools

**Case** `contract-discovery-drift` in [contract.json](../../internal/conformance/testdata/contract.json).

1. Pin the approved mock catalog. Confirm both tools appear with `contract-discover-both`.
2. Switch only the scan description to the mock's `description-changed` variant.
3. Call `Gateway.ProtectedTools`. The entire protected catalog fails with `unverified tool contract`. The secure outcome would return just `read_lab_artifact`.

[ProtectedTools, lines 23–50](../../internal/firewall/host.go#L23-L50) returns immediately on a failed [pin check, lines 309–328](../../internal/toolcontract/toolcontract.go#L309-L328). The [adapter tools endpoint, lines 226–232](../../internal/adapter/server.go#L226-L232) maps this to HTTP 502. This affects host discovery. The upstream still lists tools and the gateway can still dispatch a valid artifact call. Controls `firewall-scan-description-changed` and `firewall-read-description-changed` show zero scan executions and one correlated artifact execution, respectively.

## Sandbox verification

`go vet ./...` and `go test -race -count=1 -shuffle=on ./internal/conformance` passed. The full `go test -count=1 ./internal/...` run stopped in two packages because the sandbox refused a loopback listener (`listen tcp6 [::1]:0: socket: operation not permitted`). Running each top-level test in those packages separately confirmed the same listener failure in the following tests.

| Package | Test | Checks left unverified after listener setup |
| --- | --- | --- |
| internal/approval | `TestHTTPAuthPlaneSeparationAndOperatorLogin` | Gateway and operator HTTP credential separation, operator cookie flags, cookie-based decisions and grant delivery |
| internal/approval | `TestMagicLoginSingleUseAndDirectMissionPreset` | Single-use login redirects, direct preset activation, active mission retrieval and revocation |
| internal/approval | `TestPINBruteForceLockoutLoopbackHostAndTTLOverflow` | Rejection of non-loopback Host headers, PIN lockout and operator credential access after lockout. The TTL overflow assertion runs before listener creation. |
| internal/approval | `TestOperatorCanRenewMagicLoginLink` | Authorization to mint a fresh login link, successful use and rejection of replay |
| internal/approval | `TestWithdrawPendingAndApprovedProposals` | HTTP withdrawal authorization, late decision rejection, console and audit updates, revocation and cancellation of an already approved grant |
| internal/approval | `TestHTTPPresetsAuthAndActivation` | Operator-only preset discovery, activation under a custom ceiling and dynamic dashboard rendering |
| internal/backend | `TestBackendRequiresSecret` | Missing or wrong bearer credentials on list and call, zero execution and cross-origin rejection |
| internal/backend | `TestUntrustedOutputsFailClosed` | Rejection of wrong targets, extra ports, invalid port states, non-simulated results, unknown fields, text-only or error replies and oversized output |
| internal/backend | `TestExcessiveUpstreamCatalogPaginationDenied` | Stopping endless catalog pagination before tool dispatch |

The internal suite passed with exactly those nine tests excluded. Their behavior beyond listener setup remains unverified here.
