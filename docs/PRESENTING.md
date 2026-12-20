# Presenting ScopeLock

Use a Linux machine with the Kali mission prerequisites and cached dependencies from the [Kali mission runbook](MISSION-KALI.md#prerequisites). Keep gateway port `8090` and Mission Control port `8095` free, or set `SCOPELOCK_GATEWAY_PORT` and `SCOPELOCK_APPROVAL_PORT` to two free local ports. Start from the repository root.

```bash
scripts/present/record.sh                   # Rehearse and create the fallback before the session
scripts/present/present.sh                  # Live demo with human approval
scripts/present/present.sh --auto-approve   # Rehearsal with the real operator API
scripts/present/present.sh --auto-approve --offline  # Include and time offline narrowing
scripts/present/present.sh --nmap           # Longer recon demo outside the 60-second budget
```

The script times startup separately. Rehearse on the presentation machine, then launch the live run when you are ready to introduce the lab. The post-startup total includes the time spent waiting for Enter, so advance promptly once the card appears. A default run exits nonzero if the total reaches 60 seconds. The separate offline test is opt-in because it starts another lab and adds time that varies by machine. The script reports its measured time when included.

The timed demo uses Gobuster. In the recorded lab, Gobuster took about 0.4 seconds and Kali’s default `nmap -sV -p 18200 127.0.0.1` took about 87 seconds. The optional `--nmap` demo keeps the original recon mission, open-port result, and recon agent ceiling denial. Its authorized call has a 150-second client timeout and is outside the 60-second presentation budget. [Recorded Kali API timings](evidence/conventional-comparison-2026-12-20/kali-api.log#L22-L40)

## Three-minute run sheet for a five-minute slot

| Time | Show and say |
| --- | --- |
| 0:00–0:30 | Show the pending card. “This is a scripted demo against a synthetic loopback lab. The web agent requests Kali `gobuster_scan` for `http://127.0.0.1:18200/` with the lab wordlist.” Point out the review deadline and mission expiry. |
| 0:30–1:00 | Press Enter and point out the discovered paths. The mission lead then asks the same tool to scan `http://127.0.0.1:18201/` with the same wordlist. The request is denied with `outside_ceiling`. |
| 1:00–1:45 | Point out the upstream counts before and after both calls, the empty canary log, and the single Gobuster command in the Kali API log. Kali’s `which` health checks are counted separately. The tap sees the authorized call and stays unchanged across the denial. |
| 1:45–3:00 | Show the offline narrowing figure. Explain that the issuer signs the root mission while online. The gateway can then narrow an existing grant for a worker and verify allowed calls using the issuer public key. |
| 3:00–5:00 | Q&A. Keep the evidence figure and the online requirements below handy. |

## Scripted and model-driven demos

- **Presentation mode** sends two fixed scan requests through the real host adapter. Enter approves the pending card through `POST /operator/decide`, the same endpoint Mission Control uses. Entering `d` denies it through that endpoint and ends the run. `--auto-approve` marks the rehearsal decision in the transcript. No model endpoint is needed. [Operator API and dashboard](../internal/approval/server.go#L1269)
- **Offline narrowing** runs the existing Go integration test in its own loopback lab. The scripted test signs a root mission, stops the issuer, narrows a worker grant to fetch `/admin`, checks the worker’s calls and widening attempts, and checks its independent evidence. [Offline narrowing test](../tests/realtools/mission_offline_test.go#L229)
- **OpenCode Kali mission** uses OpenCode and a local OpenAI-compatible model to drive the longer assessment. The model chooses and sequences calls across recon, web inspection, and the report. Launch it separately with `scripts/mission/mission-up.sh` and use the lead prompt in the runbook. [OpenCode mission steps](MISSION-KALI.md#lead-prompt-to-paste)

## Fallback

1. Replay a successful rehearsal using the `scriptreplay` command printed by `scripts/present/record.sh`. The utility stores a dated `timing` and `typescript` pair under `${XDG_CACHE_HOME:-$HOME/.cache}/scopelock-present/recordings`. The printed command caps pauses at two seconds. The table on screen retains the original measured times.
2. If replay is unavailable, open the [presentation figures](evidence/kali-mission-2026-12-20/presentation/README.md). Show the [OpenCode approval card](evidence/kali-mission-2026-12-20/presentation/1-approval-card-opencode.png), [Kali results](evidence/kali-mission-2026-12-20/presentation/2-kali-results.png), [blocked probes](evidence/kali-mission-2026-12-20/presentation/3-probes-blocked.png), [independent evidence](evidence/kali-mission-2026-12-20/presentation/4-independent-evidence.png), and [offline narrowing](evidence/kali-mission-2026-12-20/presentation/6-offline-narrowing.png). Attribute the figures and their counts to the archived runs described in the figure index.

3. For the scripted demo itself, show the [final screenshots](evidence/final-2026-12-21/SUMMARY.md): the Mission Control card before approval, the terminal run with denial, offline narrowing and evidence, and Mission Control after the denial.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Startup fails | Check the prerequisites above. Rerun with `--keep` and inspect `startup.log`, `gateway.log`, and the redacted `approval.log` in the workspace printed on exit. Presentation mode uses local dependency caches during startup. |
| Mission Control opens on a login page | The URL is the dashboard address. Keep it out of the timed path by approving from the terminal. The archived card shows the browser view. |
| Card expires, input ends, or the operator presses `d` | Rerun with a fresh card. A denial deliberately exits with a nonzero status before any scan. Use `--auto-approve` for an unattended run. |
| Port or evidence checks fail | Verify that both presentation service ports are free and the pinned Kali environment matches the runbook. With `--keep`, compare `ws/state/upstream-tap.jsonl`, `ws/state/kali/canary.log`, and `ws/state/kali/kali-api.log` in the retained lab. |
| Offline steps are missing or fail | Use `--offline --keep` to retain `offline.log`. Check the pinned Kali venv and namespace support. The test can report a Go test skip when the venv is missing, which the presentation treats as an incomplete run. |
| A lab was retained with `--keep` | The script stops the gateway and approval service when it exits. Run the printed `mission-down.sh --remove-lab` command to stop the retained Kali namespace and remove its files. Each new run creates its own workspace. |

## What must stay online

| Operation | Runtime dependency |
| --- | --- |
| Issue a fresh root capability | Interactive missions need the approval service. The host adapter submits the proposal and consumes the grant through that service. The service verifies the operator’s decision and signs the root using the issuer private key. For static issuance, `scopelock-admin issue` signs locally with the private key and reviewed policy. [Proposal submission and consumption](../internal/adapter/proposal.go#L219) · [Operator endpoint](../internal/approval/server.go#L172) · [Root signing](../internal/approval/service.go#L408) · [Static issuance](../cmd/scopelock-admin/main.go#L189) |
| Narrow an already issued grant for a worker | The gateway broker uses the existing parent capability, the verifier configured with the issuer public key, and local session and revocation state. The broker checks the requested subset and lifetime and attenuates locally after the issuer is stopped. [Broker delegation](../internal/broker/broker.go#L199) · [Verifier attenuation](../internal/auth/context.go#L199) · [Offline test](../tests/realtools/mission_offline_test.go#L229) |
| Verify and execute a call using the worker grant | The gateway verifies the grant against the public key and reviewed tool profiles, checks local session and revocation state, and dispatches to the real upstream tool. The gateway, local state, and upstream target stay available. The offline test supplies an approval client pointing at the stopped issuer and asserts zero connection attempts during delegation and execution. [Gateway authorization](../internal/firewall/firewall.go#L644) · [Offline worker calls](../tests/realtools/mission_offline_test.go#L279) · [Offline evidence check](../tests/realtools/mission_offline_test.go#L369) |
| Revoke a capability or session | The Mission Control revoke button needs the approval service to accept the operator request and write to the shared revocation store. In the CLI deployment, `scopelock-admin revoke` can write to the same file locally while the service is down, and the gateway reloads it on authorization checks. This depends on the admin and gateway using the same store. The offline demo does not exercise an operator revoking a live grant while the issuer is stopped. [Operator revoke handler](../internal/approval/server.go#L832) · [Admin revoke](../cmd/scopelock-admin/main.go#L387) · [Gateway revocation check](../internal/firewall/firewall.go#L325) · [Store reload](../internal/revocation/revocation.go#L197) |

## Known limitations, most severe first

1. **U1: Git revisions are allowed by ref name, not by commit.** Open reviewer finding. [Details](MISSION-KALI.md#unresolved-security-findings-accepted-for-the-demo-not-fixed)
2. **U2: Gobuster wordlist containment checks the path string, not the file Gobuster actually opens.** Open reviewer finding. [Details](MISSION-KALI.md#unresolved-security-findings-accepted-for-the-demo-not-fixed)
3. **Cedar matches ScopeLock on enforcement and is faster and smaller.** On the same Kali mission both allowed 9/9 legitimate calls and blocked 11/11 probes. Cedar decided in a median 37 µs against ScopeLock's 6.06 ms, and its bearer credential is 43 bytes against Biscuit tokens of several kilobytes. ScopeLock's only measured advantage is narrowing a grant on the holder side with neither the issuer nor a broker reachable. Its zero-contact count for that path follows from the code; it is not a runtime counter. [Cedar comparison](research/cedar-comparison.md)
4. **The denied scan in presentation mode comes from the mission lead, not from a second web agent.** It shows the ceiling on a different target with the same tool.
5. **Mission Control can show "No execution log" for an allowed call that did run.** The dashboard does not always link a call to its Kali API log line. Use the terminal evidence. [Example](evidence/final-2026-12-21/screenshots/4-mission-control-active.png)
6. **Dashboard resource labels are heuristic.** The grouped Permissions view summarises scopes for reading. The exact scope is in the expandable sections.
7. **Different runs give different counts.** The interactive model-driven run executed 15 calls, including retries after expired cards; the scripted run executed 9. Quote each with its run.
