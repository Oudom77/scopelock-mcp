# Final evidence summary (2026-12-21)

Code under test: generic `3af3bb2` (presentation mode merged as `d8d2241`, Cedar baseline as
`3af3bb2`). The reliability runs used a temporary integration of the same commits; its tree
(`1f506ef`) is identical to `3af3bb2`.

Each section below is one run or one set of runs. Do not combine numbers across sections.

## Presentation launcher reliability (`reliability/`)

`scripts/present/present.sh --auto-approve --offline`, 10 consecutive runs. Run 0 was the
first run after a fresh `make build` with nothing running ("cold"); runs 1-9 followed back to
back ("warm"). Runner: `reliability/run.sh`. Raw numbers: `reliability/results.csv`.

| | Runs | Exit 0 | Startup | After startup | Offline step | Wall | Leftover listeners |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Cold | 1 | 1 | 3.21 s | 9.84 s | 8.84 s | 18.50 s | 0 |
| Warm | 9 | 9 | 3.12-3.21 s | 9.26-9.42 s | 8.26-8.38 s | 17.84-18.04 s | 0 |

Every run (mission dir ids `Ztjkdh`, `kvKMbv`, `Q2CJaI`, `dLC7XD`, `r4Byoj`, `gPRTHY`,
`jf0IDL`, `Mg3HlA`, `NSZDLF`, `emwlnS`) printed the same evidence: offline narrowing 7/7 PASS,
independent tap authorized +1 and denied +0, canary 0 lines, one Kali gobuster command,
0 `/api/command` lines.

## Smoke run on merged generic (`runs/smoke-generic-offline.txt`, id `eVRAUC`)

Exit 0, 3.75 s startup, 9.43 s after startup, 18.69 s wall, offline 7/7, same evidence
counts as above. Rendered as `screenshots/3-present-terminal.png`.

## Mission Control screenshot run (`runs/mission-control-screenshot-run.txt`, id `YFJvms`)

Interactive run (Enter pressed by the capture script, not `--auto-approve`), `--offline`.
Exit 0, 10.41 s after startup, same evidence counts.
`screenshots/2-mission-control-pending.png` was taken before approval;
`screenshots/4-mission-control-active.png` during the offline step, after the denial.

## Fallback recording (`fallback-recording/`, id `yvOxhs`)

`scripts/present/record.sh` on generic (`--auto-approve`, no offline step), exit 0,
0.97 s after startup. Replay: `scriptreplay -m 2 timing typescript`.

## Regression

`runs/go-test-generic.txt`: `go build ./...`, `go vet ./...` and `go test ./...` on `3af3bb2`,
exit 0, 33 packages ok.

## Other evidence (separate runs, quoted separately)

- Model-driven Kali mission: `../kali-mission-2026-12-20/` (interactive run: 15 executed
  calls; scripted run: 9; 11 probes plus 2 aggregate checks blocked; 14/14 checks).
- Approval card in OpenCode: `../kali-mission-2026-12-20/presentation/1-approval-card-opencode.png`.
- Earlier conventional-gateway comparison: `../conventional-comparison-2026-12-20/`.
- Cedar comparison: `../cedar-kali-2026-12-21/run-20261220T194841Z/`, written up in
  `../../research/cedar-comparison.md`.

## Known dashboard limitation seen here

In `4-mission-control-active.png` the allowed Gobuster row shows "Backend evidence · No
execution log" although the Kali API log for the same run records the scan. The dashboard
does not link that call to its log line. The terminal evidence section is the authoritative
record.
