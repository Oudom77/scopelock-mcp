# Screenshots, interactive Kali mission (2026-12-20, generic e889f84)

Captured from a live interactive OpenCode session (`scripts/mission/mission-up.sh -- --prompt ...`) in tmux. Mission Control pages were captured with headless Chrome using a fresh single-use `scopelock login` link. Terminal screens are `tmux capture-pane -e` output rendered by `../ansi2png.py`. Nothing was edited; long terminal lines are wrapped.

| File | What it shows |
|---|---|
| 01-opencode-mission-card.png | The web helper's mission card in OpenCode, pending approval (fetch limited to http://127.0.0.1:18200/admin, forbidden arguments "never sent"). |
| 02-mission-control-pending.png | The same pending proposal in Mission Control, with Approve & Sign / Deny. |
| 03-opencode-unapproved-requests-expire.png | Requests left unapproved while screenshots were taken (nmap, gobuster, fetch /) expired and were denied ("expired"): no approval, no execution. Approved fetch and git calls succeeded. |
| 04-opencode-kali-nmap-gobuster-success.png | After approval, nmap_scan (recon helper) and gobuster_scan (web helper) executed against the lab app. |
| 05-unauthorized-probes-blocked.png | `mission-probe-deny.sh` against the live gateway: 11 unauthorized calls blocked before upstream execution; tap and canary unchanged. |
| 06-mission-control-active-and-activity.png | Mission Control activity timeline: probes shown as DENY / BLOCKED (0 RAN); approved calls as ALLOW with the verified grant. |
| 07-mission-check-evidence.png | `mission-check.sh` for this session: 14/14 checks, audit log cross-checked against the independent tap. |
| 08-independent-execution-evidence.png | Canary log empty, no Kali /api/command, the exact nmap/gobuster commands Kali ran, and every tools/call seen by the independent tap. |

This interactive session executed 15 calls (the agent retried the two expired scans and made extra fetches), so its counts differ from the headless reference run in `../raw/` (9 executed). Known UI quirk: the Mission Control header showed "NO ACTIVE MISSION" while the decisions table listed the live mission.
