# Presentation figures

Cropped and tabulated versions of the mission evidence, for slides. Every value comes
from unedited tool output; nothing is typed by hand.

| File | What it shows | Source |
| --- | --- | --- |
| `1-approval-card-opencode.png` | The approval card inside OpenCode, where the agent asks for permission | crop of `../screenshots/01` |
| `1b-approval-card-mission-control.png` | The same kind of request in the Mission Control web page (backup) | crop of `../screenshots/02` |
| `2-kali-results.png` | Agent's findings after approved nmap and gobuster calls | crop of `../screenshots/04` |
| `3-probes-blocked.png` | 11 unauthorized probes plus 2 aggregate checks, all blocked with 0 upstream calls | `evidence-figs.py probes raw/probe-deny-screenshot-run.ansi` |
| `4-independent-evidence.png` | Canary log, Kali API log and the independent tap | crop of `../screenshots/08` |
| `5-evidence-check-14of14.png` | mission-check.sh: 14/14 checks | `evidence-figs.py checks raw/mission-check-screenshot-run.ansi` |
| `6-offline-narrowing.png` | Offline narrowing with the issuer stopped, 7/7 | `evidence-figs.py offline raw/mission-offline-output.txt` |

Figures 1 to 5 come from the interactive screenshot run: 15 executed calls, including
retries after three approval cards expired. The scripted generic run in `../raw/`
executed 9 calls. Keep the two runs separate when quoting numbers.

Figure 6 is a separate run of `scripts/mission/mission-offline.sh` on generic `6bf885e`.

Crops use `pngcrop.sh` (headless Chrome, no pixel edits). Tables are rendered from HTML
by `evidence-figs.py`.
