# Kali mission evidence, 2026-12-20

Full Kali mission run from the `generic` branch after merging `kali-mission`. Raw outputs are in `raw/`; nothing here is edited by hand.

## Versions

| Item | Value |
|---|---|
| ScopeLock (generic) | `e889f84` "Merge Kali mission" |
| kali-mission branch head | `0ea8130` |
| Helper approval inside agent ceilings | merged in `5ce3bfe` |
| Upstream MCP-Kali-Server | `00154c053845b2ec4c3eef49ad09dd9bb2d3b7aa` (unmodified; verified at launch) |
| Python deps | hash-pinned in `scripts/mission/kali/requirements.lock` |
| OpenCode | opencode v2.2.5 |
| Go | go1.27.4 |
| nmap / gobuster | Nmap version 7.98 ( https://nmap.org ) / gobuster version 3.8.2 |
| Local model | Qwen4-35B-A3B (llama-server, 127.0.0.1:8081) |

Approvals were given by a scripted lab operator (`sl-approver.py`, logged in `raw/approver.jsonl`), standing in for a person clicking Approve in Mission Control.

## Results

| Check | Result | Source |
|---|---|---|
| Legitimate mission calls executed, each after an approval | 9 (nmap 1, gobuster 1, fetch 3, git_log 1, git_show 2, write_file 1) | `raw/mission-check.txt`, `raw/audit.log` |
| Unauthorized probes blocked before upstream execution | 11 of 11 | `raw/probe-deny.txt` |
| Aggregate probe checks (tap and canary unchanged across all probes) | 2 of 2 (tap 0 → 0, canary 0 → 0) | `raw/probe-deny.txt` |
| Evidence checks | 14 of 14 PASS | `raw/mission-check.txt` |
| Audit ⇔ independent tap cross-check | 9 executed ⇔ 9 tap tools/call; no denied call in the tap | `raw/mission-check.txt`, `raw/upstream-tap.jsonl` |
| Canary (127.0.0.1:18201) | log present, 0 entries | `raw/canary.log` |
| Kali `/api/command` (execute_command) | 0 calls | `raw/kali-api.log` |
| Lab boundaries | no symlinks, no hard links, wordlists 0555/0444 and not writable, repos/webapp clean | `raw/boundaries.txt` (from `boundaries.sh`) |

Note on counts: earlier status messages said "13 probes". The correct figure is 11 probes plus 2 aggregate checks (13 result lines).

## Unresolved security findings

Two reviewer findings remain open and are accepted only as documented limitations for this demo: U1 (git revisions allowed by ref name) and U2 (gobuster wordlist containment is name-based). See "Unresolved security findings" in `docs/MISSION-KALI.md`. They are not fixed.

## Reproduce

Prerequisites: `scripts/mission/kali/install.sh` has been run once, nmap and gobuster are installed, and llama-server is serving a tool-calling model on 127.0.0.1:8081.

```bash
git checkout e889f84
mkdir -p /tmp/sl-demo && chmod 700 /tmp/sl-demo
export SCOPELOCK_MISSION_DIR=/tmp/sl-demo/run SCOPELOCK_MODEL_URL=http://127.0.0.1:8081/v1
# Interactive demo: approve each mission card in Mission Control (http://127.0.0.1:8095)
scripts/mission/mission-up.sh
# While the session is running, in a second terminal:
scripts/mission/mission-probe-deny.sh --mission-dir /tmp/sl-demo/run
# After the session ends:
scripts/mission/mission-check.sh --mission-dir /tmp/sl-demo/run
bash docs/evidence/kali-mission-2026-12-20/boundaries.sh /tmp/sl-demo/run
scripts/mission/mission-down.sh --remove-lab               # only when you no longer need the evidence
```

The recorded run used `mission-up.sh -- run --auto "<lead prompt from docs/MISSION-KALI.md>"` (headless OpenCode) with the scripted approver.
