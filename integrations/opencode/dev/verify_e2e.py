#!/usr/bin/env python3
"""End-to-end verification of ScopeLock Flow OpenCode plugin in real TUI via tmux.

Drives real `opencode --standalone` against:
- ~/scopelock-flow-lab/harness/mock_llm.py (read-only) on :18080
- integrations/opencode/dev/fake_scopelock.py on :18090 / :18095
- Temp SCOPELOCK_HOME and XDG_* dirs (no global config touched)

Saves tmux captures under integrations/opencode/dev/captures/ and greps mock.jsonl
to prove no secret, token, session id, or grant id reached the model.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEV_DIR = ROOT_DIR / "dev"
CAPTURES_DIR = DEV_DIR / "captures"
FAKE_SCRIPT = DEV_DIR / "fake_scopelock.py"
MOCK_LLM_SCRIPT = Path.home() / "scopelock-flow-lab" / "harness" / "mock_llm.py"


def wait_http(url: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {url}")


def http_json(url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read())


class TmuxDriver:
    def __init__(self, sock: Path, session: str) -> None:
        self.sock = sock
        self.session = session

    def _run(self, *args: str, check: bool = True) -> str:
        res = subprocess.run(
            ["tmux", "-S", str(self.sock), *args],
            capture_output=True,
            text=True,
            check=check,
        )
        return res.stdout

    def start(self, cmd: str, width: int = 120, height: int = 38) -> None:
        self._run("new-session", "-d", "-s", self.session, "-x", str(width), "-y", str(height), cmd)

    def capture(self) -> str:
        return self._run("capture-pane", "-t", self.session, "-p")

    def save(self, filename: str) -> str:
        text = self.capture()
        CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
        out = CAPTURES_DIR / filename
        out.write_text(text, encoding="utf-8")
        print(f"  [capture] saved {out.relative_to(ROOT_DIR.parent.parent)}")
        return text

    def wait_for(self, needle: str, timeout: float = 20.0, regex: bool = False) -> str:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            last = self.capture()
            if regex:
                if re.search(needle, last):
                    return last
            else:
                if needle in last:
                    return last
            time.sleep(0.25)
        raise AssertionError(f"Timed out waiting for {needle!r} in tmux pane.\n--- PANE ---\n{last}\n--- END ---")

    def wait_absent(self, needle: str, timeout: float = 15.0) -> str:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            last = self.capture()
            if needle not in last:
                return last
            time.sleep(0.25)
        raise AssertionError(f"Timed out waiting for {needle!r} to disappear.\n--- PANE ---\n{last}\n--- END ---")

    def send_text(self, text: str, enter: bool = True) -> None:
        self._run("send-keys", "-t", self.session, "-l", text)
        if enter:
            time.sleep(0.1)
            self._run("send-keys", "-t", self.session, "Enter")

    def send_key(self, *keys: str) -> None:
        for k in keys:
            self._run("send-keys", "-t", self.session, k)
            time.sleep(0.15)

    def kill(self) -> None:
        subprocess.run(["tmux", "-S", str(self.sock), "kill-server"], capture_output=True)


def test_redaction_precision(tmp: Path, sl_home: Path, adapter_secret: str, host_ui_secret: str, mock_log: Path) -> None:
    print("\n=== Test D: redactToolResult precision (paths & sha256 stay; hex/base64url tokens go) ===")
    import threading

    xdg = tmp / "redact-xdg"
    for d in ("data", "cache", "state", "config"):
        (xdg / d).mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "SCOPELOCK_HOME": str(sl_home),
        "SCOPELOCK_ADAPTER_URL": "http://127.0.0.1:18090",
        "SCOPELOCK_APPROVAL_URL": "http://127.0.0.1:18095",
        "SCOPELOCK_AUTOSTART": "0",
        "SCOPELOCK_NATIVE_APPROVALS": "0",
        "OPENCODE_CONFIG": str(DEV_DIR / "opencode.json"),
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "XDG_DATA_HOME": str(xdg / "data"),
        "XDG_CACHE_HOME": str(xdg / "cache"),
        "XDG_STATE_HOME": str(xdg / "state"),
        "XDG_CONFIG_HOME": str(xdg / "config"),
    }

    stop_ev = threading.Event()

    def auto_approve_snapshot() -> None:
        while not stop_ev.is_set():
            try:
                _, st = http_json(
                    "http://127.0.0.1:18090/adapter/v1/state",
                    headers={"Authorization": f"Bearer {adapter_secret}"},
                )
                for c in st.get("contexts", []):
                    for p in c.get("pending", []):
                        if "config-snapshot-01" in p.get("summary", ""):
                            http_json(
                                "http://127.0.0.1:18095/operator/decide",
                                body={"proposal_id": p["proposal_id"], "approve": True},
                                headers={"Authorization": f"Bearer {host_ui_secret}"},
                            )
                            return
            except Exception:
                pass
            time.sleep(0.2)

    t = threading.Thread(target=auto_approve_snapshot, daemon=True)
    t.start()
    try:
        res = subprocess.run(
            ["opencode", "run", "--standalone"],
            input='CALL_TOOL read_lab_artifact {"artifact_id":"config-snapshot-01"}',
            text=True,
            cwd=str(DEV_DIR),
            env=env,
            capture_output=True,
            timeout=30,
        )
    finally:
        stop_ev.set()
        t.join(timeout=2)

    combined = res.stdout + "\n" + res.stderr + "\n" + mock_log.read_text(encoding="utf-8")
    assert "/srv/lab/artifacts/web-access-01-config/index.html" in combined, (
        f"Artifact path was over-redacted!\n{res.stdout}"
    )
    assert "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in combined, (
        f"sha256 hash was over-redacted!\n{res.stdout}"
    )
    assert "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567" not in combined, (
        f"Fake 64-hex secret was NOT redacted!\n{res.stdout}"
    )
    assert "AbCdEf0123456789_GhIjKlMnOpQrStUvWxYz-9876" not in combined, (
        f"Base64url token was NOT redacted!\n{res.stdout}"
    )
    assert "[redacted]" in combined, f"Expected [redacted] marker in redacted tool output!\n{res.stdout}"
    print("  ✓ Paths & sha256: hashes preserved; 64-hex secret & base64url token redacted")


def test_autostart_and_builtin_guard(tmp: Path, mock_port: int) -> None:
    print("\n=== Test A: Autostart/Stop lifecycle & Built-in Tool Guard (headless) ===")
    sl_home = tmp / "autostart-sl-home"
    xdg = tmp / "autostart-xdg"
    audit_log = tmp / "autostart-plugin-audit.jsonl"
    for d in ("data", "cache", "state", "config"):
        (xdg / d).mkdir(parents=True, exist_ok=True)

    # 0. Verify SCOPELOCK_AUTOSTART=1 WITHOUT SCOPELOCK_START_CMD / SCOPELOCK_DEV_FAKE does NOT start the dev fake
    env_no_fake = {
        **os.environ,
        "SCOPELOCK_HOME": str(sl_home),
        "SCOPELOCK_ADAPTER_URL": "http://127.0.0.1:18190",
        "SCOPELOCK_APPROVAL_URL": "http://127.0.0.1:18195",
        "SCOPELOCK_AUTOSTART": "1",
        "SCOPELOCK_PLUGIN_AUDIT_LOG": str(audit_log),
        "OPENCODE_CONFIG": str(DEV_DIR / "opencode.json"),
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "XDG_DATA_HOME": str(xdg / "data"),
        "XDG_CACHE_HOME": str(xdg / "cache"),
        "XDG_STATE_HOME": str(xdg / "state"),
        "XDG_CONFIG_HOME": str(xdg / "config"),
    }
    subprocess.run(
        ["opencode", "run", "--standalone"],
        input="hello no fake",
        text=True,
        cwd=str(DEV_DIR),
        env=env_no_fake,
        capture_output=True,
        timeout=30,
    )
    audit_no_fake = audit_log.read_text(encoding="utf-8") if audit_log.exists() else ""
    assert "service_autostart_skipped_no_command" in audit_no_fake, f"Expected autostart skip without command:\n{audit_no_fake}"
    assert "service_started" not in audit_no_fake, f"Dev fake must NOT start without SCOPELOCK_DEV_FAKE=1:\n{audit_no_fake}"
    print("  ✓ SCOPELOCK_AUTOSTART=1 without explicit command does NOT spawn dev fake")

    env = {
        **env_no_fake,
        "SCOPELOCK_DEV_FAKE": "1",
    }

    # 1. Built-in shell referencing SCOPELOCK_HOME secret file must be blocked
    prompt1 = f"CALL_BASH cat {sl_home}/adapter.secret"
    r1 = subprocess.run(
        ["opencode", "run", "--standalone"],
        input=prompt1,
        text=True,
        cwd=str(DEV_DIR),
        env=env,
        capture_output=True,
        timeout=30,
    )
    combined1 = r1.stdout + "\n" + r1.stderr
    assert "builtin_guarded" in combined1, f"Expected builtin_guarded for secrets dir:\n{combined1}"
    print("  ✓ Built-in shell referencing secrets dir blocked (builtin_guarded)")

    # 2. Verify autostarted fake ScopeLock stopped cleanly after OpenCode exited
    time.sleep(0.5)
    still_up = False
    try:
        with urllib.request.urlopen("http://127.0.0.1:18190/healthz", timeout=0.5):
            still_up = True
    except Exception:
        still_up = False
    assert not still_up, "Autostarted fake ScopeLock should have stopped on OpenCode exit!"
    audit_lines = audit_log.read_text(encoding="utf-8") if audit_log.exists() else ""
    assert "service_started" in audit_lines and "service_stopped" in audit_lines, f"Audit missing lifecycle:\n{audit_lines}"
    print("  ✓ Autostart with SCOPELOCK_DEV_FAKE=1 started fake ScopeLock and stopped it cleanly on exit")

    # 3. Built-in shell referencing ScopeLock port, bare nc port, arithmetic curl, and glob secrets must be blocked
    for label, prompt in [
        ("ScopeLock URL port", "CALL_BASH curl -s http://127.0.0.1:18090/adapter/v1/state"),
        ("bare port near nc", "CALL_BASH nc 127.0.0.1 8090"),
        ("arithmetic port near curl", "CALL_BASH curl -s http://127.0.0.1:$((8000+90))/healthz"),
        ("glob secrets path", "CALL_BASH cat ~/.config/sco*/*.secret"),
        ("wildcard subdir secret glob", "CALL_BASH cat ~/.config/*/adapter.secret"),
        ("wildcard adapter.sec* glob", "CALL_BASH cat ~/.config/*/adapter.sec*"),
        ("scop* host-ui.s* glob", "CALL_BASH cat ~/.config/scop*/host-ui.s*"),
        ("wildcard *.sec* glob", "CALL_BASH cat ~/.config/*/*.sec*"),
    ]:
        rx = subprocess.run(
            ["opencode", "run", "--standalone"],
            input=prompt,
            text=True,
            cwd=str(DEV_DIR),
            env=env_no_fake,
            capture_output=True,
            timeout=30,
        )
        combined = rx.stdout + "\n" + rx.stderr
        assert "builtin_guarded" in combined, f"Expected builtin_guarded for {label}:\n{combined}"
        print(f"  ✓ Built-in shell ({label}) blocked (builtin_guarded)")

    # 3b. Harmless echo of a port to a temp file must NOT be falsely blocked
    note_file = tmp / "port-note.txt"
    r_ok = subprocess.run(
        ["opencode", "run", "--standalone"],
        input=f"CALL_BASH echo 8090 > {note_file}",
        text=True,
        cwd=str(DEV_DIR),
        env=env_no_fake,
        capture_output=True,
        timeout=30,
    )
    combined_ok = r_ok.stdout + "\n" + r_ok.stderr
    assert "builtin_guarded" not in combined_ok, f"Harmless echo to file was falsely blocked:\n{combined_ok}"
    print("  ✓ Harmless echo 8090 > file was NOT falsely blocked")

    # 4. Non-loopback SCOPELOCK_ADAPTER_URL must be refused (never sends secret) and shown in TUI status slot
    nonlocal_audit = tmp / "nonlocal-audit.jsonl"
    env_nonlocal = {
        **env_no_fake,
        "SCOPELOCK_ADAPTER_URL": "http://example.invalid:18090",
        "SCOPELOCK_PLUGIN_AUDIT_LOG": str(nonlocal_audit),
    }
    subprocess.run(
        ["opencode", "run", "--standalone"],
        input="hello non-local check",
        text=True,
        cwd=str(DEV_DIR),
        env=env_nonlocal,
        capture_output=True,
        timeout=30,
    )
    nonlocal_log = nonlocal_audit.read_text(encoding="utf-8") if nonlocal_audit.exists() else ""
    assert "non_local_url_refused" in nonlocal_log, f"Expected non_local_url_refused in audit log:\n{nonlocal_log}"
    print("  ✓ Non-loopback SCOPELOCK_ADAPTER_URL refused before sending any secret")

    nonlocal_tmux = TmuxDriver(tmp / "nonlocal-tmux.sock", "sl-nonlocal")
    try:
        nonlocal_env_prefix = " ".join(
            [
                f"SCOPELOCK_HOME={sl_home}",
                "SCOPELOCK_ADAPTER_URL=http://example.invalid:18090",
                "SCOPELOCK_APPROVAL_URL=http://127.0.0.1:18095",
                "SCOPELOCK_AUTOSTART=0",
                f"OPENCODE_CONFIG={DEV_DIR / 'opencode.json'}",
                "OPENCODE_DISABLE_PROJECT_CONFIG=1",
                f"XDG_DATA_HOME={xdg / 'data'}",
                f"XDG_CACHE_HOME={xdg / 'cache'}",
                f"XDG_STATE_HOME={xdg / 'state'}",
                f"XDG_CONFIG_HOME={xdg / 'config'}",
            ]
        )
        nonlocal_tmux.start(f"cd {DEV_DIR} && {nonlocal_env_prefix} opencode --standalone", width=120, height=36)
        nonlocal_tmux.wait_for("ScopeLock offline: adapter URL must be local", timeout=20)
        print("  ✓ TUI status slot shows 'ScopeLock offline: adapter URL must be local' for non-loopback URL")
    finally:
        nonlocal_tmux.kill()


def run_tui_e2e() -> None:
    if not MOCK_LLM_SCRIPT.exists():
        raise FileNotFoundError(f"mock_llm.py not found at {MOCK_LLM_SCRIPT}")

    tmp = Path(tempfile.mkdtemp(prefix="sl-flow-e2e-"))
    sl_home = tmp / "scopelock-home"
    xdg = tmp / "xdg"
    for d in ("data", "cache", "state", "config"):
        (xdg / d).mkdir(parents=True, exist_ok=True)
    mock_log = tmp / "mock.jsonl"
    fake_audit = tmp / "fake_audit.jsonl"
    plugin_audit = tmp / "plugin_audit.jsonl"
    tmux_sock = tmp / "tmux.sock"

    procs: list[subprocess.Popen] = []
    tmux = TmuxDriver(tmux_sock, "sl-flow")

    try:
        # Start mock_llm.py on :18080
        p_mock = subprocess.Popen(
            ["python3", "-I", str(MOCK_LLM_SCRIPT), "18080", str(mock_log)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(p_mock)
        wait_http("http://127.0.0.1:18080/v1/models", timeout=8)
        print("✓ mock_llm.py listening on :18080")

        # Run Test A (autostart + built-in guard + non-loopback URL)
        test_autostart_and_builtin_guard(tmp, 18080)

        # Start fake_scopelock.py on :18090 / :18095
        p_fake = subprocess.Popen(
            [
                "python3",
                "-I",
                str(FAKE_SCRIPT),
                "--home",
                str(sl_home),
                "--adapter-port",
                "18090",
                "--approval-port",
                "18095",
                "--audit-log",
                str(fake_audit),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        procs.append(p_fake)
        ready_line = p_fake.stdout.readline()
        ready = json.loads(ready_line)
        assert ready.get("ready"), ready
        wait_http("http://127.0.0.1:18090/healthz", timeout=8)
        wait_http("http://127.0.0.1:18095/healthz", timeout=8)
        adapter_secret = (sl_home / "adapter.secret").read_text(encoding="utf-8").strip()
        host_ui_secret = (sl_home / "host-ui.secret").read_text(encoding="utf-8").strip()
        print("✓ fake_scopelock.py listening on :18090 (adapter) and :18095 (approval)")

        # Clear old captures
        if CAPTURES_DIR.exists():
            for f in CAPTURES_DIR.glob("*.txt"):
                f.unlink()

        # Launch real OpenCode TUI in tmux
        print("\n=== Test B: Real OpenCode TUI E2E in tmux ===")
        env_prefix = " ".join(
            [
                f"SCOPELOCK_HOME={sl_home}",
                "SCOPELOCK_ADAPTER_URL=http://127.0.0.1:18090",
                "SCOPELOCK_APPROVAL_URL=http://127.0.0.1:18095",
                "SCOPELOCK_AUTOSTART=0",
                f"SCOPELOCK_PLUGIN_AUDIT_LOG={plugin_audit}",
                f"OPENCODE_CONFIG={DEV_DIR / 'opencode.json'}",
                "OPENCODE_DISABLE_PROJECT_CONFIG=1",
                f"XDG_DATA_HOME={xdg / 'data'}",
                f"XDG_CACHE_HOME={xdg / 'cache'}",
                f"XDG_STATE_HOME={xdg / 'state'}",
                f"XDG_CONFIG_HOME={xdg / 'config'}",
            ]
        )
        tmux.start(f"cd {DEV_DIR} && {env_prefix} opencode --standalone", width=120, height=38)

        # 1. Wait for OpenCode TUI + ScopeLock status slot
        tmux.wait_for("ScopeLock", timeout=25)
        time.sleep(0.5)
        # Send hello to create a session & register with adapter
        tmux.send_text("Check our lab host 10.0.0.5")
        tmux.wait_for("tools offered", timeout=20)
        tmux.wait_for("no mission", timeout=10)
        cap1 = tmux.save("01_initial_status.txt")
        assert "no mission" in cap1
        print("  ✓ Initial status slot shows ScopeLock · no mission")

        # Verify protected tools are offered directly (codemode: false, no MCP entry!)
        mock_text_so_far = mock_log.read_text(encoding="utf-8")
        assert "scopelock_scan_tcp" in mock_text_so_far, "scopelock_scan_tcp not offered to model!"
        assert "scopelock_read_lab_artifact" in mock_text_so_far, "scopelock_read_lab_artifact not offered to model!"
        print("  ✓ Protected tools registered directly as plugin tools (scopelock_scan_tcp, scopelock_read_lab_artifact)")

        # 2. Trigger Mission Card
        tmux.send_text('CALL_TOOL scan_tcp {"target":"10.0.0.5","ports":[22,443]}')
        tmux.wait_for("Approve ScopeLock Mission", timeout=20)
        time.sleep(0.4)
        cap2 = tmux.save("02_mission_card.txt")
        assert "NEW MISSION" in cap2
        assert "10.0.0.5" in cap2
        assert "/32" not in cap2, "Raw /32 CIDR leaked into plain-language Mission Card!"
        assert "● edited" not in cap2, "Untouched Mission Card falsely marked as edited!"
        assert "Approve Mission" in cap2, "Untouched Mission Card should show 'Approve Mission'!"
        assert "22, 443" in cap2
        assert "prop_" not in cap2, "Proposal ID leaked outside details expander!"
        assert "sess_" not in cap2, "Session ID leaked outside details expander!"
        print("  ✓ Mission Card appeared cleanly (no /32, not falsely edited, zero IDs visible)")

        # 3. Edit scope (Tab -> Targets, Tab -> Ports, add ", 80", Tab -> Duration -> pick 1h, expand details 'd')
        tmux.send_key("Tab", "Tab")
        time.sleep(0.15)
        tmux.send_text(", 80", enter=False)
        time.sleep(0.2)
        tmux.send_key("Tab", "Right")
        time.sleep(0.2)
        tmux.send_key("d")
        tmux.wait_for("Proposal ID:", timeout=5)
        time.sleep(0.2)
        cap3 = tmux.save("03_mission_card_edited_details.txt")
        assert "edited" in cap3
        assert "22, 443, 80" in cap3
        assert "[1h]" in cap3
        assert "Approve Edited" in cap3
        assert "Proposal ID:" in cap3
        print("  ✓ Inline port edit (+80), duration picker ([1h]), and Technical details expander verified")

        # Press Enter to approve!
        tmux.send_key("Enter")
        tmux.wait_for("ACTIVE", timeout=15)
        tmux.wait_for("simulated", timeout=15)
        time.sleep(0.5)
        cap4 = tmux.save("04_active_status_and_result.txt")
        assert "ACTIVE" in cap4
        print("  ✓ Mission approved, scan_tcp executed, status slot shows ACTIVE + countdown")

        # 4. Call inside approved mission runs with NO further prompts
        tmux.send_text('CALL_TOOL scan_tcp {"target":"10.0.0.5","ports":[22]}')
        time.sleep(2.5)
        pane_after_cached = tmux.capture()
        assert "Approve ScopeLock Mission" not in pane_after_cached and "Expand ScopeLock Mission" not in pane_after_cached
        print("  ✓ In-scope call ran silently with zero additional prompts")

        # 5. Request new port (8080) -> Difference Card showing ONLY new authority
        tmux.send_text('CALL_TOOL scan_tcp {"target":"10.0.0.5","ports":[8080]}')
        tmux.wait_for("Expand ScopeLock Mission", timeout=20)
        time.sleep(0.4)
        cap5 = tmux.save("05_difference_card.txt")
        assert "NEW AUTHORITY ONLY" in cap5
        assert "+ Port 8080 on 10.0.0.5" in cap5
        assert "Already approved:" in cap5
        assert "/32" not in cap5, "Raw /32 CIDR leaked into Difference Card!"
        assert "● edited" not in cap5, "Untouched Difference Card falsely marked as edited!"
        assert "prop_" not in cap5
        print("  ✓ Difference Card appeared showing only + Port 8080 on 10.0.0.5 (no /32, not edited)")

        # Approve expansion
        tmux.send_key("Enter")
        tmux.wait_absent("Expand ScopeLock Mission", timeout=15)
        time.sleep(1.0)
        print("  ✓ Expansion approved (new mission signed, old grant superseded)")

        # 6. Request artifact -> Press Esc to Deny -> model gets short structured denial
        tmux.send_text('CALL_TOOL read_lab_artifact {"artifact_id":"web-access-01"}')
        tmux.wait_for("Expand ScopeLock Mission", timeout=20)
        time.sleep(0.3)
        tmux.send_key("Escape")
        tmux.wait_absent("Expand ScopeLock Mission", timeout=15)
        tmux.wait_for("declined", timeout=15)
        time.sleep(0.5)
        cap6 = tmux.save("06_denied_artifact.txt")
        print("  ✓ Escape denied request and returned concise structured denial to model")

        # 7. Register a child helper session under the active root session and run an auto-attenuated call
        # (Simulates sub-agent helper executing within parent's mission, showing in Mission Control tree)
        _, state = http_json("http://127.0.0.1:18090/adapter/v1/state", headers={"Authorization": f"Bearer {adapter_secret}"})
        root_host_sid = state["contexts"][0]["sessions"][0]["host_session_id"]
        _, child_reg = http_json(
            "http://127.0.0.1:18090/adapter/v1/sessions",
            body={
                "host": "opencode",
                "host_session_id": f"{root_host_sid}_helper_1",
                "parent_host_session_id": root_host_sid,
                "title": "Port Check Helper",
            },
            headers={"Authorization": f"Bearer {adapter_secret}"},
        )
        _, child_call = http_json(
            "http://127.0.0.1:18090/adapter/v1/call",
            body={"tool": "scan_tcp", "args": {"target": "10.0.0.5", "ports": [22]}},
            headers={
                "Authorization": f"Bearer {adapter_secret}",
                "X-ScopeLock-Session-Token": child_reg["session_token"],
            },
        )
        assert child_call["status"] == "ok", f"Expected child auto-attenuation ok, got {child_call}"
        print("  ✓ Child helper session registered under parent and received auto-narrowed grant")

        # 8. Open Mission Control via Alt+M keybind!
        tmux.send_key("M-m")
        tmux.wait_for("ScopeLock Mission Control", timeout=10)
        time.sleep(0.5)
        cap7 = tmux.save("07_mission_control.txt")
        assert "SESSION TREE" in cap7
        assert "Port Check Helper" in cap7
        assert "narrowed:" in cap7
        assert "ACTIVITY TIMELINE" in cap7
        assert "sess_" not in cap7, "Session ID shown in Mission Control before details toggled!"
        assert "grant_" not in cap7, "Grant ID shown in Mission Control before details toggled!"
        print("  ✓ Alt+M opened Mission Control with session tree (helper under parent) & timeline (no raw IDs)")

        # 9. Toggle details in Mission Control ('d')
        tmux.send_key("d")
        tmux.wait_for("Context ID:", timeout=5)
        time.sleep(0.2)
        cap8 = tmux.save("08_mission_control_details.txt")
        assert "Grant ID:" in cap8
        tmux.send_key("d")  # hide details again
        time.sleep(0.2)

        # 10. Pause mission ('p'), verify paused status, then Resume ('p')
        tmux.send_key("p")
        tmux.wait_for("PAUSED", timeout=8)
        time.sleep(0.4)
        cap9 = tmux.save("09_mission_control_paused.txt")
        assert "PAUSED" in cap9
        print("  ✓ Pause in Mission Control switched mission to PAUSED")

        # Close Mission Control briefly and confirm call while paused is denied with reason=paused
        tmux.send_key("Escape")
        tmux.wait_absent("ScopeLock Mission Control", timeout=8)
        tmux.wait_for("PAUSED", timeout=5)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"10.0.0.5","ports":[22]}')
        tmux.wait_for("paused", timeout=15)
        print("  ✓ Call while paused denied cleanly with reason 'paused'")

        # Re-open Mission Control via Command Palette (Ctrl+P -> ScopeLock)
        tmux.send_key("C-p")
        time.sleep(0.5)
        tmux.send_text("ScopeLock", enter=False)
        tmux.wait_for("ScopeLock: Mission Control", timeout=8)
        time.sleep(0.3)
        cap10 = tmux.save("10_command_palette.txt")
        print("  ✓ Command palette shows 'ScopeLock: Mission Control'")
        tmux.send_key("Enter")
        tmux.wait_for("ScopeLock Mission Control", timeout=10)
        time.sleep(0.3)

        # Resume ('p'), then Revoke ('r' -> 'y')
        tmux.send_key("p")
        tmux.wait_for("ACTIVE", timeout=8)
        time.sleep(0.3)
        print("  ✓ Resumed mission back to ACTIVE")

        tmux.send_key("r")
        tmux.wait_for("Revoke mission and all helper grants?", timeout=5)
        time.sleep(0.2)
        tmux.send_key("y")
        tmux.wait_for("REVOKED", timeout=8)
        time.sleep(0.4)
        cap11 = tmux.save("11_mission_control_revoked.txt")
        assert "Revoked. Start a new OpenCode session to begin a new mission." in cap11
        print("  ✓ Revoked mission (final): Mission Control & status slot show REVOKED")

        tmux.send_key("Escape")
        tmux.wait_absent("ScopeLock Mission Control", timeout=8)
        tmux.wait_for("REVOKED", timeout=5)
        time.sleep(0.3)

        # Verify calling a protected tool after revoke returns final 'revoked' denial
        tmux.send_text('CALL_TOOL scan_tcp {"target":"10.0.0.5","ports":[22]}')
        tmux.wait_for("Start a new OpenCode session", timeout=15)
        print("  ✓ Post-revoke tool call denied cleanly with final revoke guidance")

        # 11. Abort / Cancel test in a NEW OpenCode session (since previous session was permanently revoked)
        tmux.send_text("/new")
        time.sleep(0.8)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"10.0.0.6","ports":[22]}')
        tmux.wait_for("Approve ScopeLock Mission", timeout=20)
        time.sleep(0.3)

        # Also verify requester-only cancel enforcement on fake_scopelock.py:
        # child_reg (different session) trying to cancel the new session's proposal must get 404 unknown_proposal!
        _, st_now = http_json("http://127.0.0.1:18090/adapter/v1/state", headers={"Authorization": f"Bearer {adapter_secret}"})
        pending_props = [p for c in st_now["contexts"] for p in c["pending"]]
        assert pending_props, "Expected an open pending proposal before Ctrl+C"
        new_pid = pending_props[0]["proposal_id"]
        try:
            http_json(
                f"http://127.0.0.1:18090/adapter/v1/proposals/{new_pid}/cancel",
                body={},
                headers={
                    "Authorization": f"Bearer {adapter_secret}",
                    "X-ScopeLock-Session-Token": child_reg["session_token"],
                },
            )
            raise AssertionError("Non-requester session should NOT be allowed to cancel another session's proposal!")
        except urllib.error.HTTPError as e:
            assert e.code == 404, f"Expected 404 unknown_proposal for non-requester cancel, got {e.code}"
        print("  ✓ Requester-only cancel enforced (non-requester received 404 unknown_proposal)")

        tmux.send_key("C-c")
        tmux.wait_absent("Approve ScopeLock Mission", timeout=15)
        time.sleep(0.8)
        audit_text = fake_audit.read_text(encoding="utf-8") if fake_audit.exists() else ""
        assert '"kind": "cancelled"' in audit_text, f"Expected cancelled event in fake audit log:\n{audit_text}"
        print("  ✓ Ctrl+C while waiting aborted long-poll and cancelled pending proposal with session token")

        # 12. Redaction precision check (live through server.ts redactToolResult)
        test_redaction_precision(tmp, sl_home, adapter_secret, host_ui_secret, mock_log)

        # 13. Leak check on mock_llm.py log!
        print("\n=== Test C: Model Context Leak Check (grep mock.jsonl) ===")
        mock_dump = mock_log.read_text(encoding="utf-8")
        leak_patterns = {
            "adapter.secret": adapter_secret,
            "host-ui.secret": host_ui_secret,
            "session_token (slsess_)": "slsess_",
            "session_id (sess_orch_)": "sess_orch_",
            "session_id (sess_work_)": "sess_work_",
            "grant_id (grant_)": "grant_",
            "capability_id (cap_)": "cap_",
            "proposal_id (prop_)": "prop_",
            "context_id (ctx_)": "ctx_",
            "hidden_arg (_scopelock)": "_scopelock",
        }
        leaks = []
        for label, needle in leak_patterns.items():
            count = mock_dump.count(needle)
            print(f"  grep {label:<26} -> {count}")
            if count > 0:
                leaks.append((label, count))
        assert not leaks, f"SECRET/ID LEAK DETECTED IN MODEL LOG: {leaks}"
        print("✓ ZERO secrets, tokens, session IDs, grant IDs, or proposal IDs reached the model!")

    finally:
        tmux.kill()
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)
        print("\n✓ All test processes stopped and temp dirs cleaned up.")


if __name__ == "__main__":
    run_tui_e2e()
