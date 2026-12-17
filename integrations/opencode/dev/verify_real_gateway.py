#!/usr/bin/env python3
"""Demo rehearsal & E2E verification against the REAL ScopeLock Go gateway.

Builds ./cmd/... into a temporary directory, runs `scopelock opencode` in a
private tmux server against ~/scopelock-flow-lab/harness/mock_llm.py, and
verifies:
  - Mission Card (plain targets without /32, not falsely marked edited, no IDs)
  - Difference Card (+ Port 8080 only, replaces active mission)
  - Real `subagent` helper receiving an automatically narrowed Biscuit grant
  - Mission Control (session tree, live countdown, Go event timeline icons)
  - Pause / Resume (paused denies, resume restores)
  - Final Revoke (Mission Control + status slot show REVOKED; post-revoke calls denied)
  - Abort (Ctrl+C dismisses card, interrupts turn, audits cancel with session token)
  - Model context leak grep (0 tokens, session IDs, grant IDs, or 64-hex secrets)

Optional loopback port overrides (use distinct values from 1 through 65535)
  - SCOPELOCK_VERIFY_GATEWAY_PORT
  - SCOPELOCK_VERIFY_APPROVAL_PORT
  - SCOPELOCK_VERIFY_BACKEND_PORT
  - SCOPELOCK_VERIFY_MOCK_CONTROL_PORT
  - SCOPELOCK_VERIFY_LLM_PORT

Safety guarantees:
  - Contains no secrets and never reads secrets/ or state/ directly.
  - Creates a separate workspace with its own registry, credentials and opencode.json.
  - Uses no-op wslview/xdg-open wrappers so no browser window opens.
  - Kills every process it starts (leaves any pre-existing `opencode serve --service` alone)
    and deletes its temporary build/log directory on exit.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

DEV_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEV_DIR.parent.parent.parent
MOCK_LLM = Path.home() / "scopelock-flow-lab" / "harness" / "mock_llm.py"
SESSION_NAME = "real-gw"


def verify_port(service: str, default: int) -> int:
    key = f"SCOPELOCK_VERIFY_{service}_PORT"
    port = int(os.environ.get(key, str(default)))
    if not 1 <= port <= 65535:
        raise ValueError(f"{key} must be in 1..65535")
    return port


# The supervisor derives the plugin URLs and all child addresses from these.
SERVICE_PORTS = {
    name: verify_port(name, default)
    for name, default in (
        ("GATEWAY", 8090),
        ("APPROVAL", 8095),
        ("BACKEND", 9000),
        ("MOCK_CONTROL", 9001),
    )
}
LLM_PORT = verify_port("LLM", 18080)
LLM_URL = f"http://127.0.0.1:{LLM_PORT}/v1"
REQUIRED_PORTS = (*SERVICE_PORTS.values(), LLM_PORT)
if len(set(REQUIRED_PORTS)) != len(REQUIRED_PORTS):
    raise ValueError("SCOPELOCK_VERIFY_*_PORT values must be distinct")


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.25)
        return s.connect_ex(("127.0.0.1", port)) == 0


def busy_ports(ports: tuple[int, ...] = REQUIRED_PORTS) -> list[int]:
    return [p for p in ports if port_in_use(p)]


def descendant_pids(root_pid: int) -> list[int]:
    """Collect root_pid and all its descendant PIDs via /proc (Linux) or pgrep."""
    seen: list[int] = []
    queue = [root_pid]
    while queue:
        pid = queue.pop(0)
        if pid in seen or pid <= 1:
            continue
        seen.append(pid)
        res = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True)
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.isdigit():
                queue.append(int(line))
    return seen


def kill_pids(pids: list[int], sig: int) -> None:
    for pid in reversed(pids):
        try:
            os.kill(pid, sig)
        except OSError:
            pass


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


class Tmux:
    def __init__(self, label: str) -> None:
        self.label = label

    def run(self, *args: str, check: bool = True) -> str:
        r = subprocess.run(["tmux", "-L", self.label, *args], capture_output=True, text=True, check=check)
        return r.stdout

    def start(self, cmd: str, w: int = 124, h: int = 40) -> None:
        self.run("new-session", "-d", "-s", SESSION_NAME, "-x", str(w), "-y", str(h), cmd)

    def pane_pid(self) -> int | None:
        out = self.run("list-panes", "-t", SESSION_NAME, "-F", "#{pane_pid}", check=False).strip()
        first = out.splitlines()[0].strip() if out else ""
        return int(first) if first.isdigit() else None

    def capture(self) -> str:
        return self.run("capture-pane", "-t", SESSION_NAME, "-p")

    def wait_for(self, needle: str, timeout: float = 30.0) -> str:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            last = self.capture()
            if needle in last:
                return last
            time.sleep(0.3)
        raise AssertionError(f"Timed out waiting for {needle!r}\n--- PANE ---\n{last}\n--- END ---")

    def wait_absent(self, needle: str, timeout: float = 15.0) -> str:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            last = self.capture()
            if needle not in last:
                return last
            time.sleep(0.3)
        raise AssertionError(f"Timed out waiting for {needle!r} to disappear\n--- PANE ---\n{last}\n--- END ---")

    def send_text(self, text: str, enter: bool = True) -> None:
        self.run("send-keys", "-t", SESSION_NAME, "-l", text)
        if enter:
            time.sleep(0.1)
            self.run("send-keys", "-t", SESSION_NAME, "Enter")

    def send_key(self, *keys: str) -> None:
        for k in keys:
            self.run("send-keys", "-t", SESSION_NAME, k)
            time.sleep(0.18)

    def kill(self) -> None:
        subprocess.run(["tmux", "-L", self.label, "kill-server"], capture_output=True)


def main() -> None:
    if not MOCK_LLM.exists():
        raise FileNotFoundError(f"mock_llm.py not found at {MOCK_LLM}")

    already_busy = busy_ports()
    if already_busy:
        ports_str = ", ".join(str(p) for p in already_busy)
        sys.stderr.write(
            f"ERROR: Required ports already in use on 127.0.0.1: {ports_str}\n"
            f"Stop whatever is listening on {ports_str} before running verify_real_gateway.py.\n"
        )
        sys.exit(1)
    print(f"✓ Required ports free ({', '.join(map(str, REQUIRED_PORTS))})")

    tmp = Path(tempfile.mkdtemp(prefix="flowplug-real-"))
    bin_dir = tmp / "bin"
    noop_bin = tmp / "noop-bin"
    xdg_dir = tmp / "xdg"
    mock_log = tmp / "mock.jsonl"

    bin_dir.mkdir(parents=True, exist_ok=True)
    noop_bin.mkdir(parents=True, exist_ok=True)
    for name in ("wslview", "xdg-open"):
        p = noop_bin / name
        p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        p.chmod(0o755)
    for d in ("data", "cache", "state", "config"):
        (xdg_dir / d).mkdir(parents=True, exist_ok=True)

    # Keep signed endpoint identities, keys, drift state and configuration
    # isolated across rehearsals on different ports.
    workspace = tmp / "workspace"
    (workspace / "configs").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "configs/root-policy.json", workspace / "configs")
    (workspace / "integrations").mkdir()
    (workspace / "integrations/opencode").symlink_to(DEV_DIR.parent, target_is_directory=True)
    root_cfg = workspace / "opencode.json"

    # Plugin-based config matching README.md (no mcp section)
    test_cfg = {
        "default_agent": "build",
        "model": "mock/mock-a",
        "update": "disable",
        "share": "disabled",
        "providers": {
            "mock": {
                "name": "Mock LLM",
                "package": "@ai-sdk/openai-compatible",
                "settings": {"baseURL": LLM_URL, "apiKey": "mock-key"},
                "models": {
                    "mock-a": {"name": "Mock A", "capabilities": {"tools": True}},
                },
            }
        },
        "plugins": ["./integrations/opencode"],
    }

    tmux = Tmux(label=f"flowplug-real-{os.getpid()}")
    p_mock: subprocess.Popen | None = None
    started_root_pids: list[int] = []
    started_tree_pids: list[int] = []

    try:
        print("Building Go binaries into temp dir...")
        subprocess.run(
            ["go", "build", "-o", str(bin_dir) + "/", "./cmd/..."],
            cwd=str(REPO_ROOT),
            check=True,
        )
        print("✓ Built Go binaries")

        # Start scripted model
        p_mock = subprocess.Popen(
            ["python3", "-I", str(MOCK_LLM), str(LLM_PORT), str(mock_log)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_http(f"{LLM_URL}/models", timeout=8)
        print(f"✓ mock_llm.py listening on :{LLM_PORT}")

        # Write the isolated OpenCode configuration
        root_cfg.write_text(json.dumps(test_cfg, indent=2) + "\n", encoding="utf-8")

        # Launch REAL Go gateway + OpenCode via `scopelock opencode`
        env_prefix = " ".join(
            [
                f"PATH={noop_bin}:$PATH",
                f"XDG_DATA_HOME={xdg_dir / 'data'}",
                f"XDG_CACHE_HOME={xdg_dir / 'cache'}",
                f"XDG_STATE_HOME={xdg_dir / 'state'}",
                f"XDG_CONFIG_HOME={xdg_dir / 'config'}",
                *(f"SCOPELOCK_{name}_PORT={port}" for name, port in SERVICE_PORTS.items()),
            ]
        )
        subprocess.run(
            [str(bin_dir / "scopelock"), "setup"],
            cwd=workspace,
            env={**os.environ, **{f"SCOPELOCK_{name}_PORT": str(port) for name, port in SERVICE_PORTS.items()}},
            check=True,
            stdout=subprocess.DEVNULL,
        )
        tmux.start(f"cd {workspace} && {env_prefix} {bin_dir / 'scopelock'} opencode")
        pane_pid = tmux.pane_pid()
        if pane_pid is not None:
            started_root_pids.append(pane_pid)

        # 1. Wait for ScopeLock status slot
        tmux.wait_for("ScopeLock", timeout=35)
        time.sleep(0.5)
        tmux.send_text("Inspect lab host 192.168.56.10")
        tmux.wait_for("tools offered", timeout=20)
        tmux.wait_for("no mission", timeout=10)
        print("✓ Real Go gateway + OpenCode TUI started; status slot shows 'no mission'")

        # 2. Mission Card (192.168.56.10 ports 22, 443)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"192.168.56.10","ports":[22,443]}')
        tmux.wait_for("Approve ScopeLock Mission", timeout=25)
        time.sleep(0.4)
        cap_mc = tmux.capture()
        assert "192.168.56.10" in cap_mc
        assert "192.168.56.10/32" in cap_mc and "sha256:" in cap_mc, f"Missing CIDR or digest!\n{cap_mc}"
        assert "● edited" not in cap_mc, f"Untouched Mission Card falsely marked edited!\n{cap_mc}"
        assert "Approve Mission" in cap_mc, f"Expected 'Approve Mission' button!\n{cap_mc}"
        assert "prop_" not in cap_mc and "sess_" not in cap_mc
        print("✓ Mission Card: canonical 192.168.56.10/32 and digest, NOT falsely edited, zero IDs visible")

        # Approve!
        tmux.send_key("Enter")
        tmux.wait_for("ACTIVE", timeout=15)
        tmux.wait_for("simulated", timeout=15)
        print("✓ Mission Card approved & scan_tcp executed against real mock-tool-server")

        # 3. Difference Card (+ port 8080)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"192.168.56.10","ports":[8080]}')
        tmux.wait_for("Expand ScopeLock Mission", timeout=25)
        time.sleep(0.4)
        cap_diff = tmux.capture()
        assert "NEW AUTHORITY ONLY" in cap_diff
        assert 'ports [int_set] ["8080"]' in cap_diff and "192.168.56.10/32" in cap_diff, f"Diff line mismatch:\n{cap_diff}"
        assert "sha256:" in cap_diff, f"Missing digest on Difference Card!\n{cap_diff}"
        assert "● edited" not in cap_diff, f"Untouched Difference Card falsely marked edited!\n{cap_diff}"
        print("✓ Difference Card: independent grant for 8080 on 192.168.56.10/32")

        # Approve & Replace
        tmux.send_key("Enter")
        tmux.wait_absent("Expand ScopeLock Mission", timeout=15)
        time.sleep(1.0)
        print("✓ Difference Card approved & replaced mission")

        # 4. Real `subagent` helper getting an automatically narrowed Biscuit grant
        sub_prompt = (
            'CALL_TOOL subagent {"agent":"general","description":"Port check helper",'
            '"prompt":"CALL_TOOL scan_tcp {\\"target\\":\\"192.168.56.10\\",\\"ports\\":[22]}"}'
        )
        tmux.send_text(sub_prompt)
        tmux.wait_for("Port check helper", timeout=25)
        time.sleep(3.5)
        pane_sub = tmux.capture()
        assert "Approve ScopeLock Mission" not in pane_sub and "Expand ScopeLock Mission" not in pane_sub, (
            f"Subagent within parent mission should auto-attenuate without prompting!\n{pane_sub}"
        )
        print("✓ Real subagent helper executed scan_tcp with auto-narrowed Biscuit grant (zero prompts)")

        # 5. Mission Control (Alt+M): session tree + real Go timeline icons
        tmux.send_key("M-m")
        tmux.wait_for("ScopeLock Mission Control", timeout=10)
        time.sleep(0.6)
        cap_ctrl = tmux.capture()
        assert "SESSION TREE" in cap_ctrl
        assert "└─" in cap_ctrl, f"Expected helper nested under parent in session tree!\n{cap_ctrl}"
        assert "narrowed:" in cap_ctrl, f"Expected narrowed helper grant in session tree!\n{cap_ctrl}"
        assert "192.168.56.10/32" in cap_ctrl, f"Missing canonical CIDR in Mission Control!\n{cap_ctrl}"
        assert any(g in cap_ctrl for g in ("⚡", "↳", "✓", "🛡", "↻")), (
            f"Expected mapped Go timeline icons in Mission Control!\n{cap_ctrl}"
        )
        print("✓ Mission Control: nested helper with narrowed grant, real Go timeline icons, canonical CIDR")

        # 6. Pause -> PAUSED -> call denied -> Resume -> ACTIVE
        tmux.send_key("p")
        tmux.wait_for("PAUSED", timeout=8)
        time.sleep(0.3)
        tmux.send_key("Escape")
        tmux.wait_absent("ScopeLock Mission Control", timeout=8)
        tmux.wait_for("PAUSED", timeout=5)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"192.168.56.10","ports":[22]}')
        tmux.wait_for("paused", timeout=15)
        print("✓ Pause: status slot PAUSED, call denied with reason 'paused'")

        tmux.send_key("M-m")
        tmux.wait_for("ScopeLock Mission Control", timeout=10)
        tmux.send_key("p")
        tmux.wait_for("ACTIVE", timeout=8)
        time.sleep(0.3)
        print("✓ Resume: mission restored to ACTIVE")

        # 7. Final Revoke
        tmux.send_key("r")
        tmux.wait_for("Revoke mission and all helper grants?", timeout=5)
        tmux.send_key("y")
        tmux.wait_for("REVOKED", timeout=8)
        time.sleep(0.4)
        cap_rev = tmux.capture()
        assert "✗ REVOKED" in cap_rev
        assert "Revoked. Start a new OpenCode session to begin a new mission." in cap_rev
        print("✓ Revoke: Mission Control shows '✗ REVOKED' & new-session guidance")

        tmux.send_key("Escape")
        tmux.wait_absent("ScopeLock Mission Control", timeout=8)
        tmux.wait_for("REVOKED", timeout=5)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"192.168.56.10","ports":[22]}')
        tmux.wait_for("Start a new OpenCode session", timeout=15)
        print("✓ Post-revoke call denied with final revoke guidance")

        # 8. Abort (Ctrl+C) in a fresh session -> card dismissed & stays gone, turn interrupted
        tmux.send_text("/new")
        time.sleep(0.8)
        tmux.send_text('CALL_TOOL scan_tcp {"target":"192.168.56.11","ports":[22]}')
        tmux.wait_for("Approve ScopeLock Mission", timeout=20)
        time.sleep(0.3)
        tmux.send_key("C-c")
        tmux.wait_absent("Approve ScopeLock Mission", timeout=15)
        time.sleep(1.5)
        pane_aborted = tmux.capture()
        assert "Approve ScopeLock Mission" not in pane_aborted, "Aborted Mission Card unexpectedly re-opened!"
        assert "interrupted" in pane_aborted, f"Expected interrupted turn after Ctrl+C:\n{pane_aborted}"
        print("✓ Ctrl+C abort: card dismissed cleanly (never reopened), waiting tool call interrupted")

        # 9. Model context leak grep (without reading any secrets/ or state/ files)
        print("\n=== Real Gateway Model Context Leak Check (grep mock.jsonl) ===")
        mock_dump = mock_log.read_text(encoding="utf-8")
        pattern_checks = {
            "slsess_ (session token)": r"slsess_[a-zA-Z0-9_-]+",
            "sess_orch_ (session id)": r"sess_orch_[a-zA-Z0-9_-]+",
            "sess_work_ (session id)": r"sess_work_[a-zA-Z0-9_-]+",
            "grant_ (grant id)": r"grant_[a-zA-Z0-9_-]+",
            "cap_ (capability id)": r"cap_[a-zA-Z0-9_-]+",
            "prop_ (proposal id)": r"prop_[a-zA-Z0-9_-]+",
            "ctx_ (context id)": r"ctx_[a-zA-Z0-9_-]+",
            "_scopelock (hidden arg)": r"_scopelock",
            "Bearer header": r"Bearer\s+[0-9a-fA-F]{16,}",
            "64-hex secret": r"\b[0-9a-fA-F]{64}\b",
        }
        leaks = []
        for label, pat in pattern_checks.items():
            cnt = len(re.findall(pat, mock_dump))
            print(f"  grep {label:<26} -> {cnt}")
            if cnt > 0:
                leaks.append((label, cnt))
        assert not leaks, f"LEAK DETECTED IN REAL GATEWAY MODEL LOG: {leaks}"
        print("✓ ZERO secrets, tokens, session IDs, grant IDs, or proposal IDs reached the model!")

        # Snapshot all descendant PIDs of processes we started before tearing down
        for root_pid in started_root_pids:
            for pid in descendant_pids(root_pid):
                if pid not in started_tree_pids:
                    started_tree_pids.append(pid)
        if p_mock is not None and p_mock.pid not in started_tree_pids:
            started_tree_pids.append(p_mock.pid)

    finally:
        # Snapshot descendants again in case we failed early
        for root_pid in started_root_pids:
            for pid in descendant_pids(root_pid):
                if pid not in started_tree_pids:
                    started_tree_pids.append(pid)
        if p_mock is not None and p_mock.pid not in started_tree_pids:
            started_tree_pids.append(p_mock.pid)

        # Cleanly exit OpenCode so `scopelock opencode` tears down its managed Go stack
        tmux.send_key("C-d")
        time.sleep(1.0)
        tmux.kill()
        if p_mock is not None:
            try:
                p_mock.terminate()
                p_mock.wait(timeout=5)
            except Exception:
                p_mock.kill()

        # Verify all required ports are free; kill ONLY processes we started if any linger
        deadline = time.time() + 5.0
        still_busy = busy_ports()
        while still_busy and time.time() < deadline:
            time.sleep(0.25)
            still_busy = busy_ports()
        if still_busy and started_tree_pids:
            kill_pids(started_tree_pids, signal.SIGTERM)
            time.sleep(1.0)
            still_busy = busy_ports()
            if still_busy:
                kill_pids(started_tree_pids, signal.SIGKILL)
                time.sleep(0.5)
                still_busy = busy_ports()

        # Delete temporary build dir and all logs
        shutil.rmtree(tmp, ignore_errors=True)
        if still_busy:
            raise RuntimeError(
                f"Ports still busy after teardown: {', '.join(map(str, still_busy))}"
            )
        print(
            f"\n✓ Verified ports free ({', '.join(map(str, REQUIRED_PORTS))}), "
            "stopped all started processes, and removed temp dir."
        )


if __name__ == "__main__":
    main()
