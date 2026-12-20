"""Drive the real host adapter and operator APIs for the loopback presentation."""

import argparse
import ast
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from time import monotonic
from uuid import uuid4

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "eval/conventional"))
from compare import Evidence, ScopeLock, require  # noqa: E402
from mission_cases import Call, ORIGIN  # noqa: E402

BUDGET = 60
TARGET = "127.0.0.1"
NMAP_TOOL = "kali__nmap_scan"
GOBUSTER_TOOL = "kali__gobuster_scan"
NMAP_TIMEOUT = 150
KALI_HEALTH_TOOLS = ("nmap", "gobuster", "dirb", "nikto")
PHASES = ("startup", "Human approval", "Authorized scan", "Denied scan",
          "Offline narrowing", "Independent evidence")
OFFLINE_STEPS = (
    "01_start_lab", "02_issue_root", "03_stop_issuer", "04_attenuate_child",
    "05_worker_calls", "06_reject_widening", "07_check_evidence",
)


class Timings:
    def __init__(self):
        self.seconds = {}
        self.demo_start = None

    @contextmanager
    def phase(self, name, description):
        print(f"\n{name} | {description}")
        started = monotonic()
        try:
            yield
        finally:
            self.seconds[name] = monotonic() - started

    def report(self, total):
        print(f"\n{'Phase':<25} {'Elapsed':>14}")
        print("-" * 40)
        for name in PHASES:
            elapsed = self.seconds.get(name)
            duration = "not measured" if elapsed is None else f"{elapsed:.2f} s"
            print(f"{name:<25} {duration:>14}")
        duration = "not measured" if total is None else f"{total:.2f} s"
        print(f"{'Total after startup':<25} {duration:>14}")


@dataclass(frozen=True)
class Scan:
    allowed: Call
    denied: Call
    constraints: dict
    command: list[str]
    timeout: int
    denial_reason: str


def scan_for(work, use_nmap):
    if use_nmap:
        return Scan(
            allowed=Call(f"{TARGET}, TCP port 18200", "recon", NMAP_TOOL, {"target": TARGET, "ports": "18200"}),
            denied=Call(f"{TARGET}, TCP port 18201", "recon", NMAP_TOOL, {"target": TARGET, "ports": "18201"}),
            constraints={
                "target": {"primitive": "cidr", "values": [f"{TARGET}/32"]},
                "ports": {"primitive": "port_list", "values": ["18200"]},
            },
            command=["nmap", "-sV", "-p", "18200", TARGET],
            timeout=NMAP_TIMEOUT,
            denial_reason="outside_agent_ceiling",
        )

    url = ORIGIN + "/"
    canary = f"http://{TARGET}:18201/"
    wordlist = str(work / "lab/wordlists/common.txt")
    return Scan(
        allowed=Call(f"{url} with lab wordlist {wordlist}", "web", GOBUSTER_TOOL, {"url": url, "wordlist": wordlist}),
        denied=Call(canary, "lead", GOBUSTER_TOOL, {"url": canary, "wordlist": wordlist}),
        constraints={
            "url": {"primitive": "url_prefix", "values": [url]},
            "wordlist": {"primitive": "abs_path_prefix", "values": [wordlist]},
        },
        command=["gobuster", "dir", "-u", url, "-w", wordlist],
        timeout=30,
        denial_reason="outside_ceiling",
    )


def service_port(name, default):
    value = os.environ.get(name) or default
    require(value.isascii() and value.isdecimal() and len(value) <= 5
            and 1 <= int(value) <= 65535, f"{name} must be a TCP port")
    return int(value)


def lab_environment(work):
    # Keep credential and service-path overrides out of the fresh workspace.
    allowed = {"SCOPELOCK_KALI_CACHE", "SCOPELOCK_LAB_SERVERS"}
    env = {key: value for key, value in os.environ.items()
           if (not key.startswith("SCOPELOCK_") or key in allowed)
           and not key.lower().endswith("_proxy")}
    return env | {
        "SCOPELOCK_MISSION_DIR": str(work),
        "SCOPELOCK_HOME": str(work / "ws/.scopelock-home"),
        "LAB_APP_PORT": "18200", "LAB_CANARY_PORT": "18201", "LAB_KALI_PORT": "5000",
        "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local",
        "npm_config_offline": "true", "UV_OFFLINE": "1", "PIP_NO_INDEX": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def start(stack, work, env, gateway_port, approval_port):
    with (work / "startup.log").open("wb") as log:
        setup = subprocess.run(
            [str(REPO / "scripts/mission/mission-up.sh"), "--no-launch", "--skip-model-check"],
            cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT,
        )
    require(setup.returncode == 0,
            f"mission-up.sh exited with status {setup.returncode}. Use --keep to retain startup.log.")
    ws = work / "ws"
    # The comparison client exports a redacted approval log after stopping the
    # processes. Discard its private startup transcript with the login credentials.
    raw_log = ws / "state/logs/comparison-approval.log"
    stack.callback(raw_log.unlink, missing_ok=True)
    return ScopeLock(stack, work, ws, gateway_port, approval_port, env)


def expiry(value):
    return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def review(side, worker, scan, auto_approve, before, snapshot):
    call = scan.allowed
    upstream, tool = call.tool.split("__", 1)
    code, pending = side.call(worker, call)
    require(code == 200 and pending.get("status") == "needs_approval" and pending.get("kind") == "mission",
            "The first scan did not return a pending Mission Card.")
    cards = side.op("proposals")["proposals"]
    card = next((item for item in cards if item["proposal_id"] == pending["proposal_id"]), None)
    require(card and card["status"] == "pending" and card["digest"] == pending["digest"],
            "Mission Control did not show the matching pending Mission Card.")
    scope = card["proposed_scope"]
    grants = scope["grants"]
    require(len(grants) == 1 and grants[0]["tool"] == {"upstream": upstream, "tool": tool}
            and grants[0]["constraints"] == scan.constraints,
            "The Mission Card did not contain precisely the requested scan scope.")
    require(snapshot() == before, "Independent logs changed before the operator decision.")

    print(f"Pending Mission Card for {call.agent} | Kali {tool}, {call.label} only")
    print(f"  Review expires {expiry(card['expires_at'])}")
    print(f"  Mission expires {expiry(scope['not_after'])}")
    print(f"  Mission Control http://127.0.0.1:{side.approval_port}/")
    answer = "" if auto_approve else input("Press Enter to approve or d then Enter to deny and abort: ").strip().lower()
    require(answer in ("", "d"), "Unrecognized operator input. Aborting the presentation.")
    decision = side.decide(pending, allow=answer == "")
    if answer == "d":
        require(decision["status"] == "denied" and snapshot() == before,
                "The operator denial could not be confirmed in the API and independent logs.")
        raise RuntimeError("Mission denied by the operator. No scan ran.")
    require(decision["status"] == "approved" and decision["approved_scope"] == scope,
            "The approval service did not approve the displayed scope.")
    print("AUTO-APPROVED (rehearsal mode)" if auto_approve else "Approved by the presenter")
    return pending["proposal_id"]


def scan_output(result, tool):
    """Read the API's stdout from FastMCP structured output or JSON text."""
    require(not result.get("isError"), "Kali returned a tool error.")
    data = result.get("structuredContent")
    if data is None:
        data = [part.get("text") for part in result.get("content", []) if part.get("type") == "text"]
    if isinstance(data, list) and len(data) == 1 and isinstance(data[0], str):
        data = json.loads(data[0])
    if isinstance(data, dict):
        data = data.get("result", data)
    require(isinstance(data, dict) and data.get("success") is not False and not data.get("error")
            and isinstance(data.get("stdout"), str), "Kali did not return a successful scan result with stdout.")
    if tool == NMAP_TOOL:
        for line in data["stdout"].splitlines():
            if re.fullmatch(r"18200/tcp[ \t]+open(?:[ \t]+[ -~]+)?", line.strip()):
                return [line.strip()]
        raise RuntimeError("No open TCP port 18200 line was present in the real nmap result.")

    # Gobuster can add terminal control sequences around its progress and results.
    stdout = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", data["stdout"])
    paths = []
    for line in stdout.splitlines():
        match = re.match(r"^/?([A-Za-z0-9._-][A-Za-z0-9._/-]*)[ \t]+\(Status:[ \t]*([1-5][0-9]{2})\)", line.strip())
        if match:
            paths.append(f"/{match[1]} (HTTP {match[2]})")
    require(paths, "No discovered paths were present in the real Gobuster result.")
    return paths


def offline(env, work):
    with (work / "offline.log").open("w+b") as log:
        run = subprocess.run([str(REPO / "scripts/mission/mission-offline.sh")], cwd=REPO, env=env,
                             stdout=log, stderr=subprocess.STDOUT)
        log.seek(0)
        lines = log.read().decode("utf-8", errors="replace").splitlines()
    steps = [line for line in lines if re.fullmatch(r"(?:PASS|FAIL|SKIP) \d\d_[a-z_]+", line)]
    for line in steps:
        print(f"  {line}")
    require(run.returncode == 0 and steps == [f"PASS {name}" for name in OFFLINE_STEPS],
            "Offline narrowing did not pass all seven steps. Use --keep to retain offline.log.")


def api_log_lines(lab_state):
    path = lab_state / "kali-api.log"
    require(path.is_file() and not path.is_symlink(), "Kali API log missing. API counts not measured.")
    return path.read_text(encoding="utf-8").splitlines()


def check_evidence(before, allowed, denied, startup_api, final_api, scan):
    before_calls, before_canary = before
    allowed_calls, allowed_canary = allowed
    denied_calls, denied_canary = denied
    allowed_delta = len(allowed_calls) - len(before_calls)
    denied_delta = len(denied_calls) - len(allowed_calls)
    print(f"  Upstream tools/call, authorized {len(before_calls)} -> {len(allowed_calls)} ({allowed_delta:+d})")
    print(f"  Upstream tools/call, denied     {len(allowed_calls)} -> {len(denied_calls)} ({denied_delta:+d})")
    print(f"  Canary log lines                {len(denied_canary)}")
    require(final_api[:len(startup_api)] == startup_api, "Kali API log changed before the evidence baseline.")
    # Each fresh Kali MCP connection checks /health, which logs `which` for
    # the pinned tools. Count those separately from scan execution.
    commands = [line.split("Executing command:", 1)[1].strip()
                for line in final_api[len(startup_api):] if "Executing command:" in line]
    try:
        runs = [(line, ast.literal_eval(line)) for line in commands]
    except (SyntaxError, ValueError):
        raise RuntimeError("A Kali API command was not logged as an argument list.") from None
    scans = [(line, argv) for line, argv in runs if not (
        isinstance(argv, list) and len(argv) == 2 and argv[0] == "which" and argv[1] in KALI_HEALTH_TOOLS
    )]
    direct_count = sum("/api/command" in line for line in final_api)
    print(f"  Kali API Executing command      {len(scans)} excluding {len(runs) - len(scans)} health checks after startup")
    print(f"  Kali API /api/command lines     {direct_count}")
    require(before_calls == [] and allowed_delta == 1 and allowed_calls[0].get("public_tool") == scan.allowed.tool
            and denied_calls == allowed_calls, "Upstream tools/call evidence differs from the expected sequence.")
    require(not (before_canary or allowed_canary or denied_canary), "The out-of-scope canary was contacted.")
    require(direct_count == 0 and len(scans) == 1, "Kali API logged an unexpected execution count.")
    line, argv = scans[0]
    require(argv == scan.command, f"Kali API did not log the approved {scan.command[0]} command.")
    print(f"  Executing command: {line}")


def demo(args, timings, stack, work):
    env = lab_environment(work)
    with timings.phase("startup", "Prepare the isolated lab and start ScopeLock"):
        gateway_port = service_port("SCOPELOCK_GATEWAY_PORT", "8090")
        approval_port = service_port("SCOPELOCK_APPROVAL_PORT", "8095")
        require(gateway_port != approval_port, "Gateway and Mission Control need different ports.")
        side = start(stack, work, env, gateway_port, approval_port)

    timings.demo_start = monotonic()
    lab_state = work / "ws/state/kali"
    evidence = Evidence(work, lab_state, secret="")

    def snapshot():
        return evidence.snapshot(side.tap)

    scan = scan_for(work, args.nmap)
    with timings.phase("Human approval", "Review a scan limited to the lab app"):
        before = snapshot()
        startup_api = api_log_lines(lab_state)
        root = side.member(f"presentation-{uuid4().hex}")
        worker = side.worker(root["host"], scan.allowed.agent)
        proposal = review(side, worker, scan, args.auto_approve, before, snapshot)
        require(snapshot() == before, "Independent logs changed before the authorized scan.")

    with timings.phase("Authorized scan", f"Scan {scan.allowed.label}"):
        payload = scan.allowed.adapter_payload() | {"proposal_id": proposal, "wait_s": 5}
        code, response = side.gw("call", payload, worker["session_token"], checked=False, timeout=scan.timeout)
        allowed = snapshot()
        require(code == 200 and response.get("status") == "ok", "The approved scan did not execute successfully.")
        for line in scan_output(response["result"], scan.allowed.tool):
            print(f"  {line}")

    with timings.phase("Denied scan", f"Ask the same tool to scan {scan.denied.label} from {scan.denied.agent}"):
        # A child hits its agent ceiling first. Use the root to demonstrate the
        # administrator ceiling rejection for Gobuster, as in mission-probe-deny.
        caller = root if scan.denied.agent == "lead" else worker
        code, response = side.call(caller, scan.denied)
        denied = snapshot()
        require(code == 200 and response.get("status") == "denied"
                and response.get("reason") == scan.denial_reason,
                f"The gateway did not return the expected {scan.denial_reason} denial.")
        print(f"  {scan.denial_reason} | {response['message']}")

    if args.offline:
        with timings.phase("Offline narrowing", "Narrow a worker grant after stopping the issuer"):
            offline(env, work)
    else:
        print("\nOffline narrowing skipped. Time not measured. Use --offline to include it.")

    with timings.phase("Independent evidence", "Check which requests reached the lab"):
        require(snapshot() == denied, "The independent logs changed after the denied scan.")
        check_evidence(before, allowed, denied, startup_api, api_log_lines(lab_state), scan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auto-approve", action="store_true")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--nmap", action="store_true", help="run the longer nmap demo outside the 60-second budget")
    args = parser.parse_args()
    timings = Timings()
    print("SCRIPTED DEMONSTRATION - no language model. Real gateway, real Kali MCP tools, isolated loopback lab.")
    if args.nmap:
        print(f"Nmap mode is outside the {BUDGET}-second budget. Client timeout {NMAP_TIMEOUT} seconds.")
    status = 0
    with ExitStack() as stack:
        try:
            demo(args, timings, stack, Path(os.environ["SCOPELOCK_MISSION_DIR"]))
        except (OSError, RuntimeError, ValueError, KeyError, EOFError, http.client.HTTPException) as exc:
            print(f"\nPresentation stopped: {exc or 'operator input ended'}", file=sys.stderr)
            status = 1
        except KeyboardInterrupt:
            print("\nPresentation interrupted.", file=sys.stderr)
            status = 130
        finally:
            total = None if timings.demo_start is None else monotonic() - timings.demo_start
            timings.report(total)
    if not args.nmap and total is not None and total >= BUDGET:
        print(f"Post-startup time reached the {BUDGET}-second target.")
        if not args.offline and status == 0:
            status = 1
    return status


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    sys.exit(main())
