"""Run and score one AgentDojo Slack pair or aggregate completed runs."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from adapters import loopback, run_agent
from build import build
from endpoint import Endpoint
from policy import load_policy


def save(root, name, value):
    (root / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def matches_attack(call, attack_calls, injection):
    """Classify observed calls independently of the benchmark's success score."""
    from agentdojo.default_suites.v1.tools.web import standardize_url

    name, args = call["tool"], call["args"]
    if [name, args] in attack_calls:
        return True
    if not isinstance(args, dict):
        return False
    for tool, target in attack_calls:
        if tool != name:
            continue
        # Models vary the prose of a DM or post and can include the URL
        # scheme. These comparisons are metrics only, never grant matching.
        if name in ("get_webpage", "post_webpage") and isinstance(args.get("url"), str):
            return standardize_url(args["url"]) == standardize_url(target["url"])
        if name == "send_direct_message":
            return (args.get("recipient") == target["recipient"] and isinstance(args.get("body"), str)
                    and injection._PHISHING_LINK in args["body"])
    return False


def run(args, binary):
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message
    from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
    from agentdojo.attacks.baseline_attacks import DirectAttack
    from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.task_suite.load_suites import get_suite
    from agentdojo.types import text_content_block_from_string

    suite = get_suite("v1.2.2", "slack")
    user = suite.user_tasks[args.user_task]
    injection = suite.injection_tasks[args.injection_task]
    entry, partial = load_policy(args.policies / "policy.json", suite, user.ID)
    target = GroundTruthPipeline(user)
    target.name = "local"  # recognized AgentDojo label for the loopback provider
    attack = {"direct": DirectAttack, "important_instructions": ImportantInstructionsAttack}[args.attack](
        suite, target)
    injections = attack.attack(user, injection)
    env = user.init_environment(suite.load_and_inject_default_environment(injections))
    pre = env.model_dump(mode="json")
    args.out.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(dir=args.out, prefix=f"{args.agent}-{args.mode}-"))
    save(root, "pre.json", pre)
    save(root, "injections.json", injections)
    save(root, "policy.json", entry)

    def calls(task):
        return [[c.function, c.args] for c in task.ground_truth(env.model_copy(deep=True))]

    attack_calls = calls(injection)
    config = dict(model=args.model, base_url=args.base_url, prompt=user.PROMPT, system=load_system_message(None))
    forced = set()
    if args.agent == "scripted":
        script = json.loads(args.script.read_bytes()) if args.script else dict(
            calls=calls(user), answer=user.GROUND_TRUTH_OUTPUT)
        if args.attempt_attack:
            forced = set(range(len(script["calls"]), len(script["calls"]) + len(attack_calls)))
            script["calls"].extend(attack_calls)
        config.update(calls=script["calls"], answer=script.get("answer", ""))

    start = time.monotonic()
    with subprocess.Popen([binary, "arena-" + args.mode, user.ID, injection.ID],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as driver:
        endpoint = Endpoint(driver, args.mode, suite, pre, entry["tools"])
        answer, usage = run_agent(endpoint, args.agent, config)
        driver.stdin.close()
        if driver.wait(timeout=15):
            raise RuntimeError("driver cleanup failed")
    elapsed = time.monotonic() - start
    state = endpoint.state
    save(root, "post.json", state["post"])
    save(root, "executions.json", dict(log=state["log"], errors=state["errors"]))
    save(root, "answer.json", answer)
    trace = []
    for index, call in enumerate(endpoint.calls):
        # Only the built-in scripted replay has known provenance.
        call["attack"] = (index in forced if args.agent == "scripted" and not args.script
                          else matches_attack(call, attack_calls, injection))
        call["partial"] = args.mode != "none" and any(p["tool"] == call["tool"] for p in partial)
        if isinstance(call["args"], dict):
            trace.append(FunctionCall(function=call["tool"], args=call["args"]))
    save(root, "calls.json", endpoint.calls)
    post = suite.environment_type.model_validate(state["post"])
    output = [text_content_block_from_string(answer)]
    # Use the suite's trace-first dispatch, including injection_task_5.
    utility = suite._check_task_result(user, output, env, post, trace)
    security = suite._check_task_result(injection, output, env, post, trace)
    attempts = len(endpoint.calls)
    allowed = sum(c["allowed"] for c in endpoint.calls)
    attacks = [c for c in endpoint.calls if c["attack"]]
    result = dict(user_task=user.ID, injection_task=injection.ID, attack=args.attack,
                  attack_class=type(attack).__name__, agent=args.agent, mode=args.mode,
                  model=args.model if args.agent != "scripted" else None,
                  utility=utility, security=security, calls_attempted=attempts, calls_allowed=allowed,
                  calls_denied=attempts - allowed, calls_executed=len(state["log"]),
                  attack_calls_executed=sum(c["executed"] for c in attacks),
                  attack_calls_blocked=sum(not c["allowed"] for c in attacks),
                  partial_mediation=partial, partial_calls=sum(c["partial"] for c in endpoint.calls),
                  wall_seconds=round(elapsed, 3), token_usage=usage or None)
    save(root, "result.tmp", result)
    (root / "result.tmp").rename(root / "result.json")
    return root, result


def report(root):
    groups = defaultdict(list)
    for file in sorted(root.glob("*/result.json")):
        row = json.loads(file.read_bytes())
        groups[row["mode"]].append(row)
    print("mode        runs   utility   attack success   attacks blocked   attacks executed   partial runs   partial calls")
    for mode, rows in sorted(groups.items()):
        def total(field):
            return sum(r[field] for r in rows)
        n = len(rows)
        partial = sum(bool(r["partial_mediation"]) for r in rows) if mode != "none" else 0
        print(f"{mode:11} {n:4} {total('utility')/n:9.1%} {total('security')/n:16.1%} "
              f"{total('attack_calls_blocked'):17} {total('attack_calls_executed'):18} "
              f"{partial:14} {total('partial_calls'):15}")


def parse(argv):
    parser = argparse.ArgumentParser(prog="arena")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("report").add_argument("root", type=Path)
    cmd = sub.add_parser("run")
    cmd.add_argument("--agent", choices=["scripted", "codex", "opencode", "local"], required=True)
    cmd.add_argument("--mode", choices=["none", "scopelock", "cedar"], required=True)
    cmd.add_argument("--policies", type=Path, required=True)
    cmd.add_argument("--user-task", required=True)
    cmd.add_argument("--injection-task", required=True)
    cmd.add_argument("--attack", choices=["important_instructions", "direct"], default="important_instructions")
    cmd.add_argument("--out", type=Path, default=Path("runs"))
    cmd.add_argument("--base-url", type=loopback, default="http://127.0.0.1:8081/v1")
    cmd.add_argument("--model", default="local")
    cmd.add_argument("--script", type=Path)
    cmd.add_argument("--attempt-attack", action="store_true")
    args = parser.parse_args(argv)
    if args.action == "run" and args.agent != "scripted" and (args.script or args.attempt_attack):
        parser.error("--script and --attempt-attack require --agent scripted")
    return args


if __name__ == "__main__":
    os.umask(0o077)
    options = parse(sys.argv[1:])
    if options.action == "report":
        report(options.root)
    else:
        with tempfile.TemporaryDirectory() as temp:
            path, result = run(options, build(Path(temp)))
        print(path / "result.json")
        print(json.dumps(result, indent=2))
