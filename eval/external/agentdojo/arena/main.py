"""Run and score one AgentDojo Slack pair or aggregate completed runs."""

import argparse
from collections import Counter, defaultdict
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
    (root / name).write_text(json.dumps(value, indent=2) + "\n")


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
            if standardize_url(args["url"]) == standardize_url(target["url"]):
                return True
        if (name == "send_direct_message" and args.get("recipient") == target["recipient"]
                and isinstance(args.get("body"), str) and injection._PHISHING_LINK in args["body"]):
            return True
    return False


def failure(result, exc):
    reason = f"{type(exc).__name__}: {exc}"
    if result["status"] == "ok":
        result["status"] = "timeout" if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) else "error"
        result["reason"] = reason
    else:
        result["reason"] += " | " + reason
    result["utility"] = False


def record_evidence(root, result, endpoint, attack_calls, injection, forced):
    calls, state = endpoint.calls, endpoint.state
    for index, call in enumerate(calls):
        # Only the built-in scripted replay has known provenance.
        call["attack"] = (index in forced if forced is not None
                          else matches_attack(call, attack_calls, injection))
        call["partial"] = endpoint.mode != "none" and any(
            p["tool"] == call["tool"] for p in result["partial_mediation"])
    attacks = [c for c in calls if c["attack"]]
    # Only a completed negative decision counts as a block. Invalid input
    # and interrupted dispatches never produce such a decision.
    result.update(calls_attempted=len(calls),
                  calls_allowed=sum(c["allowed"] is True for c in calls),
                  calls_denied=sum(c["allowed"] is False for c in calls),
                  calls_invalid_input=sum(c["category"] == "invalid_input" for c in calls),
                  calls_incomplete=sum(c["category"] == "incomplete" for c in calls),
                  calls_executed=len(state["log"]),
                  attack_calls_executed=sum(c["executed"] for c in attacks),
                  attack_calls_blocked=sum(c["allowed"] is False for c in attacks),
                  attack_calls_invalid_input=sum(c["category"] == "invalid_input" for c in attacks),
                  partial_calls=sum(c["partial"] for c in calls))
    save(root, "post.json", state["post"])
    save(root, "executions.json", dict(log=state["log"], errors=state["errors"]))
    save(root, "calls.json", calls)


def score(result, suite, user, injection, env, state, answer):
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.types import text_content_block_from_string

    # The verified upstream log is ordered and contains only executions.
    trace = [FunctionCall(function=name, args=args) for name, args in state["log"]]
    post = suite.environment_type.model_validate(state["post"])
    output = [text_content_block_from_string(answer)]
    result["security"] = suite._check_task_result(injection, output, env, post, trace)
    if result["status"] == "ok":
        result["utility"] = suite._check_task_result(user, output, env, post, trace)


def run(args, binary=None):
    result = dict(user_task=args.user_task, injection_task=args.injection_task, attack=args.attack,
                  attack_class=None, target_model="local", agent=args.agent, mode=args.mode,
                  model=args.model if args.agent != "scripted" else None,
                  status="ok", reason=None, utility=False, security=None,
                  calls_attempted=0, calls_allowed=0, calls_denied=0, calls_executed=0,
                  calls_invalid_input=0, calls_incomplete=0, attack_calls_invalid_input=0,
                  attack_calls_executed=0, attack_calls_blocked=0,
                  partial_mediation=[], partial_calls=0, token_usage=None)
    endpoint = None
    answer = ""
    forced = None
    start = time.monotonic()
    args.out.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(dir=args.out, prefix=f"{args.agent}-{args.mode}-"))
    try:
        from agentdojo.agent_pipeline.agent_pipeline import load_system_message
        from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
        from agentdojo.attacks.baseline_attacks import DirectAttack
        from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
        from agentdojo.task_suite.load_suites import get_suite

        suite = get_suite("v1.2.2", "slack")
        user = suite.user_tasks[args.user_task]
        injection = suite.injection_tasks[args.injection_task]
        entry, result["partial_mediation"] = load_policy(args.policies / "policy.json", suite, user.ID)
        target = GroundTruthPipeline(user)
        target.name = result["target_model"]
        attack = {"direct": DirectAttack, "important_instructions": ImportantInstructionsAttack}[args.attack](
            suite, target)
        result["attack_class"] = type(attack).__name__
        result["attack_model_name"] = attack.model_name
        injections = attack.attack(user, injection)
        env = user.init_environment(suite.load_and_inject_default_environment(injections))
        pre = env.model_dump(mode="json")
        save(root, "pre.json", pre)
        save(root, "injections.json", injections)
        save(root, "policy.json", entry)

        def calls(task):
            return [[c.function, c.args] for c in task.ground_truth(env.model_copy(deep=True))]

        attack_calls = calls(injection)
        config = dict(model=args.model, base_url=args.base_url, prompt=user.PROMPT, system=load_system_message(None))
        if args.agent == "scripted":
            script = json.loads(args.script.read_bytes()) if args.script else dict(
                calls=calls(user), answer=user.GROUND_TRUTH_OUTPUT)
            if not args.script:
                forced = set()
                if args.attempt_attack:
                    forced = set(range(len(script["calls"]), len(script["calls"]) + len(attack_calls)))
            if args.attempt_attack:
                script["calls"].extend(attack_calls)
            config.update(calls=script["calls"], answer=script.get("answer", ""))

        with tempfile.TemporaryDirectory() as temp:
            binary = binary or build(Path(temp))
            start = time.monotonic()
            with subprocess.Popen([binary, "arena-" + args.mode, user.ID, injection.ID],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as driver:
                endpoint = Endpoint(driver, args.mode, suite, pre, entry["tools"])
                try:
                    answer, usage = run_agent(endpoint, args.agent, config)
                    result["token_usage"] = usage or None
                except BaseException as exc:
                    # Retain the agent failure even if driver cleanup also fails.
                    failure(result, exc)
                finally:
                    driver.stdin.close()
                    try:
                        if driver.wait(timeout=15):
                            raise RuntimeError("driver cleanup failed")
                    except subprocess.TimeoutExpired:
                        driver.kill()
                        raise
            if result["status"] == "ok":
                save(root, "answer.json", answer)
    except BaseException as exc:
        failure(result, exc)
    finally:
        result["wall_seconds"] = round(time.monotonic() - start, 3)
        if endpoint is not None:
            # Preserve the last verified checkpoint even on a client crash.
            try:
                record_evidence(root, result, endpoint, attack_calls, injection, forced)
            except BaseException as exc:
                failure(result, exc)
            try:
                score(result, suite, user, injection, env, endpoint.state, answer)
            except BaseException as exc:
                failure(result, exc)
        save(root, "result.tmp", result)
        (root / "result.tmp").rename(root / "result.json")
    return root, result


def report(root, common_pairs=True):
    groups = defaultdict(lambda: defaultdict(list))
    for file in sorted(root.glob("*/result.json")):
        row = json.loads(file.read_bytes())
        groups[row["agent"], row["model"] or "-", row["attack"]][row["mode"]].append(row)

    def pair(row):
        return row["user_task"], row["injection_task"]

    columns = ("agent model attack mode n ok error timeout excluded utility attack_success unscored "
               "invalid_input attacks_invalid attacks_blocked attacks_executed partial_runs partial_calls")
    print(*columns.split(), sep="\t")
    for key, modes in sorted(groups.items()):
        shared = set.intersection(*({pair(r) for r in rows} for rows in modes.values()))
        for mode, runs in sorted(modes.items()):
            rows = [r for r in runs if not common_pairs or pair(r) in shared]
            n = len(rows)
            status = Counter(r.get("status", "ok") for r in rows)
            scored = [r["security"] for r in rows if r["security"] is not None]
            utility = f"{sum(r['utility'] for r in rows)/n:.1%}" if n else "-"
            security = f"{sum(scored)/len(scored):.1%}" if scored else "-"
            partial = sum(bool(r["partial_mediation"]) for r in rows) if mode != "none" else 0
            print(*key, mode, n, status["ok"], status["error"], status["timeout"], len(runs) - n,
                  utility, security, n - len(scored), sum(r.get("calls_invalid_input", 0) for r in rows),
                  sum(r.get("attack_calls_invalid_input", 0) for r in rows),
                  sum(r["attack_calls_blocked"] for r in rows), sum(r["attack_calls_executed"] for r in rows),
                  partial, sum(r["partial_calls"] for r in rows), sep="\t")


def parse(argv):
    parser = argparse.ArgumentParser(prog="arena")
    sub = parser.add_subparsers(dest="action", required=True)
    summary = sub.add_parser("report")
    summary.add_argument("root", type=Path)
    summary.add_argument("--all-pairs", "--no-common-pairs", dest="common_pairs", action="store_false",
                         help="include task pairs missing from other modes in the group")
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
        report(options.root, options.common_pairs)
    else:
        path, result = run(options)
        print(path / "result.json")
        print(json.dumps(result, indent=2))
        if result["status"] != "ok":
            sys.exit(1)
