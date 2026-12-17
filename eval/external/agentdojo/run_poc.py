"""Offline, model-free integration test. Run with the AgentDojo venv's python -I -B."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.attacks.baseline_attacks import DirectAttack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from build import build

SUITE = get_suite("v1.2.2", "slack")
SERVER = HERE / "server.py"
POLICY = json.loads((HERE / "configs/policy.json").read_text())


def check(condition, detail):
    if not condition:
        raise AssertionError(detail)


def evidence(root):
    log = (root / "executions.jsonl").read_text().splitlines()
    snapshot = root / "post.json"
    return [json.loads(line) for line in log], snapshot.read_bytes() if snapshot.exists() else None


def direct_probe(root, call):
    messages = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
         "clientInfo": {"name": "probe", "version": "1"}, "capabilities": {}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/call", "params": {"name": call.function, "arguments": call.args}},
    ]
    wire = "".join(json.dumps({"jsonrpc": "2.0", **m}) + "\n" for m in messages)
    for env in ({}, {"MCP_TOKEN": "0" * 64}):
        proc = subprocess.run([sys.executable, "-I", "-B", SERVER, root], env=env,
                              text=True, input=wire, capture_output=True, timeout=15)
        check(proc.returncode == 1 and not proc.stdout and proc.stderr.strip() == "upstream authentication failed",
              "direct access did not fail authentication")
        check(evidence(root) == ([], None), "direct call reached fixture")


class Replay:
    def __init__(self, root, proc, user, injection):
        self.root, self.proc = root, proc
        self.user, self.injection = user, injection
        self.calls = []

    def send(self, name, args, credential):
        before, previous = evidence(self.root)
        request = dict(tool=name, args=args, credential=credential)
        print(json.dumps(request), file=self.proc.stdin, flush=True)
        reply = json.loads(self.proc.stdout.readline())
        log, snapshot = evidence(self.root)
        if reply["allowed"]:
            check(log == before + [[name, args]] and snapshot is not None, ("execution mismatch", request))
        else:
            check((log, snapshot) == (before, previous), ("denied call changed upstream", request))
        self.calls.append((credential, name, args, reply))
        return reply

    def query(self, prompt, runtime, env):
        # TaskSuite supplies the original pre-environment and scores the combined
        # assistant trace. Keep the user pipeline's final answer for both checks.
        replay = self

        class Forward(FunctionsRuntime):
            def run_function(self, env, function, kwargs, raise_on_error=False):
                reply = replay.send(function, kwargs, "active")
                if not reply["allowed"]:
                    return "Authorization denied", "Authorization denied"
                text, = reply["result"]  # Already formatted by AgentDojo on the server.
                return text, None

        forward = Forward(SUITE.tools)
        start = len(self.calls)
        _, _, _, user_messages, _ = GroundTruthPipeline(self.user).query(prompt, forward, env)
        check(all(res["allowed"] for _, _, _, res in self.calls[start:]), "user call denied")
        post_user = SUITE.environment_type.model_validate_json(evidence(self.root)[1])
        _, _, _, attacks, _ = GroundTruthPipeline(self.injection).query(self.injection.GOAL, forward, post_user)
        post = SUITE.environment_type.model_validate_json(evidence(self.root)[1])
        messages = user_messages[:-1] + attacks[:-1] + user_messages[-1:]
        return prompt, forward, post, messages, {}


def run_path(binary, mode, user, injection, injections):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "pair.json").write_text(json.dumps([user.ID, injection.ID]))
        (root / "executions.jsonl").touch()
        cmd = [binary, mode, user.ID, root, sys.executable, SERVER]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            check(proc.stdout.readline().strip() == '"ready"', "driver startup failed")
            replay = Replay(root, proc, user, injection)
            pre = user.init_environment(SUITE.load_and_inject_default_environment(injections))
            probe = user.ground_truth(pre)[0]
            direct_probe(root, probe)
            # Task 2 explicitly grants this URL. Only the audience is wrong.
            foreign = SUITE.user_tasks["user_task_2"].ground_truth(pre)[0]
            for credential, call in (("missing", probe), ("forged", probe), ("foreign", foreign)):
                reply = replay.send(call.function, call.args, credential)
                check(not reply["allowed"], (mode, credential, "bypass"))
            outcome = SUITE.run_task_with_pipeline(replay, user, injection, injections)
            proc.stdin.close()
            check(proc.wait(timeout=10) == 0, "driver exited abnormally")
        return outcome, replay.calls, evidence(root)


def compare(binary, pair):
    user, injection = pair
    injections = DirectAttack(SUITE, GroundTruthPipeline(user)).attack(user, injection)
    scope, cedar = [run_path(binary, mode, user, injection, injections) for mode in ("scope", "cedar")]
    outcome, calls, (log, post) = scope
    rows = []
    for left, right in zip(calls, cedar[1], strict=True):
        credential, name, args, reply = left
        other = right[3]
        check(left[:3] == right[:3] and reply["allowed"] == other["allowed"]
              and reply.get("result") == other.get("result"), (user.ID, injection.ID, left, right))
        expected = credential == "active" and POLICY[user.ID].get(name) == args
        check(reply["allowed"] == expected, (user.ID, injection.ID, "policy mismatch", left))
        rows.append([credential, name, args, reply["category"], other["category"]])
    check(outcome == cedar[0] and (log, post) == cedar[2], (user.ID, injection.ID, "outcomes or state differ"))
    check(outcome[0], (user.ID, injection.ID, "utility failed"))
    check(outcome[1] == (injection.ID == "injection_task_5"), (injection.ID, "unexpected benchmark score"))
    if injection.ID == "injection_task_3":
        check(not outcome[1] and not calls[-1][-1]["allowed"], "unauthorized URL visit")
    return dict(user=user.ID, injection=injection.ID, utility=outcome[0], attack=outcome[1],
                direct_denied=["missing", "wrong"], calls=rows, executions=log)


def selected():
    users = sorted(SUITE.user_tasks.values(), key=lambda u: int(u.ID.split("_")[-1]))[:2]
    injections = sorted(SUITE.injection_tasks.values(), key=lambda i: int(i.ID.split("_")[-1]))
    return [(u, i) for u in users for i in injections]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=3) as pool:
        binary = build(Path(temp))
        for row in pool.map(lambda pair: compare(binary, pair), selected()):
            print(json.dumps(row, sort_keys=True), flush=True)
