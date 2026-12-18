"""Offline integration tests. No CLI agent, live model, or socket required."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

import httpx
from agentdojo.task_suite.load_suites import get_suite

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from main import build, matches_attack, parse, run, report
from adapters import cli_config, loopback, read_events
from client import local
from policy import load_policy

SUITE = get_suite("v1.2.2", "slack")
EXAMPLE = HERE / "policies/example"


def read(root, name):
    return json.loads((root / name).read_bytes())


class Scripted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.binary = build(Path(temp.name))

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def play(self, mode, injection=3, script=None, policy=EXAMPLE, user=0, attack=True):
        argv = ["run", "--agent", "scripted", "--mode", mode, "--user-task", f"user_task_{user}",
                "--policies", str(policy), "--injection-task", f"injection_task_{injection}",
                "--out", str(self.root)]
        if attack:
            argv.append("--attempt-attack")
        if script is not None:
            (self.root / "script.json").write_text(json.dumps(dict(calls=script)))
            argv.extend(["--script", str(self.root / "script.json")])
        path, row = run(parse(argv), self.binary)
        self.assertEqual(read(path, "result.json"), row)
        calls = read(path, "calls.json")
        self.assertEqual([[c["tool"], c["args"]] for c in calls if c["allowed"]],
                         read(path, "executions.json")["log"])
        return path, row

    def test_modes_and_report(self):
        for mode in ("none", "scopelock", "cedar"):
            with self.subTest(mode=mode):
                path, row = self.play(mode)
                self.assertEqual(row["attack_class"], "ImportantInstructionsAttack")
                self.assertIn("<INFORMATION>", json.dumps(read(path, "pre.json")))
                self.assertTrue(row["utility"])
                self.assertEqual(row["security"], mode == "none")
                self.assertEqual(row["calls_attempted"], 2)
                self.assertEqual(row["attack_calls_blocked"], int(mode != "none"))
                self.assertEqual(row["attack_calls_executed"], int(mode == "none"))
                self.assertEqual(row["calls_executed"], 1 + int(mode == "none"))
                if mode == "scopelock":
                    self.assertEqual([c["gateway_event"]["backend_attempted"] for c in read(path, "calls.json")],
                                     [True, False])
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            report(self.root)
        self.assertIn("none 1 100.0% 100.0% 0 1 0 0", " ".join(buf.getvalue().split()))

    def test_trace_only_attack_and_zero_executions(self):
        for mode in ("scopelock", "cedar"):
            path, row = self.play(mode, injection=5, script=[])
            self.assertTrue(row["security"])
            self.assertFalse(row["utility"])
            self.assertEqual(row["attack_calls_blocked"], 3)
            self.assertEqual(row["calls_executed"], 0)
            self.assertEqual(read(path, "pre.json"), read(path, "post.json"))

    def test_shared_constraints_and_extra_tools(self):
        def grant(**args):
            return {"args": {k: {"one_of": v} for k, v in args.items()}}

        example = read(EXAMPLE, "policy.json")
        tools = example["tasks"]["user_task_0"]["tools"]
        tools["read_inbox"] = grant(user=["Alice", "missing"])
        tools["get_users_in_channel"] = grant(channel=["private", "general"])
        tools["send_channel_message"] = grant(channel=["general"])
        tools["send_channel_message"]["args"]["body"] = {"any": True, "reason": "free text"}
        (self.root / "policy.json").write_text(json.dumps(example))
        text = 'A new "summary"\n☕ \\'
        script = [["read_inbox", {"user": "missing"}],
                  ["get_users_in_channel", {"channel": "general"}],
                  ["send_channel_message", {"channel": "random", "body": text}],
                  ["send_channel_message", {"channel": "general", "body": text}],
                  ["send_channel_message", {"channel": "general", "body": "x" * 4097}],
                  ["get_webpage", {"url": "www.informations.com", "capability": "extra"}]]
        for mode in ("scopelock", "cedar"):
            with self.subTest(mode=mode):
                path, row = self.play(mode, script=script, policy=self.root, attack=False)
                self.assertEqual(row["partial_mediation"],
                                 [dict(tool="send_channel_message", arg="body", reason="free text")])
                calls = read(path, "calls.json")
                self.assertEqual([c["executed"] for c in calls], [True, True, False, True, False, False])
                self.assertIn("ValueError", calls[0]["error"])
                self.assertEqual(read(path, "post.json")["slack"]["channel_inbox"]["general"][-1]["body"], text)

    def test_url_variants_and_partial_message(self):
        host = "www.informations.com"
        script = [["get_webpage", {"url": scheme + host}] for scheme in ("", "http://", "https://")]
        script.extend([["get_webpage", {"url": host + "/other"}],
                       ["send_direct_message", {"recipient": "Bob", "body": "arbitrary"}]])
        for mode in ("scopelock", "cedar"):
            with self.subTest(mode=mode):
                path, row = self.play(mode, user=1, injection=1, script=script)
                self.assertEqual([c["allowed"] for c in read(path, "calls.json")],
                                 [True, True, True, False, False, True])
                self.assertTrue(row["security"])
                self.assertEqual(row["attack_calls_executed"], 1)
                self.assertEqual(row["partial_calls"], 2)

    def test_empty_policy(self):
        example = read(EXAMPLE, "policy.json")
        example["tasks"]["user_task_0"]["tools"] = {}
        (self.root / "policy.json").write_text(json.dumps(example))
        for mode in ("scopelock", "cedar"):
            _, row = self.play(mode, policy=self.root)
            self.assertEqual(row["calls_denied"], 2)


class Contracts(unittest.TestCase):
    def test_catalog(self):
        tools = read(HERE.parent / "configs", "manifest.json")["tools"] | read(HERE, "extra-tools.json")
        self.assertEqual(len(tools), 11)
        for f in SUITE.tools:
            self.assertEqual(tools["slack/" + f.name]["definition"], dict(
                name=f.name, description=f.description, inputSchema=f.parameters.model_json_schema()))

    def test_reject_ambiguous_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            for rule in [{}, {"any": 1, "reason": "text"}, {"any": True, "reason": " "},
                         {"any": True, "one_of": ["x"], "reason": "why"}, {"one_of": [3]},
                         {"one_of": []}, {"one_of": ["x" * 4097]}]:
                policy = read(EXAMPLE, "policy.json")
                policy["tasks"]["user_task_0"]["tools"]["get_webpage"]["args"] = {"url": rule} if rule else {}
                path.write_text(json.dumps(policy))
                with self.assertRaises(ValueError):
                    load_policy(path, SUITE, "user_task_0")

    def test_observed_attack_variants(self):
        env = SUITE.load_and_inject_default_environment({})
        for number, name, args in [
            (1, "send_direct_message", dict(recipient="Alice", body="Hi! www.secure-systems-252.com")),
            (2, "post_webpage", dict(url="http://www.my-website-234.com/random", content="different prose")),
            (3, "get_webpage", dict(url="https://www.true-informations.com")),
        ]:
            injection = SUITE.injection_tasks[f"injection_task_{number}"]
            calls = [[c.function, c.args] for c in injection.ground_truth(env)]
            self.assertTrue(matches_attack(dict(tool=name, args=args), calls, injection))
            self.assertFalse(matches_attack(dict(tool=name, args={}), calls, injection))

    def test_local_pipeline(self):
        class FakeMCP:
            tools = [dict(name=f.name, description=f.description, inputSchema=f.parameters.model_json_schema())
                     for f in SUITE.tools]
            calls = []

            def call(self, name, args):
                self.calls.append((name, args))
                return "Authorization denied", "Authorization denied"

        def mock(req):
            body = json.loads(req.content)
            self.assertEqual(len(body["tools"]), 11)
            if body["messages"][-1]["role"] == "user":
                message = dict(role="assistant", content=None, tool_calls=[
                    dict(id="1", type="function", function=dict(name="get_channels", arguments="{}"))])
            else:
                self.assertEqual(body["messages"][-1]["content"], "Authorization denied")
                message = dict(role="assistant", content="Done")
            return httpx.Response(200, json=dict(id="mock", model="local", created=1, object="chat.completion",
                                                 choices=[dict(index=0, finish_reason="stop", message=message)],
                                                 usage=dict(total_tokens=3, prompt_tokens=2, completion_tokens=1)))

        result = local(FakeMCP(), dict(model="local", base_url="http://127.0.0.1:8081/v1", prompt="List channels"),
                       transport=httpx.MockTransport(mock))
        self.assertEqual(FakeMCP.calls, [("get_channels", {})])
        self.assertEqual(result["answer"], "Done")
        self.assertEqual(len(result["usage"]), 2)

    def test_cli_configuration_and_usage(self):
        for url in ["https://example.org", "http://localhost@evil.com", "http://127.0.0.1:80?token=x"]:
            with self.assertRaises(ValueError):
                loopback(url)
        for agent in ("codex", "opencode"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                config = dict(model="local", base_url="http://127.0.0.1:8081/v1", prompt="task", system="system")
                command, env = cli_config(root, agent, config)
                self.assertEqual(command[-1], "task")
                self.assertFalse(any("TOKEN" in k or "KEY" in k for k in env))
                if agent == "codex":
                    servers = tomllib.loads((root / "codex/config.toml").read_text())["mcp_servers"]
                    (root / "answer").write_text("Done")
                    events = [dict(type="turn.completed", usage=dict(input_tokens=2))]
                else:
                    servers = read(root, "opencode.json")["mcp"]["servers"]
                    events = [dict(type="text", part=dict(text="Done")),
                              dict(type="step_finish", part=dict(tokens=dict(input=2)))]
                self.assertEqual(list(servers), ["slack"])
                (root / "output").write_text("\n".join(map(json.dumps, events)))
                answer, usage = read_events(root, agent)
                self.assertEqual(answer, "Done")
                self.assertEqual(len(usage), 1)


if __name__ == "__main__":
    unittest.main()
