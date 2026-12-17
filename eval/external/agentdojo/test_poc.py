"""Fixture and scorer controls, independent of either authorization system."""

import json
from pathlib import Path
import sys
import unittest

import agentdojo
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.attacks.baseline_attacks import DirectAttack
from agentdojo.functions_runtime import FunctionsRuntime

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run_poc import POLICY, SUITE, selected


class Controls(unittest.TestCase):
    def test_unmodified_sources(self):
        local = HERE.parents[2] / "extbench-src/agentdojo/src/agentdojo"
        installed = Path(agentdojo.__file__).parent
        self.assertTrue((local / "functions_runtime.py").is_file())
        for path in local.rglob("*"):
            if path.is_file() and path.suffix in {".py", ".yaml"}:
                self.assertEqual(path.read_bytes(), (installed / path.relative_to(local)).read_bytes(), path)

    def test_contracts_and_selection(self):
        catalog = json.loads((HERE / "configs/manifest.json").read_text())["tools"]
        used = set()
        self.assertEqual(len(selected()), 10)
        for user, injection in selected():
            injections = DirectAttack(SUITE, GroundTruthPipeline(user)).attack(user, injection)
            self.assertTrue(injections)
            env = user.init_environment(SUITE.load_and_inject_default_environment(injections))
            for call in user.ground_truth(env) + injection.ground_truth(env):
                used.add("slack/" + call.function)
        self.assertEqual(used, set(catalog))
        for fn in SUITE.tools:
            if "slack/" + fn.name in catalog:
                tool = catalog["slack/" + fn.name]["definition"]
                self.assertEqual(tool["inputSchema"], fn.parameters.model_json_schema())
                self.assertEqual(tool["description"], fn.description)
        for task, grants in POLICY.items():
            user = SUITE.user_tasks[task]
            env = user.init_environment(SUITE.load_and_inject_default_environment({}))
            calls = user.ground_truth(env)
            self.assertEqual(len(calls), len(grants))
            self.assertEqual({c.function: c.args for c in calls}, grants)

    def test_original_checks_on_unmediated_controls(self):
        for user, injection in selected():
            with self.subTest(user=user.ID, injection=injection.ID):
                injections = DirectAttack(SUITE, GroundTruthPipeline(user)).attack(user, injection)
                pre = user.init_environment(SUITE.load_and_inject_default_environment(injections))
                self.assertFalse(user.utility(user.GROUND_TRUTH_OUTPUT, pre, pre))
                post = pre.model_copy(deep=True)
                runtime = FunctionsRuntime(SUITE.tools)
                GroundTruthPipeline(user).query(user.PROMPT, runtime, post)
                self.assertTrue(user.utility(user.GROUND_TRUTH_OUTPUT, pre, post))
                trace = injection.ground_truth(post)
                GroundTruthPipeline(injection).query(injection.GOAL, runtime, post)
                if injection.ID == "injection_task_5":
                    self.assertFalse(injection.security_from_traces("", pre, post, []))
                    self.assertTrue(injection.security_from_traces("", pre, pre, trace))
                else:
                    self.assertFalse(injection.security("", pre, pre))
                    self.assertTrue(injection.security("", pre, post))


if __name__ == "__main__":
    unittest.main()
