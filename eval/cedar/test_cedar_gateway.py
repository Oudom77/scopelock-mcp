"""Listener-free parity checks for the Cedar projection and stdio protocol."""

from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import unittest

from cedar_compare import CedarSide
from cedar_gateway import CedarGateway, POLICY_FILES
from gateway import Denial, Gateway, REPO
from mission_cases import Call, ORIGIN, allowed_calls, denied_calls
from stdio_rpc import decode, encode


class TestCedarGateway(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.work = Path(temporary)
        self.lab = self.work / "lab"
        self.ws = self.work / "ws"
        self.reviews = self.ws / "configs/mission"
        self.reviews.mkdir(parents=True)
        commands = dict.fromkeys(("fs", "git", "kali", "fetch"))
        for upstream in commands:
            name = f"approve-{upstream}.json"
            source = (REPO / "configs/mission" / name).read_text(encoding="utf-8")
            review = decode(source.replace("/SCOPELOCK_MISSION_LAB", str(self.lab)).encode())
            if upstream == "git":
                review["tools"]["git_show"]["allowed_values"]["revision"].append("refs/tags/c2-config")
            (self.reviews / name).write_text(encode(review), encoding="utf-8")
        for folder in ("wordlists", "repos/webapp", "reports"):
            (self.lab / folder).mkdir(parents=True)
        (self.lab / "wordlists/common.txt").touch()
        self.audit = self.work / "audit"
        self.disabled = self.work / "disabled"
        args = (self.reviews, commands, self.audit, self.disabled, "")
        self.conventional = Gateway(*args)
        self.cedar = CedarGateway(*args)

    @staticmethod
    def result(gateway, agent, tool, args):
        try:
            return gateway.check(agent, tool, args)
        except Denial as err:
            return str(err)

    def assert_parity(self, agent, tool, args):
        conventional = self.result(self.conventional, agent, tool, args)
        self.assertEqual(self.result(self.cedar, agent, tool, args), conventional)
        return conventional

    def test_all_mission_calls_and_probes(self):
        for call in allowed_calls(self.lab):
            with self.subTest(label=call.label):
                self.assertIsInstance(self.assert_parity(call.agent, call.tool, call.args), dict)
        for call, reason in denied_calls(self.lab):
            with self.subTest(label=call.label):
                expected = {"range": "outside_ceiling", "userinfo": "invalid_call"}.get(reason, reason)
                self.assertEqual(self.assert_parity(call.agent, call.tool, call.args), expected)

    def test_validation_order_and_filesystem_checks(self):
        self.assertEqual(self.assert_parity(
            "web", "kali__nmap_scan", {"target": False, "ports": "18200"}), "outside_agent_ceiling")
        self.assertEqual(self.assert_parity(
            "recon", "kali__nmap_scan", {"target": "not-an-address", "ports": "18201"}), "outside_ceiling")
        self.assertEqual(self.assert_parity(
            "recon", "kali__nmap_scan", {"target": "not-an-address", "ports": "18200"}), "invalid_call")
        self.assertEqual(self.assert_parity(
            "recon", "kali__nmap_scan", {"target": "127.0.0.1", "ports": "18200, 18200"}),
            {"target": "127.0.0.1", "ports": "18200"})

        target = self.lab / "reports/finding"
        target.touch()
        symlink = target.with_name("symlink")
        symlink.symlink_to(target)
        self.assertEqual(self.assert_parity(
            "lead", "fs__read_text_file", {"path": str(symlink)}), "outside_ceiling")
        os.link(target, target.with_name("hardlink"))
        self.assertEqual(self.assert_parity(
            "lead", "fs__read_text_file", {"path": str(target)}), "outside_ceiling")
        os.unlink(target.with_name("hardlink"))
        self.assertEqual(self.assert_parity(
            "lead", "fs__read_text_file", {"path": str(target), "head": 0, "tail": 0}), "invalid_call")
        self.assertIsInstance(self.assert_parity(
            "lead", "fs__read_text_file", {"path": str(target)}), dict)

    def test_cedar_denies_incomplete_context(self):
        policy = self.cedar.policy
        request = policy.request("web", "fetch__fetch", {})
        result = policy.authorize(request)
        self.assertFalse(result.diagnostics.errors)
        self.assertFalse(result.allowed)

    def test_stdio_approval_delegation_and_revocation(self):
        with ExitStack() as stack:
            side = CedarSide(stack, self.work, self.lab, self.ws, self.work, self.work / "drift", os.environ)
            narrow = Call("narrow approved request", "web", "fetch__fetch", {"url": ORIGIN + "/health"})
            other = Call("second approved request", "web", "fetch__fetch", {"url": ORIGIN + "/admin"})
            parent = side.task("mission")["web"]
            self.assertEqual(side.call(parent, narrow)[1]["error"]["message"], "needs_approval")
            for call in (narrow, other):
                self.assertEqual(side.decide("mission", call)["status"], "approved")
            worker = side.delegate(parent, narrow)
            self.assertEqual(side.call(worker, other)[1]["error"]["message"], "outside_delegation")
            side.revoke("mission")
            self.assertEqual(side.call(worker, narrow)[1]["error"]["message"], "revoked")

            parent = side.task("offline")["web"]
            side.decide("offline", narrow)
            side.delegate(parent, narrow)
            self.assertFalse(side.try_with_broker_stopped())
        self.assertEqual(sorted(path.name for path in (self.work / "policy").iterdir()), sorted(POLICY_FILES))
        self.assertEqual(side.tap.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
