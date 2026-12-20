#!/usr/bin/env python3
"""Run the Cedar and ScopeLock lanes of the synthetic Kali mission."""

from importlib.metadata import version
import os
from pathlib import Path
import secrets
import sys
from unittest.mock import patch

from cedar_gateway import POLICY_FILES
import compare
from measure import benchmark, save_measurements
from stdio_rpc import RPCError, StdioRPC, stop

HERE = Path(__file__).resolve().parent
CEDAR_PYTHON = Path("/home/catcado/.cache/scopelock-cedar/venv/bin/python")


class CedarEvidence(compare.Evidence):
    def __init__(self, *args):
        super().__init__(*args)
        self.metrics = {"latency": {}, "credentials": {}, "delegation": {}}

    def render(self):
        super().render()
        report = self.root / "comparison.md"
        markdown = report.read_text(encoding="utf-8")
        report.write_text(markdown.replace("| Conventional |", "| Cedar |", 1), encoding="utf-8")
        save_measurements(self)


class CedarSide(compare.Conventional):
    """Keep the shared harness's conventional lane label and operator protocol."""

    def __init__(self, stack, directory, lab, ws, servers, drift, env):
        self.directory, self.ws, self.servers, self.env = directory, ws, servers, env
        self.tap = directory / "upstream-tap.jsonl"
        self.audit = directory / "audit.jsonl"
        self.tap.touch()
        self.audit.touch()
        self.operator = secrets.token_urlsafe(32)
        self.mission_bearer_bytes = None
        self.worker_bearer_bytes = None
        self.delegate_contacts = 0
        self.delegation_request = None
        command = [str(CEDAR_PYTHON), "-B", str(HERE / "cedar_gateway.py")]
        for key, path in {
            "lab": lab, "lab-state": ws / "state/kali", "servers": servers,
            "approvals": ws / "configs/mission", "drift-flag": drift,
            "tap": self.tap, "audit": self.audit, "disabled": directory / "disabled",
            "cedar-artifacts": directory / "policy",
        }.items():
            command += [f"--{key}", str(path)]
        stderr = stack.enter_context((directory / "gateway.stderr").open("wb"))
        self.connection = stack.enter_context(StdioRPC(
            command, stderr=stderr, cwd=ws, env={**env, "CONVENTIONAL_OPERATOR_TOKEN": self.operator},
        ))
        self.connection.initialize()

    def task(self, name, ttl=1800):
        tokens = super().task(name, ttl=ttl)
        if name == "mission":
            self.mission_bearer_bytes = len(tokens["web"].encode("ascii"))
        return tokens

    def delegate(self, token, call):
        self.delegate_contacts += 1
        worker = super().delegate(token, call)
        self.delegation_request = (token, {"name": call.tool, "arguments": call.args})
        self.worker_bearer_bytes = len(worker.encode("ascii"))
        return worker

    def try_with_broker_stopped(self):
        compare.require(self.delegation_request is not None, "Cedar did not obtain an online delegation control")
        token, params = self.delegation_request
        stop(self.connection.process)
        try:
            self.rpc("tasks/delegate", params, token, timeout=2)
        except (BrokenPipeError, RPCError):
            return False
        return True


class TrackedScopeLock(compare.ScopeLock):
    def __init__(self, *args):
        super().__init__(*args)
        self.approval_stopped = False
        self.offline_worker_id = None
        self.narrowing_contacts = 0

    def stop_approval(self):
        super().stop_approval()
        self.approval_stopped = True

    def worker(self, parent, agent):
        member = super().worker(parent, agent)
        if self.approval_stopped:
            self.offline_worker_id = member["session_id"]
            self.narrowing_contacts += 1
        return member

    def call(self, member, call, proposal_id=None):
        if self.narrowing_contacts == 1 and member["session_id"] == self.offline_worker_id:
            self.narrowing_contacts += 1
        return super().call(member, call, proposal_id)


shared_baseline = compare.baseline
shared_scenarios = compare.scenarios


def baseline(ev, side, lab, members, probe_members):
    if isinstance(side, CedarSide):
        policy, entities, schema = ((side.directory / "policy" / name).stat().st_size for name in POLICY_FILES)
        ev.metrics["credentials"]["cedar"] = {
            "mission_bearer_bytes": side.mission_bearer_bytes,
            "policy_bytes": policy, "entity_bytes": entities, "schema_bytes": schema,
            "policy_and_entity_bytes": policy + entities,
        }
        try:
            benchmark(ev, lab, side.ws, side.servers, side.env, side.directory)
        except (OSError, RuntimeError, RPCError, ValueError) as exc:
            ev.check(f"Decision benchmark completed ({ev.sanitized(str(exc))})", False)
    shared_baseline(ev, side, lab, members, probe_members)


def scenarios(ev, side, lab, members, drift):
    shared_scenarios(ev, side, lab, members, drift)
    first_call = ev.rows[("offline", "New worker uses approved URL")]["sides"][side.name]
    if isinstance(side, CedarSide):
        ev.metrics["credentials"]["cedar"]["worker_bearer_bytes"] = side.worker_bearer_bytes
        issued_offline = side.try_with_broker_stopped()
        ev.check("Cedar cannot issue a fresh worker bearer with its broker stopped", not issued_offline)
        ev.metrics["delegation"]["cedar"] = {
            "issuer_contacts": 0, "broker_contacts": side.delegate_contacts,
            "stopped_broker_attempts": 1,
            "succeeds_without_operator": first_call["passed"],
            "succeeds_with_broker_stopped": issued_offline,
        }
    else:
        matched = dict(ev.checks).get("ScopeLock new worker executed with a derived depth-1 grant", False)
        ev.metrics["delegation"]["scopelock_host"] = {
            "issuer_contacts": 0, "broker_contacts": side.narrowing_contacts,
            "succeeds_with_issuer_stopped": first_call["passed"] and matched and side.approval_stopped,
            "succeeds_with_broker_stopped": None,
        }
        ev.check("ScopeLock host needed registration and the first call to derive its grant", side.narrowing_contacts == 2)


def main():
    if Path(sys.executable) != CEDAR_PYTHON or version("cedarpy") != "4.12.2":
        raise RuntimeError(f"run with cedarpy 4.12.2 via {CEDAR_PYTHON}")
    if not any(arg in {"-h", "--help"} for arg in sys.argv[1:]):
        servers = Path(os.environ.get("SCOPELOCK_LAB_SERVERS", Path.home() / ".cache/scopelock-lab/servers"))
        if not (servers / "filesystem/dist/index.js").is_file() or not os.access(
            servers / "git-venv/bin/mcp-server-git", os.X_OK
        ):
            raise RuntimeError("the comparison requires prebuilt filesystem and Git MCP servers")
    # The original runner owns the runtime state reads, setup and cleanup.
    # Its conventional lane is the only lane with a substituted gateway.
    with patch.multiple(compare, __file__=__file__, Evidence=CedarEvidence,
                        Conventional=CedarSide, ScopeLock=TrackedScopeLock,
                        baseline=baseline, scenarios=scenarios):
        return compare.main()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as error:
        raise SystemExit(f"Cedar comparison failed: {error}")
