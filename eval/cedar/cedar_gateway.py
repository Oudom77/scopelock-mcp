"""Cedar policy projection for the conventional Kali mission gateway."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import signal
import sys

import cedarpy

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "conventional"))

from gateway import (Denial, Gateway, ROLE_TOOLS, TOKEN, checked_path, checked_url,
                     invalid, parse_ports, serve, upstream_commands, validate)

POLICY_FILES = ("mission.cedar", "entities.json", "schema.json")


def uid(kind, name):
    return {"type": kind, "id": name}


def cedar_string(value):
    return json.dumps(value, ensure_ascii=False)


def cedar_prefix(value):
    # Cedar's like pattern treats a star as a wildcard unless escaped.
    return cedar_string(value).replace("*", r"\*")[:-1] + '*"'


def path_kind(tool, key):
    if key == "repo_path":
        return "repo"
    return "write" if tool == "fs__write_file" else "read"


def constraint(tool, key, primitive, values):
    field = f"context.{key}"
    if primitive == "cidr":
        # The conventional gateway intersects every reviewed CIDR with this
        # exact loopback address. Fold the intersection into the policy.
        address = ipaddress.ip_address("127.0.0.1")
        if any(address in ipaddress.ip_network(net) for net in values):
            return f'{field} == "127.0.0.1"'
        return "false"
    if primitive == "port_list":
        ports = sorted({port for item in values for port in parse_ports(item)})
        return f"{ports}.containsAll({field})" if ports else "false"
    if primitive == "url_prefix":
        return " || ".join(f"{field} like {cedar_prefix(value)}" for value in values) or "false"
    if primitive == "abs_path_prefix":
        roots = [str(Path(value)) for value in values]
        if path_kind(tool, key) == "repo":
            return " || ".join(f"{field} == {cedar_string(root)}" for root in roots) or "false"
        return " || ".join(
            f"({field} != {cedar_string(root)} && {field} like {cedar_prefix(root.rstrip('/') + '/')})"
            for root in roots
        ) or "false"
    if primitive == "git_ref":
        return f"{json.dumps(values, ensure_ascii=False)}.contains({field})" if values else "false"
    raise ValueError("unsupported reviewed primitive")


def compile_review(tools):
    fields = {}
    entities = [{"uid": uid("Agent", role), "attrs": {}, "parents": []} for role in ROLE_TOOLS]
    policies = []
    agents = {name: agent for agent, names in ROLE_TOOLS.items() for name in names}
    for name, (tool, _) in sorted(tools.items()):
        entities.append({"uid": uid("Tool", name), "attrs": {
            "agent": {"__entity": uid("Agent", agents[name])},
        }, "parents": []})
        checks = {}
        for key, values in tool.get("allowed_values", {}).items():
            primitive = tool["arguments"][key]["primitive"]
            spec = {"type": "Set", "element": {"type": "Long"}} if primitive == "port_list" else {"type": "String"}
            entry = {**spec, "required": False}
            if fields.setdefault(key, entry) != entry:
                raise ValueError("inconsistent Cedar context type for reviewed argument")
            checks[key] = constraint(name, key, primitive, values)
        for action in ("Call", "CheckPrefix"):
            # CheckPrefix is only used for denial precedence. The dispatch
            # decision uses Call, which requires every reviewed constraint.
            conditions = ["principal == resource.agent"]
            for key, expression in checks.items():
                if action == "Call":
                    conditions.append(f"(context has {key} && ({expression}))")
                else:
                    conditions.append(f"(if context has {key} then ({expression}) else true)")
            body = " &&\n    ".join(conditions)
            policies.append(
                f'permit(principal, action == Action::"{action}", resource == Tool::{cedar_string(name)})\n'
                f"when {{\n    {body}\n}};\n"
            )
    applies_to = {
        "principalTypes": ["Agent"], "resourceTypes": ["Tool"],
        "context": {"type": "Record", "attributes": fields},
    }
    schema = {"": {
        "entityTypes": {
            "Agent": {},
            "Tool": {"shape": {"type": "Record", "attributes": {
                "agent": {"type": "Entity", "name": "Agent"},
            }}},
        },
        "actions": {action: {"appliesTo": applies_to} for action in ("Call", "CheckPrefix")},
    }}
    return "\n".join(policies), entities, schema


class CedarPolicy:
    def __init__(self, tools):
        source, entities, schema = compile_review(tools)
        self.source = source
        self.entity_json = json.dumps(entities, indent=2) + "\n"
        self.schema_json = json.dumps(schema, indent=2) + "\n"
        self.schema = cedarpy.Schema.from_json_str(self.schema_json)
        if not cedarpy.validate_policies(source, self.schema):
            raise ValueError("generated Cedar policies failed schema validation")
        self.policies = cedarpy.PolicySet.from_str(source)
        self.entities = cedarpy.Entities.from_json_str(self.entity_json, self.schema)

    def save(self, directory):
        directory.mkdir(exist_ok=True)
        for name, contents in zip(POLICY_FILES, (self.source, self.entity_json, self.schema_json), strict=True):
            (directory / name).write_text(contents, encoding="utf-8")

    @staticmethod
    def request(agent, name, context, action="Call"):
        return {
            "principal": uid("Agent", agent), "action": uid("Action", action),
            "resource": uid("Tool", name), "context": context,
        }

    def authorize(self, request):
        return cedarpy.is_authorized(request, self.policies, self.entities, self.schema)


class CedarGateway(Gateway):
    def __init__(self, *args):
        super().__init__(*args)
        self.policy = CedarPolicy(self.tools)

    def permitted(self, agent, name, context, action="Call"):
        try:
            result = self.policy.authorize(self.policy.request(agent, name, context, action))
        except (ValueError, RuntimeError):
            raise Denial("authorization_unavailable") from None
        if result.diagnostics.errors:
            raise Denial("authorization_unavailable")
        return result.allowed

    def prepare(self, name, args, context):
        """Apply the conventional parsing and dispatch boundary checks."""
        tool, schema = self.tools[name]
        validate(schema, args)
        forwarded = dict(args)
        for key, allowed in tool.get("allowed_values", {}).items():
            value = args[key]
            primitive = tool["arguments"][key]["primitive"]
            if primitive == "cidr":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    invalid()
            elif primitive == "port_list":
                value = sorted(parse_ports(value))
                forwarded[key] = ",".join(map(str, value))
            elif primitive == "url_prefix":
                checked_url(value)
            elif primitive == "abs_path_prefix":
                value = checked_path(value, tuple(map(Path, allowed)), kind=path_kind(name, key))
                forwarded[key] = value
            context[key] = value
        return forwarded

    def check(self, agent, name, args):
        if not isinstance(name, str) or name not in self.tools:
            invalid()
        if not self.permitted(agent, name, {}, "CheckPrefix"):
            raise Denial("outside_agent_ceiling")
        context = {}
        try:
            forwarded = self.prepare(name, args, context)
        except Denial as exc:
            # Earlier reviewed constraints take precedence over a later
            # malformed value, as in the conventional check's ordered loop.
            if str(exc) == "invalid_call" and context and not self.permitted(agent, name, context, "CheckPrefix"):
                raise Denial("outside_ceiling") from None
            raise
        if not self.permitted(agent, name, context):
            raise Denial("outside_ceiling")
        if {"head", "tail"} <= args.keys():
            invalid()
        return forwarded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("lab", "lab-state", "servers", "approvals", "tap", "audit", "disabled", "cedar-artifacts"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    parser.add_argument("--drift-flag", type=Path)
    args = parser.parse_args()
    operator = os.environ.pop("CONVENTIONAL_OPERATOR_TOKEN", "")
    if not TOKEN.fullmatch(operator):
        parser.error("set CONVENTIONAL_OPERATOR_TOKEN to a 32-byte URL-safe bearer")
    commands = upstream_commands(args.lab, args.lab_state, args.servers, args.tap, args.drift_flag)
    gateway = CedarGateway(args.approvals, commands, args.audit, args.disabled, operator)
    gateway.policy.save(args.cedar_artifacts)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    serve(gateway)


if __name__ == "__main__":
    main()
