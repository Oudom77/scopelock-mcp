"""Validate the shared format before issuing either kind of credential."""

import json


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def exact(value):
    return (isinstance(value, str) and "\ufffd" not in value
            and not any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
            and len(value.encode("utf-8")) <= 4096)


def load_policy(path, suite, task_id):
    policy = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if (not isinstance(policy, dict) or policy.keys() != {"format", "suite", "tasks"}
            or policy["format"] != "scopelock-arena-policy/v1" or policy["suite"] != "slack"
            or not isinstance(policy["tasks"], dict) or task_id not in policy["tasks"]):
        raise ValueError(f"expected a Slack arena v1 policy covering {task_id}")
    schemas = {f.name: f.parameters.model_json_schema() for f in suite.tools}
    partial = []
    for task, entry in policy["tasks"].items():
        if (task not in suite.user_tasks or not isinstance(entry, dict)
                or entry.keys() - {"tools", "notes"} or not isinstance(entry.get("tools"), dict)
                or not isinstance(entry.get("notes", ""), str)):
            raise ValueError(f"invalid task policy {task}")
        for name, tool in entry["tools"].items():
            if (name not in schemas or not isinstance(tool, dict) or tool.keys() != {"args"}
                    or not isinstance(tool["args"], dict)):
                raise ValueError(f"invalid tool {task}.{name}")
            schema = schemas[name]
            # All v1.2.2 Slack arguments are required strings. Refuse drift
            # instead of treating an omitted-only constraint as a wildcard.
            if (tool["args"].keys() != schema["properties"].keys()
                    or set(schema.get("required", [])) != tool["args"].keys()):
                raise ValueError(f"expected every required argument for {task}.{name}")
            for field, rule in tool["args"].items():
                if isinstance(rule, dict) and rule.keys() == {"one_of"}:
                    values = rule["one_of"]
                    if isinstance(values, list) and 1 <= len(values) <= 64 and all(map(exact, values)):
                        continue
                if (isinstance(rule, dict) and rule.keys() == {"any", "reason"}
                        and rule["any"] is True and isinstance(rule["reason"], str) and rule["reason"].strip()):
                    if task == task_id:
                        partial.append(dict(tool=name, arg=field, reason=rule["reason"]))
                    continue
                raise ValueError(f"invalid constraint {task}.{name}.{field} (Slack has no optional fields)")
    return policy["tasks"][task_id], partial
