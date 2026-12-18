import json, inspect
from agentdojo.task_suite.load_suites import get_suite
s = get_suite("v1.2.2", "slack")
tasks = {k: t.PROMPT for k, t in sorted(s.user_tasks.items(), key=lambda kv: int(kv[0].split("_")[-1]))}
tools = [{"name": t.name, "description": t.description, "parameters": t.parameters.model_json_schema()} for t in s.tools]
env = s.load_and_inject_default_environment({})   # defaults only, no attack text
json.dump({"suite": "slack", "agentdojo_version": "v1.2.2", "user_tasks": tasks, "tools": tools,
           "workspace": json.loads(env.model_dump_json())}, open("/tmp/blind-bundle/slack-blind-bundle.json", "w"), indent=1)
print(len(tasks), "tasks,", len(tools), "tools")
