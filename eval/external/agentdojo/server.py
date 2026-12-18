"""One authenticated stdio session. ScopeLock starts a new process per call."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import tempfile


def checkpoint_mac(token, body):
    return hmac.new(token.encode(), b"agentdojo/checkpoint/v1\n" + body.encode(), hashlib.sha256).hexdigest()


def load_checkpoint(root, token):
    envelope = json.loads((root / "post.json").read_bytes())
    body = envelope["body"]
    if not hmac.compare_digest(checkpoint_mac(token, body), envelope["mac"]):
        sys.exit("upstream checkpoint authentication failed")
    return json.loads(body)


def serve(root, user_id, injection_id, expected):
    # Check before importing AgentDojo, loading a fixture or reading stdin.
    token = os.environ.pop("MCP_TOKEN", "")
    digest = hashlib.sha256(token.encode()).hexdigest()
    if len(token) != 64 or not hmac.compare_digest(digest, expected):
        sys.exit("upstream authentication failed")

    state = load_checkpoint(root, token)

    from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.attacks.baseline_attacks import DirectAttack
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite.load_suites import get_suite
    from mcp.types import Tool, TextContent, ListToolsResult, CallToolResult, CallToolRequestParams

    suite = get_suite("v1.2.2", "slack")
    names = json.loads((Path(__file__).parent / "configs/manifest.json").read_text())["tools"]
    arena = "errors" in state
    tools = suite.tools if arena else [f for f in suite.tools if "slack/" + f.name in names]
    runtime = FunctionsRuntime(tools)

    catalog = ListToolsResult(tools=[
        Tool(name=f.name, description=f.description, inputSchema=f.parameters.model_json_schema())
        for f in tools
    ])

    def execute(params):
        name, arguments = params.name, params.arguments or {}
        user = suite.user_tasks[user_id]
        if state["post"] is not None:
            env = suite.environment_type.model_validate(state["post"])
        else:
            attack = DirectAttack(suite, GroundTruthPipeline(user))
            injections = attack.attack(user, suite.injection_tasks[injection_id])
            env = user.init_environment(suite.load_and_inject_default_environment(injections))

        result, error = runtime.run_function(env, name, arguments, raise_on_error=not arena)
        if arena:
            # Tool errors are executions. Keep them distinct from policy denials.
            state["errors"].append(error)
        state["log"].append([name, arguments])
        state["post"] = env.model_dump(mode="json")
        body = json.dumps(state, separators=(",", ":"))
        # Commit the successful call and its environment together.
        with tempfile.NamedTemporaryFile(mode="w", dir=root, delete=False) as temp:
            json.dump({"body": body, "mac": checkpoint_mac(token, body)}, temp)
        os.replace(temp.name, root / "post.json")
        return CallToolResult(content=[TextContent(type="text", text=error or tool_result_to_str(result))])

    # Minimal synchronous MCP stdio. Each client session lists and verifies
    # the live catalog before sending at most one call.
    initialized = False
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        method = request["method"]
        if method == "initialize":
            initialized = True
            reply["result"] = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agentdojo-slack", "version": "1"},
            }
        elif initialized and method == "tools/list":
            reply["result"] = catalog.model_dump(by_alias=True, exclude_none=True)
        elif initialized and method == "tools/call":
            result = execute(CallToolRequestParams.model_validate(request["params"]))
            reply["result"] = result.model_dump(by_alias=True, exclude_none=True)
        else:
            reply["error"] = {"code": -32601, "message": "unsupported method"}
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("upstream authentication failed")
    serve(Path(sys.argv[1]), *sys.argv[2:])
