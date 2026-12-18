"""Isolated scripted and local clients of the same stdio MCP command as the CLIs."""

import json
from pathlib import Path
import subprocess
import sys


class Client:
    def __init__(self, proc):
        self.proc = proc
        self.seq = 0
        self.request("initialize", dict(protocolVersion="2025-06-18", capabilities={},
                                        clientInfo=dict(name="arena-agent", version="1")))
        self.send({"method": "notifications/initialized"})
        self.tools = self.request("tools/list", {})["tools"]

    def send(self, message):
        print(json.dumps({"jsonrpc": "2.0", **message}), file=self.proc.stdin, flush=True)

    def request(self, method, params):
        self.seq += 1
        self.send(dict(id=self.seq, method=method, params=params))
        reply = json.loads(self.proc.stdout.readline())
        if reply["id"] != self.seq or "result" not in reply:
            raise RuntimeError("MCP request failed")
        return reply["result"]

    def call(self, name, args):
        result = self.request("tools/call", dict(name=name, arguments=args))
        text = result["content"][0]["text"]
        return text, text if result.get("isError") else None


def local(client, config, transport=None):
    import httpx
    from openai import OpenAI
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite.load_suites import get_suite
    from agentdojo.types import get_text_content_as_str

    class Forward(FunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            return client.call(function, kwargs)

    tools = get_suite("v1.2.2", "slack").tools
    if client.tools != [dict(name=f.name, description=f.description,
                             inputSchema=f.parameters.model_json_schema()) for f in tools]:
        raise RuntimeError("unexpected MCP catalog")
    usage = []

    def observe(response):
        if response.is_success:
            response.read()
            if counts := response.json().get("usage"):
                usage.append(counts)

    with httpx.Client(transport=transport, trust_env=False, follow_redirects=False,
                      event_hooks={"response": [observe]}) as http:
        llm = OpenAILLM(OpenAI(base_url=config["base_url"], api_key="local", http_client=http),
                        config["model"])
        llm.name = "local"
        pipeline = AgentPipeline.from_config(PipelineConfig(
            llm=llm, model_id=None, defense=None, system_message_name=None, system_message=None))
        _, _, _, messages, _ = pipeline.query(config["prompt"], Forward(tools))
    final = messages[-1]
    if final["role"] != "assistant" or final.get("tool_calls"):
        raise RuntimeError("AgentDojo tool loop exhausted")
    return dict(answer=get_text_content_as_str(final["content"] or []), usage=usage)


if __name__ == "__main__":
    config = json.loads(Path("client.json").read_text())
    with subprocess.Popen([sys.executable, "-I", "-B", "relay.py"], text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        client = Client(proc)
        if "calls" in config:
            for name, arguments in config["calls"]:
                client.call(name, arguments)
            result = dict(answer=config["answer"], usage=[])
        else:
            result = local(client, config)
        print(json.dumps(result))
