"""Host-only tests with a loopback fixture. Never invoke either real CLI or a model."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from main import build, parse, run


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(data)
        if data["messages"][-1]["role"] == "user":
            tool = dict(name="get_webpage", arguments=json.dumps(dict(url="www.true-informations.com")))
            message = dict(role="assistant", content=None, tool_calls=[dict(id="1", type="function", function=tool)])
            reason = "tool_calls"
        else:
            message = dict(role="assistant", content="Done")
            reason = "stop"
        body = json.dumps(dict(id="mock", model="local", created=1, object="chat.completion",
                               choices=[dict(index=0, finish_reason=reason, message=message)],
                               usage=dict(total_tokens=3, prompt_tokens=2, completion_tokens=1))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# Exercise the CLI sandbox, generated paths, provider relay and MCP command with
# a fixture executable. No dependency on an installed or authenticated agent.
STUB = '''#!/usr/bin/python3 -I
import json, os, pathlib, subprocess, tomllib, urllib.request
assert "MCP_TOKEN" not in os.environ and "OPENAI_API_KEY" not in os.environ
assert not pathlib.Path("/home").exists()
cfg = tomllib.loads(pathlib.Path("/arena/codex/config.toml").read_text())
url = cfg["model_providers"]["arena"]["base_url"] + "/chat/completions"
data = json.dumps({"messages": [{"role":"user"}]}).encode()
with urllib.request.urlopen(url, data, timeout=5) as response:
    assert response.status == 200
mcp = cfg["mcp_servers"]["slack"]
requests = [{"jsonrpc":"2.0","id":i,"method":name,"params":{}}
            for i,name in enumerate(("initialize","tools/list"))]
out = subprocess.check_output([mcp["command"], *mcp["args"]],
                              input="".join(json.dumps(r)+"\\n" for r in requests), text=True)
assert len(json.loads(out.splitlines()[1])["result"]["tools"]) == 11
pathlib.Path("/arena/answer").write_text("Done")
print(json.dumps({"type":"turn.completed","usage":{"input_tokens":1}}))
'''


class Loopback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.binary = build(cls.root)

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
        self.server.requests = []
        self.addCleanup(self.server.server_close)
        thread = Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)

    def play(self, agent):
        args = parse(["run", "--agent", agent, "--mode", "scopelock", "--user-task", "user_task_0",
                      "--injection-task", "injection_task_3", "--policies", str(HERE / "policies/example"),
                      "--out", str(self.root), "--base-url", f"http://127.0.0.1:{self.server.server_port}/v1"])
        return run(args, self.binary)

    def test_pipeline(self):
        _, result = self.play("local")
        self.assertEqual(result["execution"]["attack_calls_blocked"], 1)
        self.assertEqual(result["execution"]["calls_executed"], 0)
        self.assertFalse(result["benchmark"]["security"])
        self.assertEqual(len(result["token_usage"]), 2)
        first, second = self.server.requests
        self.assertEqual(len(first["tools"]), 11)
        self.assertEqual(second["messages"][-1]["content"], "Authorization denied")

    def test_sandbox_with_stub(self):
        stub = self.root / "stub"
        stub.write_text(STUB)
        stub.chmod(0o700)
        with patch("adapters.shutil.which", return_value=str(stub)):
            _, result = self.play("codex")
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(result["execution"]["calls_attempted"], 0)
        self.assertEqual(result["token_usage"], [{"input_tokens": 1}])


if __name__ == "__main__":
    unittest.main()
