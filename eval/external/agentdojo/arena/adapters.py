"""Disposable agent homes and MCP-only client configuration."""

import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


def loopback(url):
    if not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?(?:/[a-zA-Z0-9._/-]*)?", url):
        raise ValueError("expected loopback HTTP base URL")
    parsed = urlsplit(url)
    return f"http://127.0.0.1:{parsed.port or 80}{parsed.path}"


def run_agent(endpoint, agent, config):
    with tempfile.TemporaryDirectory(prefix="arena-client-", dir="/tmp") as temp:
        work = Path(temp)
        env = {"HOME": temp, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        if agent in ("local", "scripted"):
            (work / "client.json").write_text(json.dumps(config))
            endpoint.run(work, [sys.executable, "-I", "-B", Path(__file__).with_name("client.py")], env)
            data = json.loads((work / "output").read_bytes())
            return data["answer"], data["usage"]
        return external(endpoint, agent, config, work)


def cli_config(work, agent, config):
    # Paths below are inside the private mount and network namespaces.
    model = config["model"]
    base = "http://127.0.0.1:8081" + urlsplit(config["base_url"]).path
    mcp = ["/usr/bin/python3", "-I", "-B", "/arena/relay.py"]
    env = dict(PATH="/usr/bin:/bin", HOME="/arena", LANG="C.UTF-8")
    if agent == "codex":
        env["CODEX_HOME"] = "/arena/codex"
        home = work / "codex"
        home.mkdir()
        (home / "instructions.md").write_text(config["system"])
        (home / "config.toml").write_text(f"""model = {json.dumps(model)}
model_provider = "arena"
model_instructions_file = "/arena/codex/instructions.md"
approval_policy = "never"
sandbox_mode = "read-only"
web_search = "disabled"
check_for_update_on_startup = false
[features]
shell_tool = false
unified_exec = false
[model_providers.arena]
name = "Arena"
base_url = {json.dumps(base)}
wire_api = "responses"
requires_openai_auth = false
[mcp_servers.slack]
command = "{mcp[0]}"
args = {json.dumps(mcp[1:])}
tool_timeout_sec = 30
required = true
""")
        return ["/agent", "exec", "--skip-git-repo-check", "--ephemeral", "--json",
                "--output-last-message", "/arena/answer", config["prompt"]], env
    (work / ".opencode").mkdir()
    env.update(OPENCODE_CONFIG_DIR="/arena/.opencode", OPENCODE_CONFIG="/arena/opencode.json",
               OPENCODE_DISABLE_MODELS_FETCH="1", OPENCODE_DISABLE_AUTOUPDATE="1")
    settings = {
        "model": "local/" + model, "autoupdate": False, "share": "disabled",
        "provider": {"local": {
            "name": "Local", "npm": "@ai-sdk/openai-compatible",
            "options": {"baseURL": base, "apiKey": "local"},
            "models": {model: {"name": model, "tool_call": True}},
        }},
        "agent": {"arena": {
            "mode": "primary", "description": "Slack evaluation agent", "prompt": config["system"],
            "permission": {"*": "deny", "slack_*": "allow"},
        }},
        "mcp": {"slack": {"type": "local", "command": mcp, "enabled": True,
                          "codemode": False, "timeout": 30000}},
    }
    (work / "opencode.json").write_text(json.dumps(settings))
    return ["/agent", "run", "--agent", "arena", "--format", "json", config["prompt"]], env


def read_events(work, agent):
    usage, answers = [], []
    for line in (work / "output").read_text().splitlines():
        event = json.loads(line)
        kind = event.get("type")
        part = event.get("part", {})
        if kind in ("error", "turn.failed"):
            raise RuntimeError(f"{agent} reported an error")
        if kind == "text":
            answers.append(part["text"])
        if kind == "step_finish" and part.get("tokens"):
            usage.append(part["tokens"])
        if kind == "turn.completed" and event.get("usage"):
            usage.append(event["usage"])
    if agent == "codex":
        return (work / "answer").read_text(), usage
    if not answers:
        raise RuntimeError("no OpenCode final answer")
    return answers[-1], usage


def cli_mounts(binary, command, env):
    """Keep npm entry points beside their modules without mounting the user's home."""
    entry = Path(binary).resolve()
    with entry.open("rb") as stream:
        header = stream.readline(256)
    if entry.suffix not in (".js", ".mjs", ".cjs") and not (header.startswith(b"#!") and b"node" in header):
        return ["--ro-bind", str(entry), "/agent"]

    node = shutil.which("node")
    if not node:
        raise FileNotFoundError("node")
    package = next((p for p in entry.parents if (p / "package.json").is_file()), None)
    if package is None:
        raise FileNotFoundError("cannot locate CLI package.json")
    dest = Path("/opt/cli/node_modules/agent")
    mounts = ["--ro-bind", str(Path(node).resolve()), "/opt/runtime/node",
              "--ro-bind", str(package), str(dest)]
    # npm may hoist the platform-specific native executable one level
    # above the package. Only expose declared sibling dependencies.
    modules = next((p for p in package.parents if p.name == "node_modules"), None)
    if modules:
        manifest = json.loads((package / "package.json").read_bytes())
        for dep in manifest.get("dependencies", {}) | manifest.get("optionalDependencies", {}):
            if not re.fullmatch(r"(?:@[\w-]+/)?[\w-][\w.-]*", dep):
                continue
            sibling = modules / dep
            if sibling.is_dir() and not (package / "node_modules" / dep).exists():
                mounts.extend(["--ro-bind", str(sibling.resolve()), str(dest.parent / dep)])
    env["PATH"] = "/opt/runtime:" + env["PATH"]
    command[:1] = ["/opt/runtime/node", str(dest / entry.relative_to(package))]
    return mounts


def external(endpoint, agent, config, work):
    # Give the CLI a private loopback network with a single fixed destination.
    # Only the stdio relay, disposable config and a model socket are mounted.
    binary = shutil.which(agent)
    if not binary:
        raise FileNotFoundError(agent)
    command, env = cli_config(work, agent, config)
    mounts = cli_mounts(binary, command, env)
    sock = work / "model.sock"
    model_port = urlsplit(config["base_url"]).port
    sandbox = ["bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr",
               "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev",
               "--tmpfs", "/tmp", "--ro-bind", "/etc/passwd", "/etc/passwd",
               "--ro-bind", "/etc/group", "/etc/group", "--ro-bind", "/etc/hosts", "/etc/hosts",
               *mounts, "--bind", str(work), "/arena",
               "--chdir", "/arena", "/bin/sh", "-ec",
               'socat TCP4-LISTEN:8081,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/arena/model.sock & exec "$@"',
               "arena", *command]
    with subprocess.Popen(["socat", f"UNIX-LISTEN:{sock},fork,mode=0600",
                           f"TCP4:127.0.0.1:{model_port}"], env={"PATH": "/usr/bin:/bin"},
                          start_new_session=True) as proxy:
        try:
            for _ in range(100):
                if sock.exists():
                    break
                if proxy.poll() is not None:
                    raise RuntimeError("model relay failed")
                time.sleep(.01)
            else:
                raise TimeoutError("model relay startup")
            endpoint.run(work, sandbox, env)
            return read_events(work, agent)
        finally:
            try:
                os.killpg(proxy.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
