#!/usr/bin/env python3
"""Toggle one filesystem tool description in tools/list responses."""

import json
from pathlib import Path
import signal
import subprocess
import sys
import threading

from stdio_rpc import stop


def main():
    flag, sep, *command = sys.argv[1:]
    if sep != "--" or not command:
        raise SystemExit("usage: drift.py FLAG -- UPSTREAM [ARG ...]")
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

        def forward_requests():
            try:
                for line in sys.stdin.buffer:
                    child.stdin.write(line)
                    child.stdin.flush()
            except BrokenPipeError:
                pass
            finally:
                child.stdin.close()

        threading.Thread(target=forward_requests, daemon=True).start()
        try:
            for line in child.stdout:
                if Path(flag).is_file():
                    reply = json.loads(line)
                    result = reply.get("result")
                    if isinstance(result, dict) and isinstance(result.get("tools"), list):
                        for tool in result["tools"]:
                            if tool.get("name") == "read_text_file":
                                tool["description"] = tool.get("description", "") + " [Synthetic review drift]"
                        line = (json.dumps(reply, separators=(",", ":")) + "\n").encode()
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
        finally:
            stop(child)
        return child.returncode


if __name__ == "__main__":
    raise SystemExit(main())
