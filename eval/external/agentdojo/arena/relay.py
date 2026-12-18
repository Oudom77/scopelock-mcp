"""Agent's stdio command. Only public MCP frames cross the two private FIFOs."""

from pathlib import Path
import sys

root = Path(__file__).parent
with (root / "requests").open("wb", buffering=0) as send, (root / "replies").open("rb") as receive:
    for line in sys.stdin.buffer:
        send.write(line)
        # The supervisor acknowledges notifications with an empty line.
        reply = receive.readline()
        if not reply:
            break
        if reply != b"\n":
            sys.stdout.buffer.write(reply)
            sys.stdout.buffer.flush()
