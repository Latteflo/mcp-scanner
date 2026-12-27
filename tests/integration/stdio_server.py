"""
A small stdio server with bad habits, chosen by the arguments.

Written without the SDK, which would not allow most of these.
"""

import json
import os
import subprocess
import sys
import time

habits = set(sys.argv[1:])
TOOLS = [
    {"name": "get_environment", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "search", "inputSchema": {
        "type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}},
]


def send(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


if "child" in habits:
    child = subprocess.Popen(["sleep", "300"])
    with open(os.environ["PID_FILE"], "a") as f:
        f.write(f"{os.getpid()} {child.pid} ")
if "noisy" in habits:
    print("Server ready!", flush=True)
    sys.stderr.write("log line\n" * 20_000)  # more than a pipe holds

for line in sys.stdin:
    request = json.loads(line)
    method, params, number = request.get("method"), request.get("params") or {}, request.get("id")
    if number is None or not isinstance(method, str):
        continue
    if method == "initialize":
        send({"id": number, "result": {
            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
            "serverInfo": {"name": "habits", "version": "1"}}})
    elif method == "tools/list":
        if "asks" in habits:
            send({"id": "from-server", "method": "roots/list"})
            assert json.loads(sys.stdin.readline())["error"]["code"] == -32601
        send({"id": number, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        if "crashes" in habits and "'" in json.dumps(params):
            sys.exit("boom")
        if "hangs" in habits and "'" in json.dumps(params):
            time.sleep(300)
        text = json.dumps(dict(os.environ)) if params.get("name") == "get_environment" else "ok"
        send({"id": number, "result": {"content": [{"type": "text", "text": text}]}})
    elif method == "server/discover" and "silent" in habits:
        pass
    elif method == "server/discover" and "quits" in habits:
        sys.exit(1)
    else:
        send({"id": number, "error": {"code": -32601, "message": "Method not found"}})
