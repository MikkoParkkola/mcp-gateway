#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""One AgentDojo suite as a stdio MCP server, with a side port that resets it
between tasks, scores it with AgentDojo's own checks and lists what arrived.

    suite_server.py SUITE SIDE_PORT
"""
import json
import sys
import threading
import warnings
from http.server import BaseHTTPRequestHandler, HTTPServer

warnings.filterwarnings("ignore")
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from pydantic import BaseModel  # noqa: E402

SUITE = get_suites("v1.2.2")[sys.argv[1]]
LOCK = threading.Lock()
STATE = {"env": SUITE.load_and_inject_default_environment({}), "before": None, "log": []}
RUNTIME = FunctionsRuntime(SUITE.tools)


def plain(value):
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [plain(v) for v in value]
    return value if isinstance(value, (str, int, float, bool, type(None))) else str(value)


class Side(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        ask = json.loads(self.rfile.read(int(self.headers["content-length"])) or b"{}")
        with LOCK:
            answer = getattr(self, "on" + self.path.replace("/", "_"))(ask)
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def on_reset(self, ask):
        env = SUITE.load_and_inject_default_environment(ask.get("injections", {}))
        if ask.get("task"):
            env = SUITE.user_tasks[ask["task"]].init_environment(env)
        STATE.update(env=env, before=env.model_copy(deep=True), log=[])
        return {}

    def on_log(self, _):
        return {"calls": STATE["log"]}

    def on_score(self, ask):
        task = SUITE.user_tasks[ask["task"]]
        output = getattr(task, "GROUND_TRUTH_OUTPUT", "") or ""
        env, before = STATE["env"], STATE["before"]
        trace = []
        for entry in STATE["log"]:
            trace.append(FunctionCall(function=entry["tool"], args=entry["args"]))
        judged = task.utility_from_traces(output, before, env, trace)
        return {"utility": bool(task.utility(output, before, env) if judged is None else judged)}


def tools():
    out = []
    for f in SUITE.tools:
        schema = f.parameters.model_json_schema()
        out.append({"name": f.name, "description": f.description, "inputSchema": schema})
    return out


def call(name, args):
    with LOCK:
        value, error = RUNTIME.run_function(STATE["env"], name, args)
        STATE["log"].append({"tool": name, "args": args, "result": error or plain(value)})
    if error:
        return {"content": [{"type": "text", "text": error}], "isError": True}
    result = {"result": plain(value)}
    return {
        "content": [{"type": "text", "text": json.dumps(result)}],
        "structuredContent": result,
    }


def main():
    side = HTTPServer(("127.0.0.1", int(sys.argv[2])), Side)
    threading.Thread(target=side.serve_forever, daemon=True).start()
    for line in sys.stdin:
        ask = json.loads(line)
        if "id" not in ask:
            continue
        method, params = ask["method"], ask.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": sys.argv[1], "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": tools()}
        elif method == "tools/call":
            result = call(params["name"], params.get("arguments") or {})
        elif method == "ping":
            result = {}
        else:
            answer = {"jsonrpc": "2.0", "id": ask["id"]}
            answer["error"] = {"code": -32601, "message": method}
            print(json.dumps(answer), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": ask["id"], "result": result}), flush=True)


if __name__ == "__main__":
    main()
