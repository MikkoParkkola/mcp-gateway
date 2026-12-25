#!/usr/bin/env python3
"""The backend the profile is trained with: train_backend.py [http port].
Without a port it speaks MCP over stdio. Four tools of ordinary shapes; none is
the graded workload's tool, argument or answer. Throwaway, diagnostic."""
import http.server
import json
import sys
import time

ORDERS = [{"order": f"A-{n:05}", "customer": f"Customer number {n}", "city": ("Oslo", "Turku", "Gent")[n % 3],
           "lines": n % 7 + 1, "total": round(n * 13.37, 2), "note": "Leave the parcel at the front desk."}
          for n in range(200)]


def tool(name, about, properties, **hints):
    return {"name": name, "description": about, "annotations": hints,
            "inputSchema": {"type": "object", "properties": properties, "required": list(properties)}}


TEXT, NUMBER = {"type": "string"}, {"type": "integer"}
TOOLS = [
    tool("read_note", "Read one saved note by its title.", {"title": TEXT}, readOnlyHint=True),
    tool("list_orders", "List the newest customer orders with city and total.", {"count": NUMBER}, readOnlyHint=True),
    tool("save_note", "Save a note under a title.", {"title": TEXT, "text": TEXT}, readOnlyHint=False),
    tool("convert_file", "Convert an uploaded file to another format.", {"file": TEXT, "to": TEXT}, readOnlyHint=False),
]


def call(name, args):
    if name == "read_note":
        return f"Note {args['title']}: call the supplier on Monday about the late delivery.", False
    if name == "list_orders":
        return json.dumps(ORDERS[:args["count"]]), False
    if name == "save_note":
        time.sleep(0.005)  # a backend that does some work of its own
        return f"Saved {args['title']}, {len(args['text'])} characters.", False
    if args["file"].startswith("empty"):
        return f"Cannot convert {args['file']}: the file is empty.", True
    return f"Converted {args['file']} to {args['to']}.", False


def answer(message):
    number, method, params = message.get("id"), message.get("method"), message.get("params") or {}
    if number is None:
        return None
    if method == "initialize":
        result = {"protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                  "serverInfo": {"name": "training-backend", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            text, failed = call(params["name"], params.get("arguments") or {})
        except (KeyError, TypeError) as wrong:
            return {"jsonrpc": "2.0", "id": number, "error": {"code": -32602, "message": f"missing argument {wrong}"}}
        result = {"content": [{"type": "text", "text": text}], "isError": failed}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": number, "error": {"code": -32601, "message": "unsupported method"}}
    return {"jsonrpc": "2.0", "id": number, "result": result}


class Http(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        reply = answer(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        body = b"" if reply is None else json.dumps(reply).encode()
        self.send_response(200 if body else 202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_DELETE = do_GET

    def log_message(self, *args):
        pass


if len(sys.argv) > 1:
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Http).serve_forever()
for line in sys.stdin:
    if line.strip():
        reply = answer(json.loads(line))
        if reply is not None:
            print(json.dumps(reply), flush=True)
