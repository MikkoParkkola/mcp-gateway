"""Documents that gave no tool: what does each program say, and could the older one's tools be called?

Usage: rule5.py NEW BEFORE   Programs. Documents come from the public list; tool calls go to a stand-in on localhost only."""
import collections
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROVE = ["alertersystem.com", "anchore.io", "autodealerdata.com", "amentum.space:atmosphere"]
LOOK = ["microsoft.com:graph"]
NAMED = "http://service.example.net/base"
new, before = sys.argv[1:]
work = Path(tempfile.mkdtemp())
env = {"PATH": os.environ["PATH"], "HOME": str(work)}
asked = []


class StandIn(BaseHTTPRequestHandler):
    def answer(self):
        asked.append(f"{self.command} {self.path}")
        self.send_response(200 if self.command != "CONNECT" else 502)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = do_CONNECT = answer

    def log_message(self, *_):
        pass


proxy = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
threading.Thread(target=proxy.serve_forever, daemon=True).start()


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "openapi-fetch/1"}), timeout=60) as answer:
        return answer.read()


def run(program, *args):
    done = subprocess.run([program, *args], env=env, cwd=work, capture_output=True, text=True, timeout=300)
    return done.returncode, re.sub(r"\x1b\[[0-9;]*m", "", done.stdout + done.stderr)


def addresses(folder):
    """Which servers the written tools call."""
    return collections.Counter(re.search(r"base_url: *(.+)", p.read_text())[1].strip().strip("'\"") for p in folder.glob("*.yaml"))


def call(program, label, folder, port):
    """Calls reading tools through the gateway until the stand-in is asked once; prints what it was asked for."""
    config = work / f"{label}.yaml"
    config.write_text(f'server: {{host: "127.0.0.1", port: {port}}}\n'
                      f'capabilities: {{enabled: true, name: imported, directories: ["{folder}"], '
                      f'egress_proxy: "http://127.0.0.1:{proxy.server_port}"}}\n'
                      'error_budget: {min_samples: 5000, window_size: 5000, capability: {min_samples: 5000, window_size: 5000}}\n')
    config.chmod(0o600)
    log = open(work / f"{label}.log", "w+")
    gateway = subprocess.Popen([program, "-c", str(config)], env=env, cwd=work, stdout=log, stderr=log)

    def ask(body, session=None):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if session:
            headers["Mcp-Session-Id"] = session
        request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return answer.read().decode(), answer.headers.get("Mcp-Session-Id")
        except urllib.error.HTTPError as refused:
            return f"HTTP {refused.code} " + refused.read().decode(), None

    asked.clear()
    last = ""
    try:
        hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "rule5", "version": "1"}}
        for _ in range(60):
            time.sleep(0.5)
            try:
                _, session = ask({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": hello})
                break
            except OSError:
                continue
        ask({"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
        time.sleep(8)
        reads = [p for p in sorted(folder.glob("*.yaml")) if re.search(r"method: *['\"]?GET", p.read_text())]
        reads.sort(key=lambda p: "required:\n" in p.read_text())
        for path in reads[:12]:
            args = {"server": "imported", "tool": path.stem, "arguments": {}}
            last = ask({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gateway_invoke", "arguments": args}}, session)[0]
            # What the gateway says is missing, filled with a value that is a number, then with a text.
            missing = dict.fromkeys(re.findall(r"Parameter '([^']+)': required", last))
            for value in (1, "1", "2024-01-01"):
                if missing and not asked:
                    args["arguments"] = dict.fromkeys(missing, value)
                    last = ask({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "gateway_invoke", "arguments": args}}, session)[0]
            if path == reads[0] and not asked:
                print(f"  {label}: first call, {path.stem}, sent nothing:", last[:420].replace("\n", " "))
            if asked:
                print(f"  {label}: tool {path.stem} asked for: {asked[0]}")
                print("    answer:", last[:200].replace("\n", " "))
                return
        print(f"  {label}: NO REQUEST in {len(reads[:12])} calls; last answer:", last[:500])
    finally:
        gateway.terminate()
        gateway.wait(20)


try:
    print("api.example.com is at", socket.getaddrinfo("api.example.com", 443)[0][4])
except OSError as why:
    print("api.example.com has no address:", why)
listed = json.loads(get("https://api.apis.guru/v2/list.json"))
port = 39500
for api in [*PROVE, *LOOK]:
    matches = [k for k in listed if k.lower() == api.lower()]
    if not matches:
        print("==", api, "IS NOT IN THE LIST; near:", [k for k in listed if k.split(":")[0] == api.split(":")[0]][:30])
        continue
    entry = listed[matches[0]]
    url = entry["versions"][entry["preferred"]]["swaggerUrl"]
    raw = get(url.replace(" ", "%20"))
    name = re.sub(r"[^A-Za-z0-9]+", "_", api)
    file = work / f"{name}.json"
    file.write_bytes(raw)
    document = json.loads(raw)
    version = "3" if "openapi" in document else "2"
    print(f"\n== {api} | sha256 {hashlib.sha256(raw).hexdigest()} | version {version} | servers",
          json.dumps(document.get("servers", document.get("host")))[:200])
    code, text = run(new, "cap", "import", file.name, "-o", f"{name}-new", "--access", "read-write")
    wanted = [line for line in text.splitlines() if line.strip() and not line.strip().startswith("✅")]
    print(f" new program, exit {code}:", *wanted[:14], sep="\n    ")
    code, text = run(before, "cap", "import", file.name, "-o", f"{name}-before")
    made = addresses(work / f"{name}-before") if (work / f"{name}-before").exists() else {}
    print(f" beta 3, exit {code}, tools {sum(made.values())}, they call {dict(made)}", text.strip()[-160:] if code else "")
    if api == "surevoip.co.uk":
        paths = document["paths"]
        for path, item in paths.items():
            if "$ref" in item:
                print("  path with a reference:", path, json.dumps(item)[:200])
        tools = collections.Counter()
        for p in (work / f"{name}-new").glob("*.yaml"):
            words = p.read_text()
            tools[re.search(r"method: *(.+)", words)[1].strip(), re.search(r"\n      path: *(.+)", words)[1].strip()] += 1
        print("  tools", sum(tools.values()), "distinct method and path", len(tools), "twice:", [k for k, n in tools.items() if n > 1])
    if api in PROVE:
        port += 2
        call(before, f"{name}-beta3", work / f"{name}-before", port)
        named = work / f"{name}-named.json"
        named.write_text(json.dumps({**document, "servers": [{"url": NAMED}]} if version == "3" else
                                    {**document, "host": "service.example.net", "basePath": "/base", "schemes": ["http"]}))
        code, text = run(new, "cap", "import", named.name, "-o", f"{name}-named")
        print(f" way out 1, the server named in a copy, exit {code}, they call", dict(addresses(work / f"{name}-named")))
        call(new, f"{name}-named", work / f"{name}-named", port + 1)
        code, text = run(new, "cap", "import", url, "-o", f"{name}-url")
        print(f" way out 2, by its web address, exit {code}, they call", dict(addresses(work / f"{name}-url")),
              *[x for x in text.splitlines() if x.strip() and not x.strip().startswith("✅")][:8], sep="\n    ")
