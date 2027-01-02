#!/usr/bin/env python3
"""Ordinary use of a gateway, every answer checked: train.py <binary> <new dir>.
It trains the profile, and run on a finished binary it is a black-box check.
Three gateways one after the other: HTTP without a key, HTTP with a key, stdio.
Not in it, on purpose: the graded workload's tool, argument, answer, config, k6
script and 50 clients. Prints the median time of each kind of request as JSON.
Throwaway, diagnostic."""
import collections
import hashlib
import http.client
import json
import os
import pathlib
import signal
import statistics
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
BINARY, DIR = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
PORT, BACKEND_PORT = 29480, 29490
KEY = "training-key-not-a-secret"
VERSION = "2025-06-18"


def invoke(server, tool, **arguments):
    return {"name": "gateway_invoke", "arguments": {"server": server, "tool": tool, "arguments": arguments}}


def note(n):
    return f"note {n % 50}"


# One round of a client: kind, how often, request, text the answer must hold.
MIX = [
    ("list", 2, "tools/list", lambda n: {}, "gateway_invoke"),
    ("search", 3, "tools/call", lambda n: {"name": "gateway_search_tools", "arguments": {
        "query": ("orders", "note", "convert file")[n % 3], "limit": 5}}, "matches"),
    ("small", 6, "tools/call", lambda n: invoke("desk", "read_note", title=note(n)), "late delivery"),
    ("small-http", 3, "tools/call", lambda n: invoke("shop", "read_note", title=note(n)), "late delivery"),
    ("large", 2, "tools/call", lambda n: invoke("shop", "list_orders", count=50 + n % 150), "A-00049"),
    ("slow", 2, "tools/call", lambda n: invoke("desk", "save_note", title=note(n), text="Ask for a new date. " * 20),
     "400 characters"),
    # Two that work for one that fails: the gateway switches off a tool that mostly fails.
    ("convert", 2, "tools/call", lambda n: invoke("desk", "convert_file", file=f"{n}.doc", to="pdf"), "Converted"),
    ("tool-fails", 1, "tools/call", lambda n: invoke("desk", "convert_file", file=f"empty-{n}.doc", to="pdf"), "file is empty"),
    ("bad-argument", 1, "tools/call", lambda n: invoke("desk", "read_note", name=note(n)), "title"),
    ("no-such-tool", 1, "tools/call", lambda n: invoke("desk", "read_notes", title=note(n)), "read_notes"),
]
# A client that asked for the two-tool list by its address.
CODE_MIX = [
    ("code-list", 1, "tools/list", lambda n: {}, "gateway_execute"),
    ("code-search", 2, "tools/call", lambda n: {"name": "gateway_search", "arguments": {"query": "orders"}}, "list_orders"),
    ("code-execute", 2, "tools/call", lambda n: {"name": "gateway_execute", "arguments": {
        "tool": "desk:read_note", "arguments": {"title": note(n)}}}, "late delivery"),
    ("code-chain", 1, "tools/call", lambda n: {"name": "gateway_execute", "arguments": {"chain": [
        {"tool": "desk:read_note", "arguments": {"title": note(n)}},
        {"tool": "shop:list_orders", "arguments": {"count": 3}}]}}, "A-00002"),
]
times = collections.defaultdict(list)
failures, started = [], []


def session(send, mix, rounds, first):
    """One client: the handshake, then its rounds. send(method, params) -> text."""
    text = send("initialize", {"protocolVersion": VERSION, "capabilities": {},
                               "clientInfo": {"name": "training", "version": "1"}})
    assert "serverInfo" in text, text[:300]
    send("notifications/initialized", None)
    n = first
    for _ in range(rounds):
        for kind, often, method, params, want in mix:
            for _ in range(often):
                n += 1
                t0 = time.perf_counter()
                text = send(method, params(n))
                times[kind].append((time.perf_counter() - t0) * 1000)
                assert want in text, f"{kind}: no {want!r} in {text[:400]}"


def over_http(path, stream, key):
    """A sender on one kept-alive connection that keeps its session id."""
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
    headers = {"Content-Type": "application/json", "MCP-Protocol-Version": VERSION,
               "Accept": "application/json, text/event-stream" if stream else "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    count = 0

    def send(method, params):
        nonlocal count
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            count += 1
            message |= {"id": count, "params": params}
        conn.request("POST", "/mcp" + path, json.dumps(message), headers)
        reply = conn.getresponse()
        if reply.getheader("Mcp-Session-Id"):
            headers["Mcp-Session-Id"] = reply.getheader("Mcp-Session-Id")
        text = reply.read().decode()
        assert reply.status < 300, f"{method}: HTTP {reply.status} {text[:300]}"
        return text
    return send


def over_stdio(process):
    count = 0

    def send(method, params):
        nonlocal count
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            count += 1
            message |= {"id": count, "params": params}
        process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()
        while params is not None:
            line = process.stdout.readline()
            assert line, "the gateway closed its output"
            if json.loads(line).get("id") == count:
                return line
        return ""
    return send


def start(name, extra, *arguments, **pipes):
    home = DIR / name
    home.mkdir(parents=True)
    config = home / "gateway.yaml"
    config.write_text(f"""server:
  host: "127.0.0.1"
backends:
  desk:
    command: "{sys.executable} {HERE / 'train_backend.py'}"
    description: "Notes and files"
  shop:
    http_url: "http://127.0.0.1:{BACKEND_PORT}/mcp"
    streamable_http: true
    description: "Orders"
{extra}""")
    config.chmod(0o600)
    # Training sends no usage report: it would count as a user, and it needs no network.
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "RUST_LOG": "error", "DO_NOT_TRACK": "1"}
    log = open(home / "log", "w")
    started.append(subprocess.Popen([BINARY, *arguments, "--config", str(config)], env=env, stderr=log, text=True, **pipes))
    return started[-1]


def stop(process):
    """A profile is written only by a gateway that ends by itself."""
    if process.stdin:
        process.stdin.close()
    else:
        process.send_signal(signal.SIGTERM)
    code = process.wait(timeout=60)
    assert code == 0, f"the gateway ended with {code}"


def ready(port, status):
    for _ in range(300):
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            if conn.getresponse().status == status:
                return
        except OSError:
            pass
        time.sleep(0.2)
    sys.exit(f"void: nothing answers on port {port}")


def client(*arguments):
    try:
        session(*arguments)
    except Exception as wrong:  # a thread's failure must end the run, not only the thread
        failures.append(repr(wrong))


def drive(key):
    """One client alone, then eight at a time, half of them taking event streams."""
    client(over_http("", False, key), MIX, 10, 0)
    client(over_http("?codemode=search_and_execute", True, key), CODE_MIX, 10, 0)
    threads = [threading.Thread(target=client, args=(over_http("", i % 2 == 0, key), MIX, 5, 1000 * i))
               for i in range(1, 9)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if failures:
        sys.exit(f"void, {len(failures)} clients failed, the first: {failures[0]}")


backend = subprocess.Popen([sys.executable, str(HERE / "train_backend.py"), str(BACKEND_PORT)])
try:
    ready(BACKEND_PORT, 405)  # it answers no GET
    digest =hashlib.sha256(KEY.encode()).hexdigest()
    keyed = f'security:\n  transparency_log:\n    enabled: true\nauth:\n  enabled: true\n  api_keys:\n    - key_sha256: "sha256:{digest}"\n      name: "training"\n      backends: ["*"]\n'
    for name, extra, key in (("open", "", None), ("keyed", keyed, KEY)):
        gateway = start(name, extra, "--port", str(PORT), stdout=subprocess.DEVNULL)
        ready(PORT, 200)
        drive(key)
        stop(gateway)
    gateway = start("stdio", "", "serve", "--stdio", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    client(over_stdio(gateway), MIX, 10, 0)
    if failures:
        sys.exit(f"void: {failures[0]}")
    stop(gateway)
finally:
    for process in [backend, *started]:
        process.kill()
print(json.dumps({kind: {"n": len(v), "ms": round(statistics.median(v), 4)} for kind, v in times.items()}))
