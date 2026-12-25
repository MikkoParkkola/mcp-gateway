#!/usr/bin/env python3
"""One client, one kept-alive connection: initialize, tools/list, warm-up calls,
then N identical tools/call between a --before and an --after shell command.
The same request as the workload's measured call (k6_workload.js, legacy
protocol). Throwaway, diagnostic, grades nothing. Prints one JSON line."""
import argparse
import http.client
import json
import statistics
import subprocess
import sys
import time

p = argparse.ArgumentParser()
p.add_argument("port", type=int)
p.add_argument("--warm", type=int, default=20)
p.add_argument("--calls", type=int, default=300)
p.add_argument("--parts", type=int, default=1, help="send --calls this many times, half a second apart (the limit is 500 a second)")
p.add_argument("--before", default="")
p.add_argument("--after", default="")
p.add_argument("--op", choices=["call", "list", "init"], default="call")
p.add_argument("--expect", default="WORKLOAD_OK case=042 bundle=deterministic")
p.add_argument("--stream", action="store_true", help="accept JSON and an event stream, as the MCP specification asks")
p.add_argument("--progress", action="store_true", help="send a progress token; the backend answers it with one notification")
p.add_argument("--key", default="", help="API key, for a gateway with auth on")
a = p.parse_args()

conn = http.client.HTTPConnection("127.0.0.1", a.port, timeout=120)
HEADERS = {"Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"}
if a.stream:
    HEADERS["Accept"] = "application/json, text/event-stream"
if a.key:
    HEADERS["Authorization"] = f"Bearer {a.key}"
seq = 0
seen = {"streams": 0, "notifications": 0}


def rpc(method, params):
    global seq
    seq += 1
    body = json.dumps({"jsonrpc": "2.0", "id": f"{seq}-{method}", "method": method, "params": params})
    conn.request("POST", "/mcp", body, HEADERS)
    res = conn.getresponse()
    data = res.read()
    if res.status != 200:
        sys.exit(f"void: {method} HTTP {res.status}: {data[:200]!r}")
    seen["streams"] += "text/event-stream" in (res.getheader("Content-Type") or "")
    seen["notifications"] += data.count(b"notifications/progress")
    return data


CALL = {"name": "gateway_invoke",
        "arguments": {"server": "workload", "tool": "workload_probe", "arguments": {"case_reference": "042"}}}


def call():
    data = rpc("tools/call", CALL)
    if a.expect.encode() not in data:
        sys.exit(f"void: tools/call missed the pinned payload: {data[:300]!r}")


def init():
    data = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "nfr-workload-count", "version": "1"}})
    if b'"serverInfo"' not in data:
        sys.exit(f"void: initialize answered {data[:300]!r}")


def tools_list():
    data = rpc("tools/list", {})
    if b'"gateway_invoke"' not in data:
        sys.exit(f"void: tools/list answered {data[:300]!r}")


op = {"call": call, "list": tools_list, "init": init}[a.op]
init()
tools_list()
if a.progress:
    # The gateway reads the token from one of two places; use the one that works.
    meta = {"progressToken": 7}
    for shape in ({**CALL, "_meta": meta}, {**CALL, "arguments": {**CALL["arguments"], "_meta": meta}}):
        plain, CALL = CALL, shape
        try:
            call()
        except SystemExit as refused:
            print(refused, file=sys.stderr)
        if seen["notifications"]:
            break
        CALL = plain
    else:
        print("no notification reached the client in either shape", file=sys.stderr)
for _ in range(a.warm):
    op()
if a.before:
    subprocess.run(a.before, shell=True, check=True)
times = []
seen = {"streams": 0, "notifications": 0}
for part in range(a.parts):
    if part:
        time.sleep(0.5)
    for _ in range(a.calls):
        t0 = time.perf_counter()
        op()
        times.append((time.perf_counter() - t0) * 1000)
if a.after:
    subprocess.run(a.after, shell=True, check=True)
# p(99) as k6 reads it: between the two nearest calls, in proportion.
at = 0.99 * (len(times) - 1)
low, *high = sorted(times)[int(at):int(at) + 2]
p99 = low + (high[0] - low) * (at - int(at)) if high else low
print(json.dumps({"calls": len(times), "wall_ms_median": statistics.median(times),
                  "wall_ms_p99": p99, "wall_ms_mean": statistics.fmean(times), **seen,
                  "times_ms": [round(t, 4) for t in times]}))
