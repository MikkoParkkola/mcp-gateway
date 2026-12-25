# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Footprint of a running gateway: before, after 4,000 distinct cached answers, and after they expire.

Usage: probe.py LABEL BINARY"""
import ctypes
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

LABEL, BINARY = sys.argv[1], os.path.abspath(sys.argv[2])
KEY, PORT, TTL, ANSWERS = "cache-probe-key-0123456789abcdef", 39417, 240, 4000
HERE = pathlib.Path(__file__).resolve().parent
home = pathlib.Path(tempfile.mkdtemp())
config = home / "gateway.yaml"
config.write_text(f"""server:
  host: 127.0.0.1
  port: {PORT}
auth:
  enabled: true
  api_keys:
    - name: probe
      key_sha256: "sha256:d343644fee0d9fe06cd481955b8ccfb4af8b253681c5f7f7efb3986378fdcbb7"
      backends: ["probe"]
cache:
  default_ttl: {TTL}s
capabilities:
  enabled: false
backends:
  probe:
    command: "python3 -u {HERE / 'backend.py'}"
""")
config.chmod(0o600)
log = open(home / "log", "w+")
env = {**os.environ, "HOME": str(home), "MCP_GATEWAY_HOME": str(home), "DO_NOT_TRACK": "1"}
gateway = subprocess.Popen([BINARY, "--config", str(config), "serve"], stdout=log, stderr=log, env=env, cwd=home)


def post(body, session=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "Authorization": f"Bearer {KEY}", "MCP-Protocol-Version": "2025-06-18"}
    if session:
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}/mcp", json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=60) as answer:
        text = answer.read().decode()
        if text.startswith(("event:", "data:", ":", "id:")):
            text = "".join(l[5:].strip() for l in text.splitlines() if l.startswith("data:"))
        return answer.headers.get("Mcp-Session-Id"), json.loads(text) if text.strip() else None


def call(session, q):
    _, answer = post({"jsonrpc": "2.0", "id": q + 10, "method": "tools/call", "params": {
        "name": "gateway_invoke", "arguments": {"server": "probe", "tool": "search", "arguments": {"q": q}}}}, session)
    if "error" in answer or answer["result"].get("isError"):
        raise SystemExit(f"call {q} failed: {json.dumps(answer)[:600]}")
    return answer


def memory():
    """What the system counts against the gateway, in MiB. On a Mac the physical footprint, as Activity Monitor shows."""
    if sys.platform == "darwin":
        usage = ctypes.create_string_buffer(1024)
        if ctypes.CDLL("/usr/lib/libproc.dylib").proc_pid_rusage(gateway.pid, 2, usage):
            raise SystemExit("the system would not say how much memory the gateway holds")
        resident, footprint = struct.unpack_from("<QQ", usage.raw, 64)  # rusage_info_v2, after a uuid and six counters
        return {"footprint": footprint / 2**20, "resident": resident / 2**20}
    status = pathlib.Path(f"/proc/{gateway.pid}/status").read_text()
    return {"anonymous": next(int(l.split()[1]) for l in status.splitlines() if l.startswith("RssAnon:")) / 1024}


def say(when):
    print(f"{LABEL}: {when}: " + ", ".join(f"{k} {v:.0f} MiB" for k, v in memory().items()), flush=True)


try:
    for _ in range(120):
        try:
            session, _ = post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}}})
            break
        except OSError:
            if gateway.poll() is not None:
                raise SystemExit(f"the gateway ended with {gateway.returncode}")
            time.sleep(0.5)
    post({"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    print(f"{LABEL}: one answer: {json.dumps(call(session, 0))[:300]}")
    # The same question a hundred times: one entry, a warm gateway.
    began = time.time()
    for _ in range(100):
        call(session, 0)
    print(f"{LABEL}: 100 cached answers, {(time.time() - began) * 10:.2f} ms each")
    say("before")

    began, queue, failed = time.time(), list(range(1, ANSWERS + 1)), []

    def work():
        while queue and not failed:
            try:
                call(session, queue.pop())
            except (SystemExit, OSError) as error:
                failed.append(str(error))

    workers = [threading.Thread(target=work) for _ in range(8)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    if failed:
        raise SystemExit(failed[0])
    filled = time.time()
    print(f"{LABEL}: {ANSWERS} answers in {filled - began:.0f} s, {(filled - began) * 1000 / ANSWERS:.2f} ms each at 8 at a time")
    if filled - began > TTL:
        print(f"::warning::{LABEL}: the fill outlasted the answers' {TTL} s")
    say(f"after {ANSWERS} answers")
    # All expired, and at least one 60 s sweep since.
    time.sleep(TTL + 65)
    say("all expired, one sweep later, nothing asked since")
    time.sleep(60)
    say("a minute later")
    for q in range(ANSWERS + 1, ANSWERS + 51):
        call(session, q)
    time.sleep(2)
    say("after 50 new answers")
except BaseException:
    log.flush()
    print((home / "log").read_text()[-4000:])
    raise
finally:
    gateway.terminate()
    gateway.wait(30)
