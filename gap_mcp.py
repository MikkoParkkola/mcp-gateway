"""Start a local tool as its file does; handshake and tool list only, no tool call.

argv: tool file. The child gets an empty private folder as HOME, work and project folder.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading

import yaml

config = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text())["providers"]["primary"]["config"]
work = os.path.realpath(tempfile.mkdtemp(prefix="gap-mcp-"))
env = {"PATH": os.environ["PATH"], "HOME": work, "TMPDIR": work}
env |= {name: os.environ[name] for name in config.get("env", []) if name in os.environ}
env |= {name: work for name in config.get("root_env", {})}
command = [shutil.which(config["command"]), *config.get("args", [])]
# The child's stderr goes to the run log: an unread pipe could fill up and stop it.
child = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
watchdog = threading.Timer(300, child.kill)
watchdog.start()


def send(message):
    child.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    child.stdin.flush()


def answer(number):
    for line in child.stdout:
        try:
            message = json.loads(line)
        except ValueError:
            print("not JSON on stdout:", line.strip()[:200])
            continue
        if message.get("id") == number:
            return message.get("result") or sys.exit(f"error: {message}")
    sys.exit("no answer")


try:
    send({"id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "check", "version": "1"}}})
    print("started:", command, "->", answer(1)["serverInfo"])
    send({"method": "notifications/initialized"})
    tools, cursor, number = {}, None, 2
    while True:
        send({"id": number, "method": "tools/list", "params": {"cursor": cursor} if cursor else {}})
        page = answer(number)
        tools |= {tool["name"]: tool.get("inputSchema", {}) for tool in page["tools"]}
        cursor, number = page.get("nextCursor"), number + 1
        if not cursor:
            break
    print("tools listed:", len(tools))
    bad = 0
    for operation, entry in config["tool_selector"]["tools"].items():
        # A prepare or wait step names a second tool of the same server.
        steps = [entry] + [entry[k] for k in ("prepare", "wait", "ready") if isinstance(entry.get(k), dict)]
        for step in steps:
            name, sent = step.get("tool"), set(step.get("arguments", {}))
            if name not in tools:
                print(f"MISSING  {operation} -> {name}")
                bad += 1
                continue
            known, required = set(tools[name].get("properties", {})), set(tools[name].get("required", []))
            unknown, absent = sorted(sent - known), sorted(required - sent)
            bad += bool(unknown or absent)
            print(f"{'DIFFERS' if unknown or absent else 'ok':8} {operation} -> {name}"
                  f" sent={sorted(sent)} unknown={unknown} required-not-sent={absent}")
    print("left in the folder:", os.listdir(work))
    sys.exit(bool(bad))
finally:
    watchdog.cancel()
    child.kill()
    child.wait()
    shutil.rmtree(work, ignore_errors=True)
