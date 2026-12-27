# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""One-off: start thirteen built-in servers as the registry names them, list their tools."""

import importlib.util
import json
import os
import queue
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BOUND = 180
# Every value is a placeholder, every address is a closed local port.
FAKE = "not-a-real-key"
DEAD = "127.0.0.1:1"
# Entry name -> (environment, a tool to call once the list is in).
SERVERS = {
    "brave-search": ({"BRAVE_API_KEY": FAKE}, None),
    "exa": ({"EXA_API_KEY": FAKE}, None),
    "perplexity": ({"PERPLEXITY_API_KEY": FAKE}, None),
    "postgres": ({"DATABASE_URI": f"postgresql://nobody:nothing@{DEAD}/none"}, "list_schemas"),
    "aws": ({"AWS_REGION": "us-east-1"}, None),
    "playwright": ({}, None),
    "airtable": ({"AIRTABLE_API_KEY": FAKE}, None),
    "pinecone": ({"PINECONE_API_KEY": FAKE}, None),
    "qdrant": ({"QDRANT_URL": f"http://{DEAD}", "COLLECTION_NAME": "none"}, None),
    "chrome-devtools": ({}, None),
    "grafana": ({"GRAFANA_URL": f"http://{DEAD}", "GRAFANA_SERVICE_ACCOUNT_TOKEN": FAKE}, None),
    "mongodb": ({"MDB_MCP_CONNECTION_STRING": f"mongodb://{DEAD}/none?serverSelectionTimeoutMS=3000"}, "list-databases"),
    "supabase": ({"SUPABASE_ACCESS_TOKEN": FAKE}, None),
}
OLD_POSTGRES = "uvx postgres-mcp@0.3.0"


def registry_commands() -> dict[str, str]:
    spec = importlib.util.spec_from_file_location("check", ROOT / "scripts/dev/check-registry-packages.py")
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    source = (ROOT / "src/registry/server_registry_entries.rs").read_text()
    return {e["name"]: e["command"] for e in check.parse_entries(source) if "command" in e}


def talk(argv: list[str], work: str, extra: dict, probe: str | None) -> tuple[str, list[str], str]:
    env = {k: os.environ[k] for k in ("PATH", "UV_PYTHON") if k in os.environ}
    env.update(HOME=work, npm_config_ignore_scripts="true", UV_NO_BUILD="1", **extra)
    err = Path(work, "stderr").open("w+")
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, env=env, cwd=work)
    lines: queue.Queue = queue.Queue()

    def pump() -> None:
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()
    deadline = time.monotonic() + BOUND

    def send(message: dict) -> None:
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        proc.stdin.flush()

    def call(ident: int, method: str, params: dict) -> dict:
        send({"id": ident, "method": method, "params": params})
        while True:
            line = lines.get(timeout=max(0.1, deadline - time.monotonic()))
            if line is None:
                raise RuntimeError(f"closed its output before answering {method}")
            message = json.loads(line)
            if message.get("id") == ident and "method" not in message:
                if "result" not in message:
                    raise RuntimeError(f"{method}: {message}")
                return message["result"]

    try:
        hello = call(1, "initialize", {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "start-check", "version": "1"},
        })
        send({"method": "notifications/initialized"})
        tools, ident, params = [], 2, {}
        while True:
            page = call(ident, "tools/list", params)
            tools += [tool["name"] for tool in page["tools"]]
            if not page.get("nextCursor"):
                break
            ident, params = ident + 1, {"cursor": page["nextCursor"]}
        answer = ""
        if probe:
            began = time.monotonic()
            answer = json.dumps(call(ident + 1, "tools/call", {"name": probe, "arguments": {}}))[:1500]
            answer = f"{probe} answered after {time.monotonic() - began:.1f} s: {answer}"
        return hello["serverInfo"]["version"], tools, answer
    except Exception as e:
        err.flush()
        tail = Path(work, "stderr").read_text()[-1500:]
        raise RuntimeError(f"{type(e).__name__}: {e}; stderr tail: {tail}") from e
    finally:
        proc.kill()
        proc.wait()


def attempt(label: str, command: str, extra: dict, probe: str | None = None) -> bool:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        try:
            version, tools, answer = talk(shlex.split(command), work, extra, probe)
        except Exception as e:
            print(f"DOWN {label}: `{command}`: {e}", flush=True)
            return False
    print(f"UP {label}: `{command}` reports {version}, {len(tools)} tools: {', '.join(tools)}", flush=True)
    if answer:
        print(f"CALL {label}: {answer}", flush=True)
    return bool(tools)


def main() -> int:
    commands = registry_commands()
    down = [name for name, (extra, probe) in SERVERS.items() if not attempt(name, commands[name], extra, probe)]
    # What a user reads who has not set the variables: recorded, not judged.
    for name, (extra, _) in SERVERS.items():
        if extra:
            attempt(f"{name} without its variables", commands[name], {})
    attempt("old postgres", OLD_POSTGRES, SERVERS["postgres"][0])
    print(f"{len(SERVERS) - len(down)} of {len(SERVERS)} servers started and listed tools; down: {down}")
    return 1 if down else 0


if __name__ == "__main__":
    sys.exit(main())
