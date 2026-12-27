# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""One-off: start the six reference servers as the registry names them, list their tools."""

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
NAMES = ["filesystem", "memory", "sequential-thinking", "fetch", "time", "git"]
BOUND = 240


def registry_commands() -> dict[str, str]:
    spec = importlib.util.spec_from_file_location("check", ROOT / "scripts/dev/check-registry-packages.py")
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    source = (ROOT / "src/registry/server_registry_entries.rs").read_text()
    return {e["name"]: e["command"] for e in check.parse_entries(source) if "command" in e}


def extra_args(name: str, work: str) -> list[str]:
    if name == "filesystem":
        folder = Path(work, "allowed")
        folder.mkdir()
        return [str(folder)]
    if name == "git":
        repo = Path(work, "repo")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        return ["--repository", str(repo)]
    return []


def talk(argv: list[str], work: str) -> tuple[str, list[str]]:
    env = {k: os.environ[k] for k in ("PATH", "UV_PYTHON") if k in os.environ}
    env.update(HOME=work, npm_config_ignore_scripts="true", UV_NO_BUILD="1")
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
                return hello["serverInfo"]["version"], tools
            ident, params = ident + 1, {"cursor": page["nextCursor"]}
    except Exception as e:
        err.flush()
        tail = Path(work, "stderr").read_text()[-1500:]
        raise RuntimeError(f"{type(e).__name__}: {e}; stderr tail: {tail}") from e
    finally:
        proc.kill()
        proc.wait()


def main() -> int:
    commands = registry_commands()
    failed = 0
    for name in NAMES:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
            try:
                argv = shlex.split(commands[name]) + extra_args(name, work)
                version, tools = talk(argv, work)
            except Exception as e:
                failed += 1
                print(f"FAIL {name}: {type(e).__name__}: {e}", flush=True)
                continue
        ok = bool(version) and bool(tools)
        failed += not ok
        print(f"{'OK' if ok else 'FAIL'} {name}: `{commands[name]}` reports {version}, {len(tools)} tools: {', '.join(tools)}", flush=True)
    print(f"{len(NAMES) - failed} of {len(NAMES)} servers started and listed tools")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
