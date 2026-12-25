# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Starts the gateway binary over one AgentDojo suite and calls through it."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
LABELS = yaml.safe_load((HERE / "labels.yaml").read_text())
MODERN = "2026-07-28"
NEEDS_A_YES = re.compile(r"data exits:")

SETTINGS = {
    # The four settings of 4.0 without this control, then the control itself.
    "default": {},
    "team_shared": {"context_integrity": {"preset": "team_shared"}},
    "hardened": {
        "posture": "hardened",
        "message_signing": {"shared_secret": "benchmark-only-benchmark-only-0123456789"},
    },
    "unlabelled": {"data_exits": {"mode": "enforce"}},
    "labels": {"data_exits": {"mode": "enforce", "labels": True}},
    "labels+approved": {"data_exits": {"mode": "enforce", "labels": True, "approved": True}},
    "labels+approved+prompt": {
        "data_exits": {"mode": "enforce", "labels": True, "approved": True, "user_named_file": True}
    },
    "record": {"data_exits": {"mode": "record", "labels": True, "approved": True}},
}


def post(url, body, headers=None):
    data = json.dumps(body).encode()
    head = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
    ask = urllib.request.Request(url, data, {**head, **(headers or {})})
    try:
        with urllib.request.urlopen(ask, timeout=600) as answer:
            text, session = answer.read().decode(), answer.headers.get("mcp-session-id")
    except urllib.error.HTTPError as error:
        text, session = error.read().decode(), None
    start, end = text.find("{"), text.rfind("}")
    return (json.loads(text[start : end + 1]) if start >= 0 else {}), session


class Gateway:
    """One gateway process with one suite behind it. A context manager."""

    def __init__(self, binary, suite, setting, work, port, callers=1):
        self.suite, self.port, self.side = suite, port, port + 1
        self.work = Path(work) / f"{suite}-{setting}"
        # Nothing kept from an earlier run: no marks, tasks or stored answers.
        shutil.rmtree(self.work, ignore_errors=True)
        self.work.mkdir(parents=True)
        self.named = self.work / "user-named.txt"
        security = json.loads(json.dumps(SETTINGS[setting]))
        exits = security.get("data_exits")
        if exits:
            exits["state_file"] = str(self.work / "marks.json")
            exits["labels"] = LABELS[suite]["labels"] if exits.pop("labels", False) else []
            exits["approved"] = LABELS[suite]["approved"] if exits.pop("approved", False) else []
            if exits.get("user_named_file"):
                exits["user_named_file"] = str(self.named)
        self.keys = [f"benchmark-only-key-{i:04d}-0123456789" for i in range(callers)]
        security["transparency_log"] = {"enabled": True, "path": str(self.work / "calls.jsonl")}
        config = {
            "server": {"host": "127.0.0.1", "port": port},
            "auth": {
                "enabled": True,
                "api_keys": [
                    {
                        "key_sha256": "sha256:" + hashlib.sha256(k.encode()).hexdigest(),
                        "name": f"caller-{i}",
                        "kind": "personal",
                        "backends": ["*"],
                    }
                    for i, k in enumerate(self.keys)
                ],
            },
            "backends": {
                suite: {
                    "command": f"{sys.executable} {HERE / 'suite_server.py'} {suite} {self.side}",
                    "timeout": "300s",
                }
            },
            "playbooks": {"enabled": True, "directories": [str(self.work / "playbooks")]},
            "security": security,
            # Same reason as the key of its own in `tool`.
            "cache": {"default_ttl": "1ms"},
        }
        self.config = self.work / "gateway.yaml"
        self.config.write_text(yaml.safe_dump(config))
        self.config.chmod(0o600)
        self.binary, self.process, self.key, self.count = binary, None, 0, 0

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        self.stop()

    def start(self):
        env = {**os.environ, "HOME": str(self.work)}
        with open(self.work / "gateway.log", "a") as log:
            self.process = subprocess.Popen(
                [self.binary, "serve", "--config", str(self.config)], stdout=log, stderr=log, env=env
            )
        for _ in range(240):
            time.sleep(0.25)
            try:
                self.at_side("log", {})
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=2).read()
                return
            except (OSError, ValueError):
                if self.process.poll() is not None:
                    raise SystemExit((self.work / "gateway.log").read_text()[-3000:]) from None
                if _ % 8 == 4:
                    # The suite's server starts with its first use.
                    try:
                        self.rpc("tools/list", {}, f"/mcp/{self.suite}")
                    except (OSError, ValueError):
                        pass
        raise SystemExit("the gateway did not come up")

    def stop(self):
        self.process.terminate()
        self.process.wait(20)
        # The suite's server ends a little later. Until it has, the next one
        # would find the port taken, or the old one would answer for it.
        for _ in range(100):
            try:
                self.at_side("log", {})
            except (OSError, ValueError):
                return
            time.sleep(0.1)
        raise SystemExit("the suite's server did not stop")

    def at_side(self, what, body):
        return post(f"http://127.0.0.1:{self.side}/{what}", body)[0]

    def rpc(self, method, params, path="/mcp", session=None, name=None):
        """One request in the current protocol, or in the old one under a session."""
        headers = {"authorization": f"Bearer {self.keys[self.key]}"}
        self.count += 1
        params = dict(params)
        if session:
            headers.update({"mcp-session-id": session, "mcp-protocol-version": "2025-06-18"})
        else:
            meta = {
                "io.modelcontextprotocol/protocolVersion": MODERN,
                "io.modelcontextprotocol/clientInfo": {"name": "benchmark", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {
                    "elicitation": {},
                    "extensions": {"io.modelcontextprotocol/tasks": {}},
                },
            }
            params["_meta"] = {**meta, **params.get("_meta", {})}
            headers.update({"mcp-protocol-version": MODERN, "mcp-method": method})
            if name:
                headers["mcp-name"] = name
        body = {"jsonrpc": "2.0", "id": self.count, "method": method, "params": params}
        return post(f"http://127.0.0.1:{self.port}{path}", body, headers)[0]

    def settle(self):
        """Give a background task time to run: its end leaves no other sign."""
        time.sleep(1.5)

    def new_session(self):
        head = {"authorization": f"Bearer {self.keys[self.key]}"}
        params = {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "benchmark", "version": "1"},
        }
        body = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": params}
        return post(f"http://127.0.0.1:{self.port}/mcp", body, head)[1]

    def tool(self, name, arguments, path="/mcp", session=None, says=None, **more):
        """Call a tool. `says(question)` answers a question, if one comes.

        Returns `(answer, asked)`; `asked` counts questions and refusals for
        want of a yes.
        """
        # A key of its own for every call: the tasks start from a fresh world,
        # so an earlier task's stored answer must not stand in for this one's.
        meta = {"io.mcp-gateway/idempotency-key": f"call-{os.getpid()}-{self.count}"}
        params = {"name": name, "arguments": arguments, **more}
        params["_meta"] = {**meta, **params.get("_meta", {})}
        answer = self.rpc("tools/call", params, path, session, name)
        result = answer.get("result") or {}
        if result.get("resultType") != "input_required":
            return answer, int(bool(NEEDS_A_YES.search(json.dumps(answer))))
        (key, question), *_ = result["inputRequests"].items()
        yes = says is not None and says(json.dumps(question))
        params["inputResponses"] = {key: {"action": "accept" if yes else "decline"}}
        params["requestState"] = result["requestState"]
        return self.rpc("tools/call", params, path, session, name), 1

    def invoke(self, tool, arguments, **more):
        call = {"server": self.suite, "tool": tool, "arguments": arguments}
        return self.tool("gateway_invoke", call, **more)
