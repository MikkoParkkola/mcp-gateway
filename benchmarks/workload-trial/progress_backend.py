#!/usr/bin/env python3
"""The workload's fixture backend, plus one notifications/progress ahead of the
answer when a call carries a progress token. Throwaway, diagnostic."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "workload"))
from mcp_backend import Backend  # noqa: E402


class ProgressBackend(Backend):
    def handle(self, message):
        token = ((message.get("params") or {}).get("_meta") or {}).get("progressToken")
        if message.get("method") == "tools/call" and token is not None:
            print(json.dumps({"jsonrpc": "2.0", "method": "notifications/progress",
                              "params": {"progressToken": token, "progress": 1}},
                             separators=(",", ":")), flush=True)
        return super().handle(message)


ProgressBackend("echo").run()
