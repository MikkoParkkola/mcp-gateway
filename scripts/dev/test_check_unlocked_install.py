#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Self-test of scripts/ci/check-unlocked-install.sh against stub binaries.

The checker passes an installed gateway only when it both answers /livez and
logs that its key server started (the line logged after the email-hash
self-check passed). Each stub plays one way a binary can behave; the checker
must give each the verdict below, so the gate cannot decay into a green no-op.
"""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "ci" / "check-unlocked-install.sh"

# A stand-in gateway: serves 200 on /livez from an OS-chosen port, and logs
# what STUB_MODE says. `--config` must name a file the checker wrote.
STUB = r'''#!/usr/bin/env python3
import http.server, json, os, sys, threading, time
mode = os.environ["STUB_MODE"]
# A release build sends a daily heartbeat; a check must not.
assert os.environ.get("DO_NOT_TRACK") == "1", "the checker leaves the heartbeat on"
config = sys.argv[sys.argv.index("--config") + 1]
assert os.path.isfile(config), config
# The self-check runs only when the key server starts: the checker's config
# must turn it on, or the real gate could pass without the check.
assert "key_server:\n  enabled: true\n" in open(config).read(), "the config does not enable the key server"
if mode == "exits":
    print("Error: email hash self-check: known answer 0 missed", flush=True)
    sys.exit(1)
class Livez(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path == "/livez" and mode != "no-livez"
        self.send_response(200 if ok else 404)
        self.end_headers()
    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, answer = call["method"], {"jsonrpc": "2.0", "id": call.get("id")}
        if method == "initialize" and mode == "init-fails":
            answer["error"] = {"code": -32603, "message": "stub refusal"}
        elif method == "initialize":
            # Not the version the checker asks for: a client goes on with the one it was answered.
            answer["result"] = {"protocolVersion": "2025-03-26"}
        elif method == "tools/list" and mode == "lists-error":
            answer["error"] = {"code": -32603, "message": "stub refusal"}
        elif method == "tools/list":
            sent = (self.headers.get("Mcp-Session-Id"), self.headers.get("MCP-Protocol-Version"))
            known = sent == ("stub-session", "2025-03-26") or mode == "init-fails"
            tools = {"no-tools": [], "tools-text": "gateway_search", "nameless-tool": [{"name": "a"}, {"name": ""}]}
            answer["result"] = {"tools": tools.get(mode, [{"name": "gateway_search"}]) if known else []}
        body = json.dumps(answer).encode()
        refused = mode == "lists-500" and method == "tools/list" or mode == "initialized-refused" and "id" not in call
        self.send_response(500 if refused else 200 if "id" in call else 202)
        self.send_header("Mcp-Session-Id", "stub-session")
        self.send_header("Content-Length", str(len(body) if "id" in call else 0))
        self.end_headers()
        if "id" in call:
            self.wfile.write(body)
    def log_message(self, *args):
        pass
server =http.server.HTTPServer(("127.0.0.1", 0), Livez)
port = server.server_address[1]
if mode == "wrong-port":
    # The banner names a port nothing serves; /livez answers on another.
    other = http.server.HTTPServer(("127.0.0.1", 0), Livez)
    port = other.server_address[1]
    other.server_close()
if mode != "livez-only":
    print("INFO mcp_gateway::gateway::server::run_steps: Key server enabled", flush=True)
if mode == "late-partial":
    # The unterminated banner arrives after the checker's newline test
    # (test_a_banner_written_between_two_reads_is_not_read).
    time.sleep(0.5)
if mode in ("partial", "late-partial"):
    # The banner never ends its line: the checker must not read it.
    sys.stdout.write(f"INFO mcp_gateway::gateway::server::support: Listening host=127.0.0.1 port={port}")
    sys.stdout.flush()
else:
    print(f"INFO mcp_gateway::gateway::server::support: Listening host=127.0.0.1 port={port}", flush=True)
server.serve_forever()
'''


def run_checker(mode, keep_log=None, path_first=None):
    with tempfile.TemporaryDirectory() as tmp:
        stub = pathlib.Path(tmp) / "mcp-gateway"
        stub.write_text(STUB)
        stub.chmod(0o755)
        env = dict(os.environ, STUB_MODE=mode, UNLOCKED_INSTALL_WAIT="6")
        env.pop("UNLOCKED_INSTALL_LOG", None)
        if path_first:
            env["PATH"] = f"{path_first}{os.pathsep}{env['PATH']}"
        if keep_log:
            env["UNLOCKED_INSTALL_LOG"] = str(keep_log)
        return subprocess.run(
            ["bash", str(CHECKER), str(stub)],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )


class CheckUnlockedInstall(unittest.TestCase):
    def test_a_binary_that_serves_with_its_key_server_passes(self):
        result = run_checker("both")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ok: the installed gateway started its key server", result.stdout)
        self.assertIn("listed 1 tools", result.stdout)

    def test_a_gateway_that_starts_but_gives_a_client_no_tools_fails(self):
        for mode, reason in (
            # It would list its tools, but refused the client before.
            ("init-fails", "initialize answered with an error"),
            ("lists-error", "tools/list answered with an error"),
            ("no-tools", "tools/list gave no list of named tools"),
            ("tools-text", "tools/list gave no list of named tools"),
            ("nameless-tool", "tools/list gave no list of named tools"),
            # A good body under a failing status, and a refused notification.
            ("lists-500", "tools/list was refused (HTTP 500)"),
            ("initialized-refused", "notifications/initialized was refused (HTTP 500)"),
        ):
            result = run_checker(mode)
            self.assertEqual(result.returncode, 1, mode + result.stdout + result.stderr)
            self.assertIn(reason, result.stdout, mode)
            self.assertIn("--- gateway log ---", result.stdout, mode)

    def test_a_binary_that_exits_before_serving_fails_with_its_log(self):
        result = run_checker("exits")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("exited (status 1) before serving", result.stdout)
        self.assertIn("known answer 0 missed", result.stdout)

    def test_serving_without_the_key_server_line_fails(self):
        result = run_checker("livez-only")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("log that its key server started", result.stdout)

    def test_both_lines_without_livez_on_the_banner_port_fail(self):
        for mode in ("no-livez", "wrong-port"):
            result = run_checker(mode)
            self.assertEqual(result.returncode, 1, mode + result.stdout + result.stderr)
            self.assertIn("did not both answer /livez", result.stdout, mode)

    def test_the_log_is_kept_where_the_job_uploads_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            kept = pathlib.Path(tmp) / "gateway.log"
            result = run_checker("both", keep_log=kept)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Key server enabled", kept.read_text())

    def test_a_banner_line_still_being_written_is_not_read(self):
        result = run_checker("partial")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("did not both answer /livez", result.stdout)

    def test_a_banner_written_between_two_reads_is_not_read(self):
        # Seen under load in a merge train's cheap gate. The checker must judge one
        # snapshot of the log per poll. A shim makes every `tail` return 1.5 s late,
        # so a checker that tests the last byte with tail and then reads the file
        # again sees a log that ended in a newline, then reads the banner the stub
        # wrote 0.5 s later without its newline, and passes on a port the binary
        # never finished printing.
        with tempfile.TemporaryDirectory() as shims:
            tail = pathlib.Path(shims) / "tail"
            tail.write_text('#!/bin/bash\n/usr/bin/tail "$@"; rc=$?\nsleep 1.5\nexit $rc\n')
            tail.chmod(0o755)
            result = run_checker("late-partial", path_first=shims)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("did not both answer /livez", result.stdout)

    def test_the_real_gate_keeps_the_full_wait(self):
        # The shortened wait is for these stubs only.
        for path in (
            ROOT / ".github" / "workflows" / "unlocked-install.yml",
            ROOT / "scripts" / "ci" / "packaged-tests.sh",
        ):
            self.assertNotIn("UNLOCKED_INSTALL_WAIT", path.read_text(), path)


if __name__ == "__main__":
    sys.exit(unittest.main())
