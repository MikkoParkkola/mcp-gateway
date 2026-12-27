#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""One MCP initialize and tools/list over mutual TLS (throwaway).

cert-rollout-client.py strict|compat CA CERT|- KEY|- PORT
strict is Python's default context, untouched. compat clears only the strict
X.509 flag, as clients older than Python 3.13 behave.
"""
import http.client
import json
import os
import socket
import ssl
import sys

mode, ca, cert, key, port = sys.argv[1:]
context = ssl.create_default_context(cafile=ca)
assert context.verify_flags & ssl.VERIFY_X509_STRICT, "this Python is not strict by default"
if mode == "compat":
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
if cert != "-":
    context.load_cert_chain(cert, key)

session = {}


def post(body):
    # HOST_NAME is the name asked for and checked; the connection is always the local gateway.
    name = os.environ.get("HOST_NAME", "localhost")
    conn = http.client.HTTPSConnection(name, int(port), context=context, timeout=20)
    conn._create_connection = lambda address, *rest: socket.create_connection(
        ("127.0.0.1", address[1]), *rest)
    headers = {
        "Authorization": "Bearer " + os.environ["RUN_TOKEN"],
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
        **session,
    }
    conn.request("POST", "/mcp", json.dumps(body), headers)
    tls = conn.sock.version()
    answer = conn.getresponse()
    text = answer.read().decode()
    if answer.getheader("Mcp-Session-Id"):
        session["Mcp-Session-Id"] = answer.getheader("Mcp-Session-Id")
    if answer.status >= 300:
        sys.exit(f"HTTP {answer.status}: {text[:300]}")
    if "text/event-stream" in (answer.getheader("Content-Type") or ""):
        text = "".join(l[5:] for l in text.splitlines() if l.startswith("data:"))
    return tls, json.loads(text) if text.strip() else {}


try:
    tls, first = post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "cert-rollout", "version": "1"}}})
    server = first["result"]["serverInfo"]
    post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    _, listed = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = listed["result"]["tools"]
    assert tools, "no tools listed"
except (OSError, http.client.HTTPException) as error:
    sys.exit(f"{type(error).__name__}: {error}")
print(f"Python {sys.version.split()[0]}, {ssl.OPENSSL_VERSION}, {mode}, {tls}: "
      f"initialize answered by {server}, {len(tools)} tools listed")
