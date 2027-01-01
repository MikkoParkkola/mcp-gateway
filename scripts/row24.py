"""What do released gateways do with a folder the new importer wrote?

Usage: row24.py NEW OLD...   Each argument is NAME=PROGRAM. Everything runs on localhost, in a temporary home.
Written before the first run. Expected of every OLD, for a folder imported read only:
  1 its lists show the reading tool and not the writing one
  2 POST /ui/api/imports is answered 404
  3 the folder is byte for byte the same afterwards
The old preview address must answer 200, and NEW must not answer 404: otherwise a 404 would prove nothing."""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

READS, WRITES = "listpets", "createpets"
SPEC = """openapi: 3.0.3
info: {title: Small Pets, version: "1"}
servers: [{url: "https://pets.example.org/v1"}]
paths:
  /pets:
    get:
      operationId: listPets
      summary: List all pets
      responses: {"200": {description: The pets}}
    post:
      operationId: createPets
      summary: Create a pet
      requestBody:
        content: {application/json: {schema: {type: object, properties: {name: {type: string}}}}}
      responses: {"201": {description: Created}}
"""
KEY = secrets.token_hex(32)
bad = []


def expect(name, what, holds):
    print("  ok   " if holds else "  WRONG", name, what)
    if not holds:
        bad.append((name, what))


def sums(folder):
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "folder"
            for p in sorted(folder.rglob("*"))}


def ask(port, method, path, body=None, extra=None):
    headers = {"Authorization": f"Bearer {KEY}", "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", **(extra or {})}
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data, headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            return answer.status, answer.read().decode(), answer.headers
    except urllib.error.HTTPError as answer:
        return answer.code, answer.read().decode(), answer.headers


def search(port):
    """What an MCP client finds."""
    hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "row24", "version": "1"}}
    _, _, headers = ask(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": hello})
    session = {"Mcp-Session-Id": headers["Mcp-Session-Id"]} if headers["Mcp-Session-Id"] else {}
    ask(port, "POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    call = {"name": "gateway_search_tools", "arguments": {"query": "pets"}}
    return ask(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}, session)[1]


def serve(name, program, folder, port, work, check):
    old = name.startswith("3.")
    config = work / f"{folder.name}.yaml"
    key = 'key: "env:ROW24_KEY"' if old else 'key_sha256: "env:ROW24_DIGEST"'
    audit = "" if old else f'security: {{transparency_log: {{enabled: true, path: "{work}/audit-{port}.jsonl"}}}}\n'
    config.write_text(
        f'server: {{host: "127.0.0.1", port: {port}}}\n'
        f'auth: {{enabled: true, api_keys: [{{{key}, name: "row24", backends: ["*"], admin: true}}]}}\n'
        f'capabilities: {{enabled: true, directories: ["{folder}"]}}\n{audit}')
    config.chmod(0o600)
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "ROW24_KEY": KEY,
           "ROW24_DIGEST": "sha256:" + hashlib.sha256(KEY.encode()).hexdigest()}
    log = open(work / f"{folder.name}.log", "w+")
    before = sums(folder)
    listed = subprocess.run([program, "cap", "list", str(folder)], env=env, cwd=work, capture_output=True, text=True, timeout=60)
    gateway = subprocess.Popen([program, "-c", str(config)], env=env, cwd=work, stdout=log, stderr=log)
    try:
        shown = ""
        for _ in range(60):
            time.sleep(0.5)
            try:
                shown = ask(port, "GET", "/ui/api/capabilities")[1]
            except OSError:
                continue
            if READS in shown:
                break
        time.sleep(2)  # the folder is read in the background: a late writing tool must have its chance
        lists = {"cap list": listed.stdout + listed.stderr, "web list": ask(port, "GET", "/ui/api/capabilities")[1],
                 "MCP search": search(port)}
        for where, text in lists.items():
            print("       ", name, where, "| reading tool", READS in text, "| writing tool", WRITES in text)
        if not check:
            return
        for where, text in lists.items():
            expect(name, f"{where}: the reading tool, not the writing one", READS in text and WRITES not in text)
        preview = ask(port, "POST", "/ui/api/import/openapi/preview", {"spec": SPEC})[0]
        status = ask(port, "POST", "/ui/api/imports", {"spec": SPEC.replace("Small Pets", "Other Pets"), "access": "read-write"})[0]
        print("       ", name, "| old preview address", preview, "| new address", status)
        expect(name, "control: the old preview address answers 200", preview == 200)
        if check == "new":
            expect(name, "control: the new program knows the new address", status not in (401, 403, 404))
            return
        expect(name, "the new address is answered 404", status == 404)
        time.sleep(1)
        expect(name, "the folder is byte for byte the same", sums(folder) == before)
    finally:
        gateway.terminate()
        gateway.wait(20)
        log.seek(0)
        text = log.read()
        if KEY in text or bad or sys.exc_info()[0]:
            print("        last lines of the log:" if KEY not in text else "        THE LOG HOLDS THE KEY, not shown")
            print("" if KEY in text else text[-3000:])


def main(new, *olds):
    work = Path(tempfile.mkdtemp())
    (work / "pets.yaml").write_text(SPEC)
    env = {"PATH": os.environ["PATH"], "HOME": str(work)}
    made = {}
    for access in ("read-only", "read-write"):
        made[access] = work / access
        done = subprocess.run([new[1], "cap", "import", "pets.yaml", "-o", str(made[access]), "--access", access],
                              env=env, cwd=work, capture_output=True, text=True, timeout=60)
        print(f"== import {access}, exit {done.returncode}\n{done.stdout}{done.stderr}", sorted(sums(made[access])))
    files = {p.name for p in made["read-only"].rglob("*") if p.is_file()}
    expect("import", "read only holds the writing tool back", {READS + ".yaml", WRITES + ".yaml.off"} <= files)
    port = 39470
    for name, program in [*olds, new]:
        for access, folder in made.items():
            port += 1
            mine = work / f"{name}-{access}"
            shutil.copytree(folder, mine)
            print(f"== {name}, folder imported {access}", subprocess.run([program, "--version"], capture_output=True, text=True).stdout.strip())
            serve(name, program, mine, port, work, None if access == "read-write" else "new" if name == new[0] else "old")
    print("ALL AS EXPECTED" if not bad else f"NOT AS EXPECTED: {bad}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main(*(arg.split("=", 1) for arg in sys.argv[1:])))
