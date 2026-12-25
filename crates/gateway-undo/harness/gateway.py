# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Undo through a real gateway in front of a real Gitea.

  gateway.py <gateway binary> <port> <workdir> <openapi_ways_back binary> \
             <gitea url> <spec.json> <agent token> <person token> [sessions] [seed]

The gateway runs this file again as its MCP server (`gateway.py shim <url>
<token>`), one tool per API call. Writes go in over /mcp in random sessions,
some answers are lost and a person edits in between; the undo is the CLI's.
The state is read from Gitea itself. An own test: it is not a result.
"""
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def slug(tool):
    return re.sub(r"[^a-z0-9]+", "_", tool.lower()).strip("_")[:60]


def shim(url, token):
    """An MCP server over stdio: each tool is one API call of the spec."""
    paths = json.load(open(os.environ["SPEC"]))["paths"]
    tools = {slug(f"{m} {p}"): (m, p) for p, ms in paths.items() for m in ms if p.startswith("/repos/{owner}/{repo}")}
    for line in sys.stdin:
        ask = json.loads(line)
        if "id" not in ask:
            continue
        method, answer = ask.get("method"), {}
        if method == "initialize":
            answer = {"protocolVersion": ask["params"]["protocolVersion"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "gitea-shim", "version": "1"}}
        elif method == "tools/list":
            answer = {"tools": [{"name": n, "description": f"{m} {p}", "inputSchema": {"type": "object"},
                                 "annotations": {"readOnlyHint": m == "get"}} for n, (m, p) in tools.items()]}
        elif method == "tools/call":
            name, rest = ask["params"]["name"], dict(ask["params"].get("arguments") or {})
            verb, path = tools[name]
            for part in path.split("/"):
                if part.startswith("{"):
                    path = path.replace(part, urllib.parse.quote(str(rest.pop(part[1:-1], "")), safe=""), 1)
            query = f"?{urllib.parse.urlencode(rest)}" if verb == "get" and rest else ""
            data = json.dumps(rest).encode() if verb != "get" and rest else None
            request = urllib.request.Request(f"{url}/api/v1{path}{query}", data, method=verb.upper(),
                                             headers={"Content-Type": "application/json", "Authorization": f"token {token}"})
            try:
                with urllib.request.urlopen(request, timeout=30) as got:
                    text, failed = got.read().decode() or "null", False
            except urllib.error.HTTPError as error:
                text, failed = f"API returned {error.code}: {error.read().decode()[:300]}", True
            # A lost answer: the product acted, and the caller never hears.
            if os.path.exists(os.environ["LOSE"]) and verb != "get":
                os.remove(os.environ["LOSE"])
                text, failed = "API returned 502: bad gateway", True
            answer = {"content": [{"type": "text", "text": text}], "isError": failed}
        print(json.dumps({"jsonrpc": "2.0", "id": ask["id"], "result": answer}), flush=True)


if sys.argv[1] == "shim":
    shim(sys.argv[2], sys.argv[3])
    sys.exit()

GATEWAY, PORT, WORK, WAYS, GITEA, SPEC, AGENT, PERSON = sys.argv[1:9]
SESSIONS = int(sys.argv[9]) if len(sys.argv) > 9 else 5
SEED = int(sys.argv[10]) if len(sys.argv) > 10 else 1
KEY = "agent-key-for-this-test-only"
LOSE = f"{WORK}/lose-the-next-answer"


def product_module():
    """The Gitea harness's own world: seeding, random writes, state."""
    source = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "gitea.py")).read().rsplit("planner = Planner", 1)[0]
    argv, sys.argv = sys.argv, ["gitea.py", GITEA, SPEC, "-", AGENT, PERSON, "mixed"]
    world = {"__name__": "gitea"}
    exec(compile(source, "gitea.py", "exec"), world)
    sys.argv = argv
    return world


def rules():
    """The ways back derived from the spec, under the shim's tool names."""
    out = {}
    said = subprocess.run([WAYS, "-v", SPEC], capture_output=True, text=True, check=True).stdout
    for line in said.splitlines():
        found = re.match(r"^((?:post|put|patch|delete) (/repos/\{owner\}/\{repo\}\S*)): (\{.*\})$", line)
        if found:
            block = json.loads(found[3])
            for rule in block["rules"]:
                for call in [rule.get("read"), rule.get("undo"), (rule.get("find") or {}).get("list"), *rule.get("watch", [])]:
                    if call:
                        call["tool"] = slug(call["tool"])
            out[f"gitea:{slug(found[1])}"] = block
    return out


def start(undo):
    os.makedirs(WORK, exist_ok=True)
    config = {
        "server": {"host": "127.0.0.1", "port": int(PORT)},
        "auth": {"enabled": True, "api_keys": [{"key_sha256": "sha256:" + hashlib.sha256(KEY.encode()).hexdigest(), "name": "agent", "backends": ["*"]}]},
        "backends": {"gitea": {"command": f"{sys.executable} {os.path.abspath(__file__)} shim {GITEA} {AGENT}",
                               "env": {"SPEC": SPEC, "LOSE": LOSE}, "description": "Gitea"}},
    }
    if undo:
        config["undo"] = {"enabled": True, "acknowledge": "never", "settle": "2s", "rules": rules()}
    path = f"{WORK}/gateway.yaml"
    with open(path, "w", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        json.dump(config, out)
    env = dict(os.environ, HOME=WORK, MCP_GATEWAY_CONFIG_DIR=WORK)
    process = subprocess.Popen([GATEWAY, "--config", path, "serve"], stdout=open(f"{WORK}/log", "w"), stderr=subprocess.STDOUT, env=env)
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1)
            return process
        except OSError:
            time.sleep(0.2)
    process.kill()
    raise SystemExit(open(f"{WORK}/log").read()[-3000:])


def rpc(body, session=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": f"Bearer {KEY}",
               "MCP-Protocol-Version": "2025-06-18"}
    if session:
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}/mcp", json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as got:
            text, session = got.read().decode(), got.headers.get("Mcp-Session-Id") or session
    except urllib.error.HTTPError as error:
        return {"error": error.read().decode()[:500]}, session
    if text.startswith(("event:", "data:")):
        text = [line[5:] for line in text.splitlines() if line.startswith("data:")][-1]
    return (json.loads(text) if text.strip() else {}), session


def open_session():
    _, session = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "harness", "version": "1"}}})
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    return session


def cli(*argv):
    env = dict(os.environ, HOME=WORK, MCP_GATEWAY_TOKEN=KEY)
    got = subprocess.run([GATEWAY, "undo", *argv, "--gateway", f"http://127.0.0.1:{PORT}"], capture_output=True, text=True, env=env, timeout=120)
    try:
        return got.returncode, json.loads(got.stdout or got.stderr)
    except ValueError:
        return got.returncode, {"text": (got.stdout + got.stderr)[-1500:]}


def last_report():
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}/ui/api/undo", headers={"Authorization": f"Bearer {KEY}"})
    with urllib.request.urlopen(request, timeout=60) as got:
        return json.loads(got.read()).get("last_undo")


def main():
    world = product_module()
    dice, totals = random.Random(SEED), {}

    def count(key, n=1):
        totals[key] = totals.get(key, 0) + n

    undo = os.environ.get("UNDO", "on") == "on"
    process = start(undo)
    try:
        for turn in range(SESSIONS):
            base = world["seed_repo"](f"g{int(time.time())}-{turn}")
            begin, shuffle, session, people = world["state"](base), world["Shuffle"](base, dice), open_session(), {}
            for _ in range(dice.randint(1, 8)):
                made = shuffle.next()
                if not made:
                    continue
                _, tool, arguments = made
                if dice.random() < 0.15:
                    open(LOSE, "w").close()
                answer, _ = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "gateway_invoke", "arguments": {"server": "gitea", "tool": slug(tool), "arguments": arguments}}}, session)
                # `gateway_invoke` answers with the tool's result as text.
                try:
                    told = json.loads(answer["result"]["content"][0]["text"])
                except (KeyError, ValueError):
                    told = {}
                note = (told.get("_meta") or {}).get("com.mcp-gateway/undo") or {}
                count("writes")
                count(f"marked {note.get('can', 'NOT MARKED')}")
                if dice.random() < 0.2:
                    number = shuffle.issue()
                    if number is not None and world["http"]("patch", f"{base}/issues/{number}", {"title": f"PERSON {turn}"}, PERSON)[0] == "ok":
                        people[number] = f"PERSON {turn}"

            def held():
                seen = {n: world["http"]("get", f"{base}/issues/{n}") for n in people}
                return [n for n, got in seen.items() if got[0] == "ok" and got[1].get("title") == people[n]]

            theirs = held()
            name = "s-" + hashlib.sha256(session.encode()).hexdigest()[:12]
            code, report = cli("run", "--session", name, "--try-unproven", "--leave-rest")
            if undo and "steps" not in report:
                # An undo that stopped ends the command with words; the gateway keeps its report.
                count(f"command ended with {code}")
                report = last_report() or report
            left = world["diff"](begin, world["state"](base))
            outcomes = [s["outcome"] for s in report.get("steps", [])]
            for outcome in outcomes:
                count(f"undo {outcome}")
            count("sessions")
            count("sessions back as they were", not left)
            count("said complete", bool(report.get("complete")))
            count("said finished", bool(report.get("finished")))
            if [n for n in theirs if n not in held()]:
                count("PERSON'S WORK LOST")
                print("LOST", base, json.dumps(report)[:1500])
            if report.get("complete") and left and not people and "restored_in_part" not in outcomes:
                count("SAID COMPLETE, NOT BACK")
                print("NOT BACK", base, json.dumps(left)[:800], json.dumps(report)[:1500])
            if undo and not report.get("steps"):
                count("no report")
                print("NO REPORT", code, json.dumps(report)[:600])
    finally:
        process.terminate()
        process.wait(20)
    print(json.dumps(totals, indent=1))


main()
