# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A small search server on stdio. Its one tool only reads; each answer is about 28 KB when held as JSON."""
import json
import sys

SEARCH = dict(name="search", description="Search the probe index.", annotations=dict(readOnlyHint=True),
              inputSchema=dict(type="object", required=["q"], properties=dict(q=dict(type="integer"))))


def hello(asked):
    return dict(serverInfo=dict(name="probe", version="1"), protocolVersion=asked["protocolVersion"],
                capabilities=dict(tools={}))


def search(asked):
    q = asked["arguments"]["q"]
    found = [dict(id=f"doc-{q}-{n}", title=f"Title {n} of answer {q}", url=f"https://example.invalid/{q}/{n}",
                  score=0.5, meta=dict(lang="en", kind="page", year=2026)) for n in range(20)]
    return dict(content=[dict(type="text", text="20 hits")], structuredContent=dict(results=found))


ANSWERS = {"initialize": hello, "tools/list": lambda _: dict(tools=[SEARCH]), "tools/call": search}

while request := sys.stdin.readline():
    request = json.loads(request)
    if request.get("id") is not None:
        answer = ANSWERS.get(request["method"], lambda _: {})(request.get("params") or {})
        sys.stdout.write(json.dumps(dict(jsonrpc="2.0", id=request["id"], result=answer)) + "\n")
        sys.stdout.flush()
