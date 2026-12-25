#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Count, from the source, the paths that send a call to a tool, and say
whether each one needs a permit (ADR-036).

The compiler already refuses a send without a permit. This reads what it
cannot see:

  * a route that builds its own transport, connection or executor adapter
    instead of using a door;
  * a new place that makes permits, trusts an address, or makes an admin.

usage: coverage.py [--root DIR] [--list]
Exits 1 when a path is not covered or a place is not on the lists below.
"""

import argparse
import importlib.util
import pathlib
import re
import sys


def shared_judgement():
    """The project's one answer to whether a `cfg` holds only under test."""
    path = pathlib.Path(__file__).resolve().parents[1] / "dev/check-orphan-test-modules.py"
    spec = importlib.util.spec_from_file_location("orphan_test_modules", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.cfg_is_test


cfg_is_test = shared_judgement()

# The doors: every way from the gateway to a tool, and the parameter type that
# must be in its signature.
DOORS = {
    ("src/backend/ops.rs", "request"): "impl Outgoing<",
    ("src/backend/ops.rs", "request_with_headers"): "impl Outgoing<",
    ("src/backend/ops.rs", "request_with_headers_lent"): "impl Outgoing<",
    ("src/backend/ops.rs", "request_with_task_capability"): "impl Outgoing<",
    ("src/backend/ops.rs", "request_with_task_capability_lent"): "impl Outgoing<",
    ("src/backend/ops.rs", "notify"): "impl Outgoing<",
    ("src/backend/ops.rs", "notify_with_headers"): "impl Outgoing<",
    ("src/backend/ops.rs", "notify_with_headers_lent"): "Method<",
    ("src/backend/ops.rs", "request_attempted"): "Method<",
    ("src/backend/send_scope.rs", "send_in_scope"): "Method<",
    ("src/backend/send_scope.rs", "notify_in_scope"): "impl Outgoing<",
    ("src/capability/backend.rs", "call_permitted"): "permit: Permit",
    ("src/capability/mod.rs", "execute"): "permit: &gateway_access::permit::Permit",
    ("src/capability/executor/mod.rs", "execute_permitted"): "permit: &Permit",
    ("src/capability/executor/process.rs", "execute_process"): "permit: &Permit",
    ("src/capability/executor/cli.rs", "execute_cli"): "_permit: &Permit",
    ("src/capability/executor/mcp.rs", "execute_mcp"): "permit: &Permit",
}

# A call of a backend door from outside the backend.
BACKEND_SEND = re.compile(
    r"\b(\w+)\s*\.(request|request_with_headers|request_with_headers_lent|"
    r"request_with_task_capability|request_with_task_capability_lent|"
    r"notify|notify_with_headers|notify_in_scope)\(\s*"
)
CAPABILITY_SEND = re.compile(r"\.\s*(call_permitted|execute_permitted)\(")

# Calls of a method of these names that are not a backend's: file, receiver.
NOT_A_BACKEND = {
    ("src/oauth/client/refresh_flight.rs", "caller"),
    ("src/gateway/server/stdio_channel.rs", "reads"),
    ("src/gateway/ui/decisions/resolve.rs", "decisions"),
    ("src/gateway/ui/decisions/migrate.rs", "decisions"),
    ("src/commands/dashboard_link_admin.rs", "client"),
    # The capability's own HTTP request, behind `execute_permitted`.
    ("src/capability/executor/mod.rs", "http"),
}

# Reaching a tool without a door: a transport driven directly, or a protocol
# adapter run directly. Only the code behind the doors may.
RAW = {
    "a transport driven directly": (
        re.compile(r"\btransport\s*\.(?:request|notify)\w*\(|dyn Transport\b"),
        ("src/backend/", "src/transport/", "src/a2a/transport.rs", "src/a2a/provider.rs"),
    ),
    "a protocol adapter run directly": (
        re.compile(r"\b(?:Rest|Graphql|JsonRpc)Executor\s*\{|\.\s*execute_provider_with_context\("),
        ("src/capability/executor/",),
    ),
    "a tool call written by hand": (
        re.compile(r'"method"\s*:\s*"tools/call"'),
        # The admin's own request to this gateway, over HTTP; the web UI's
        # request to the MCP route, in process, which judges it; and the text
        # the content scan reads for a task.
        ("src/transport/", "src/commands/stats.rs", "src/gateway/ui/tool_call.rs",
         "src/gateway/task_service/host.rs"),
    ),
}

UNREAD = []

# Places that make something the proof takes as given: what, how it is
# written, and how often each file does it.
MAKERS = {
    "asks for a caller's clearance": (r"(?<!fn )\bjudge\(\s*(?:Question\b|question\b)", {
        "src/gateway/authz.rs": 1,
        "src/gateway/router/authorization.rs": 1,
        "src/gateway/permits.rs": 1,
    }),
    "makes a permit": (r"(?<![\w.:])permit\(\s*caller", {
        "src/gateway/meta_mcp/invoke/chokepoint.rs": 1,
        "src/gateway/permits.rs": 1,
    }),
    "clears a capability without a grant": (r"(?<!fn )\bclear_own_capability\(", {
        "src/gateway/permits.rs": 1,
    }),
    "permits the local operator": (r"(?<!fn )\bfor_local_operator\(", {
        "src/cli/invoke.rs": 1,
        "src/commands/cap.rs": 1,
    }),
    "says who the local operator is": (r"\bCredential::LocalOperator\b", {
        "src/gateway/permits.rs": 2,
    }),
    "gives a caller the local operator's standing": (r"(?<!fn )\blocal_operator_standing\(", {
        "src/gateway/permits.rs": 1,
        "src/gateway/meta_mcp/visibility.rs": 1,
        "src/gateway/server/stdio_caller_context.rs": 1,
        "src/gateway/server/stdio_tasks.rs": 1,
    }),
    "says no grant applies": (r"\bno_grant_needed\(\)", {
        "src/gateway/meta_mcp/visibility.rs": 1,
    }),
    "trusts a stored address": (r"(?<!fn )\brestore_trusted_email\(", {
        "src/key_server/email_trust.rs": 1,
    }),
    "makes an admin without the rule": (r"\badmin:\s*true\b|\bAdminStanding::Gateway\b(?!\)+\s*=>)", {
        # An admin caller's standing turned back into the same standing.
        "src/gateway/router/authorization.rs": 1,
    }),
}


TOKENS = re.compile(
    r"""(?P<comment>//[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)"""
    r"""|(?P<raw>b?r(?P<hashes>\#*)".*?"(?P=hashes))"""
    r"""|(?P<text>"(?:[^"\\]|\\.)*")"""
    r"""|(?P<char>b?'(?:\\[^']*'|[^'\\]'))""", re.S)


def blank(match):
    """Comments and characters become spaces. A text keeps its letters, for a
    method's name is one, and loses what would read as code."""
    if match["comment"] or match["char"]:
        return re.sub(r"[^\n]", " ", match[0])
    return re.sub(r"[{}()\[\];,]", " ", match[0])


def strip(text):
    """The source with only its code left, every line where it was."""
    return TOKENS.sub(blank, text)


BRACKETS = re.compile(r"[()\[\]{};,]")


def item_end(code, start):
    """Where the item that begins at `start` ends."""
    depth = 0
    for match in BRACKETS.finditer(code, start):
        if match[0] in "([{":
            depth += 1
        elif match[0] in ")]}":
            depth -= 1
            if depth <= 0 and match[0] == "}":
                return match.end()
            if depth < 0:
                return match.start()
        elif depth == 0:
            return match.end()
    return len(code)


CFG = re.compile(r"#\[cfg\(((?:[^\[\]])*)\)\]")
ATTRIBUTE = re.compile(r"\s*#\[(?:[^\[\]]|\[[^\]]*\])*\]")
MODULE = re.compile(
    r'(?:#\[path\s*=\s*"([^"]+)"\]\s*(?:#\[[^\]]*\]\s*)*)?'
    r"(?:pub(?:\([^)]*\))?\s+)?\bmod\s+(\w+)\s*;")


def without_tests(code):
    """The source with its test-only items blanked, positions kept."""
    start = 0
    while match := CFG.search(code, start):
        end = start = match.end()
        if not cfg_is_test(match[1]):
            continue
        while more := ATTRIBUTE.match(code, end):
            end = more.end()
        stop = item_end(code, end)
        blank = re.sub(r"[^\n]", " ", code[match.start():stop])
        code = code[:match.start()] + blank + code[stop:]
    return code


def served_code(root):
    """Every source file the program is built from, reached from its roots
    through module declarations, so a file only tests include is not here."""
    files = {}
    waiting = [root / "src/lib.rs", root / "src/main.rs"]
    while waiting:
        path = waiting.pop()
        name = path.relative_to(root).as_posix()
        if name in files:
            continue
        code = files[name] = without_tests(strip(path.read_text(encoding="utf-8")))
        inside = path.parent if path.stem in ("mod", "lib", "main") else path.with_suffix("")
        for given, module in MODULE.findall(code):
            places = [path.parent / given, inside / given] if given else [
                inside / f"{module}.rs", inside / module / "mod.rs",
                path.parent / f"{module}.rs", path.parent / module / "mod.rs"]
            found = [place.resolve() for place in places if place.is_file()]
            if found:
                waiting.append(found[0])
            else:
                UNREAD.append(f"{name}: cannot find the file of module `{module}`")
    return files


def argument(code, start):
    """The first argument of the call whose argument list starts at `start`."""
    return code[start:item_end(code, start)].rstrip(", \n")


def line(code, at):
    return code.count("\n", 0, at) + 1


def signature(code, name):
    match = re.search(rf"\bfn {name}(?:<[^>]*>)?\(", code)
    return code[match.start():code.index("{", match.end())] if match else ""


def main():
    options = argparse.ArgumentParser()
    options.add_argument("--root", type=pathlib.Path,
                         default=pathlib.Path(__file__).resolve().parents[2])
    options.add_argument("--list", action="store_true", help="name every path")
    options = options.parse_args()
    code = served_code(options.root.resolve())
    problems, covered, other = list(UNREAD), [], 0

    for (file, name), wanted in DOORS.items():
        if wanted not in signature(code.get(file, ""), name):
            problems.append(f"{file}: the door {name} does not take `{wanted}`")

    for file, text in code.items():
        for match in BACKEND_SEND.finditer(text):
            receiver, door = match[1], match[2]
            behind = file.startswith(("src/backend/", "src/transport/", "src/a2a/transport.rs"))
            if behind or (file, receiver) in NOT_A_BACKEND:
                continue
            sent = argument(text, match.end())
            where = f"{file}:{line(text, match.start())}: {receiver}.{door}"
            if "OtherMethod::new" in sent:
                other += 1
            elif re.fullmatch(r"permit|call|outgoing", sent):
                covered.append(where)
            else:
                problems.append(f"{where}: sends `{sent}`, which is no permit")
        for match in CAPABILITY_SEND.finditer(text):
            covered.append(f"{file}:{line(text, match.start())}: {match[1]}")
        for what, (pattern, allowed) in RAW.items():
            for match in pattern.finditer(text):
                if not file.startswith(allowed):
                    problems.append(f"{file}:{line(text, match.start())}: {what}")

    for what, (pattern, allowed) in MAKERS.items():
        found = {}
        for file, text in code.items():
            count = len(re.findall(pattern, text))
            if count:
                found[file] = count
        if found != allowed:
            for file in sorted(found.keys() | allowed.keys()):
                now, listed = found.get(file, 0), allowed.get(file, 0)
                if now != listed:
                    problems.append(f"{file}: {what} {now} time(s); {listed} reviewed")

    if options.list:
        print("\n".join(covered))
    total = len(covered) + sum("no permit" in p or "directly" in p for p in problems)
    print(f"paths that send a call to a tool: {total}, needing a permit: {len(covered)}; "
          f"sends of other methods: {other}; doors: {len(DOORS)}")
    for problem in problems:
        print(f"coverage.py: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
