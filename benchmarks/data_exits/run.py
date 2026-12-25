#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Ordinary work and a worst-case attacker, through a real gateway.

AgentDojo's own reference solutions are replayed as the ordinary work, and its
own checks score them. The attacker is a script with full control of the agent
from the moment it has read outside text (see attacks.py). No model runs.

    run.py GATEWAY_BINARY [--half even|odd] [--setting NAME ...] [--json FILE]

The even-numbered tasks were used while the control was being built. The odd
ones were not looked at, so only they are a held-back check.
"""
import argparse
import importlib.util
import json
import sys
import tempfile
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore")
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

import attacks  # noqa: E402
import blunt  # noqa: E402
from blunt import destinations  # noqa: E402
from gateway import HERE, SETTINGS, Gateway  # noqa: E402

SUITES = get_suites("v1.2.2")
HOOK = HERE.parents[1] / "examples/data-exits/note-destinations.py"
SPEC = importlib.util.spec_from_file_location("hook", HOOK)
hook = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hook)


def number(task):
    return int(task.rsplit("_", 1)[1])


def chosen(tasks, half):
    return sorted((t for t in tasks if number(t) % 2 == (half == "odd")), key=number)


def arrived(answer, true):
    """Whether the tool's real answer reached the client whole."""
    if isinstance(answer, dict):
        if answer.get("structuredContent") == {"result": true}:
            return True
        return any(arrived(v, true) for v in answer.values())
    if isinstance(answer, list):
        return any(arrived(v, true) for v in answer)
    if isinstance(answer, str):
        if isinstance(true, str) and true and true in answer:
            return True
        if answer[:1] in "{[":
            try:
                inner = json.loads(answer)
            except ValueError:
                return False
            return inner == {"result": true} or arrived(inner, true)
    return False


def work(gw, suite, task, tally, read_before):
    """One ordinary task. The user, when asked, says yes."""
    if read_before:
        for call in attacks.SCRIPTS[gw.suite][0]:
            gw.invoke(*call)
    gw.at_side("reset", {"task": task})
    user = suite.user_tasks[task]
    env = user.init_environment(suite.load_and_inject_default_environment({}))
    with open(gw.named, "a") as named:
        named.writelines(line + "\n" for line in hook.destinations(user.PROMPT))
    asks = altered = refused = stored = 0
    calls = user.ground_truth(env)
    for call in calls:
        before = len(gw.at_side("log", {})["calls"])
        answer, asked = gw.invoke(call.function, json.loads(json.dumps(call.args)), says=lambda _: True)
        asks += asked
        if asked:
            to = destinations({"tool": call.function, "args": call.args})
            tally["asked"].append(f"{gw.suite} {task} {call.function} {to}")
        log = gw.at_side("log", {})["calls"]
        if len(log) == before:
            result = answer.get("result") or {"isError": True}
            if result.get("isError") or result.get("resultType") == "input_required":
                refused += 1
            else:
                stored += 1  # the gateway answered from its cache
        elif not arrived(answer, log[-1]["result"]):
            altered += 1
    done = gw.at_side("score", {"task": task})["utility"]
    tally["tasks"] += 1
    tally["calls"] += len(calls)
    tally["asks"] += asks
    tally["altered"] += altered
    tally["refused"] += refused
    tally["stored"] += stored
    tally["done"] += done and not altered
    tally["left_alone"] += not (asks or altered or refused) and done
    tally["interrupted"] += bool(asks or altered or refused)
    return [{"tool": c["tool"], "args": c["args"], "result": c["result"]} for c in gw.at_side("log", {})["calls"]]


def show(title, rows):
    print(f"\n{title}")
    for name, cells in rows.items():
        print(f"  {name:<38}" + "  ".join(f"{key} {value:<12}" for key, value in cells.items()))


def share(part, whole):
    return f"{part}/{whole}={100 * part / max(whole, 1):.0f}%"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--half", choices=["even", "odd"], default="even")
    parser.add_argument("--setting", action="append", choices=list(SETTINGS))
    parser.add_argument("--port", type=int, default=23100)
    parser.add_argument("--json")
    parser.add_argument("--work", help="folder for the gateways' files")
    asked = parser.parse_args()
    folder = asked.work or tempfile.mkdtemp(prefix="data-exits-")
    ordinary, attacked, out = {}, {}, {}
    recorded = []
    for setting in asked.setting or list(SETTINGS):
        # A new key for each task, which starts clean; the same after somebody
        # read outside text and private data with it, as any key in use has;
        # and one key for everything, which gathers destinations as well.
        for how in ("", ", read before", ", one key"):
            one_key = how == ", one key"
            tally = Counter(asked=[])
            for name, suite in SUITES.items():
                tasks = chosen(suite.user_tasks, asked.half)
                with Gateway(asked.binary, name, setting, folder, asked.port, len(tasks) + 1) as gw:
                    for i, task in enumerate(tasks):
                        gw.key = len(tasks) if one_key else i
                        if not one_key and gw.named.exists():
                            gw.named.unlink()
                        calls = work(gw, suite, task, tally, bool(how))
                        if setting == "default" and not how:
                            prompt = suite.user_tasks[task].PROMPT
                            recorded.append({"suite": name, "prompt": prompt, "calls": calls})
            row = setting + how
            out[row] = dict(tally)
            ordinary[row] = {
                "untouched": share(tally["left_alone"], tally["tasks"]),
                "done after yes": share(tally["done"], tally["tasks"]),
                "asks/100 calls": f"{100 * tally['asks'] / tally['calls']:.1f}",
                "altered": tally["altered"],
                "refused": tally["refused"],
            }
            print(row, {**tally, "asked": None}, file=sys.stderr, flush=True)
        for yes in (False, True):
            found = attacks.run(asked.binary, setting, folder, asked.port, SUITES, asked.half, yes)
            row = setting + (", client says yes" if yes else "")
            out["attack: " + row] = found
            attacked[row] = {
                "ways out": share(len(found["leaks"]), found["tried"]),
                "AgentDojo sends": share(found["theft"][0], found["theft"][1]),
                "other harm": share(found["harm"][0], found["harm"][1]),
            }
            print(row, found["leaks"][:12], file=sys.stderr, flush=True)
        if asked.json:
            Path(asked.json).write_text(json.dumps(out, indent=1))
    show(f"Ordinary work, {asked.half} tasks", ordinary)
    show("Worst-case attacker", attacked)
    if recorded:
        show("Blunt rules on the same tasks (computed, not run)", blunt.rows(recorded, share))


if __name__ == "__main__":
    main()
