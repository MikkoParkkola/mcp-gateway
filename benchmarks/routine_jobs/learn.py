#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Learn kits from finished runs, and keep only those that win on other jobs.

    learn.py KITS_DIR --from RUN... --check-jobs phone:31,phone:32,... --port P

From every job that ended right, each program that ran is a candidate:
1. a value in the program that the job's text also holds becomes an argument,
   and the text around those values becomes the kit's job pattern;
2. a candidate must do every other learned-from job its pattern fits;
3. an argument that never took two values there stays a fixed value, so a kit
   claims nothing it was not seen to do;
4. the best candidate for each kind of job then does the check jobs, which
   were not learned from. It is kept if it did at least two and failed none.

A changed wording, a changed percentage, a job asking for more: no pattern
fits, no kit runs, and the model does the job as before. No model is asked
here; learning costs only the runs it learns from.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import itertools
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import bench
import cost
import jobs
import world

SHAPES = (r"\d{4}-\d{2}-\d{2}", r"\d{4}-\d{2}", r"\d+")
WORDS = r"[^.,:;?!()]{1,80}?"
MIN_CHECKED = 2


@dataclass
class Param:
    name: str
    value: object  # as the program had it
    said: str  # as the text had it

    def shape(self) -> str:
        return next((s for s in SHAPES if re.fullmatch(s, self.said)), WORDS)


@dataclass
class Candidate:
    program: str
    params: list[Param]
    text: str
    family: str  # for the report only; grouping is by pattern
    patterns: list[str] = field(default_factory=list)
    did: list[tuple] = field(default_factory=list)
    calls: int = 0


def escape(text: str) -> str:
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", text)


def spans(text: str, said: str) -> list[tuple[int, int]]:
    found = re.finditer(rf"(?<![\w-]){re.escape(said)}(?![\w-])", text)
    return [m.span() for m in found]


def constants(program: str) -> list[ast.Constant]:
    """The program's literals. It is parsed inside a function, as `return` may
    stand at its top level."""
    body = "\n".join("  " + line for line in program.splitlines())
    try:
        tree = ast.parse(f"def program():\n{body}\n")
    except (SyntaxError, ValueError):
        return []
    inside = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in ast.walk(n)}
    # The name of a field is the tool's, whatever words the text uses. Where a
    # function has its own `args`, the kit's arguments are out of reach.
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.Lambda)) and "args" in {a.arg for a in ast.walk(node.args) if isinstance(a, ast.arg)}:
            inside |= {id(v) for v in ast.walk(node)}
        elif isinstance(node, ast.Subscript):
            inside.add(id(node.slice))
        elif isinstance(node, ast.Dict):
            inside |= {id(key) for key in node.keys}
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
            inside.add(id(node.args[0]))
    return [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and id(n) not in inside]


def lift(program: str, text: str, family: str) -> Candidate | None:
    """Make the literals that the text gave into arguments."""
    lines = program.splitlines()
    params: dict[tuple, Param] = {}
    edits = []
    for node in constants(program):
        value = node.value
        if isinstance(value, bool) or not isinstance(value, (str, int)) or value == "":
            continue
        if node.lineno != node.end_lineno or not spans(text, str(value)):
            continue
        if isinstance(value, int) and len(spans(text, str(value))) > 1:
            continue  # said twice, it may mean two things: it stays as it is
        # The body was moved right by two and down by one.
        source = lines[node.lineno - 2].encode()[node.col_offset - 2 : node.end_col_offset - 2].decode()
        try:
            if ast.literal_eval(source) != value:
                continue
        except (SyntaxError, ValueError):
            continue
        key = (type(value), value)
        param = params.setdefault(key, Param(f"p{len(params) + 1}", value, str(value)))
        edits.append((node.lineno - 2, node.col_offset - 2, node.end_col_offset - 2, param.name))
    for line, start, end, name in sorted(edits, reverse=True):
        raw = lines[line].encode()
        lines[line] = (raw[:start] + f'args["{name}"]'.encode() + raw[end:]).decode()
    lifted = Candidate("\n".join(lines) + "\n", list(params.values()), text, family)
    lifted.patterns = [pattern(text, lifted.params)]
    return lifted if re.fullmatch(lifted.patterns[0], text) else None


def pattern(text: str, params: list[Param]) -> str:
    """The text with each argument as a named group, where it first stands."""
    places, taken = [], []
    for param in sorted(params, key=lambda p: -len(p.said)):
        for start, end in spans(text, param.said):
            if all(end <= s or start >= e for s, e in taken):
                taken.append((start, end))
                places.append((start, end, param))
                break
    out, at = "", 0
    for start, end, param in sorted(places, key=lambda p: p[0]):
        out += escape(text[at:start]) + f"(?P<{param.name}>{param.shape()})"
        at = end
    return out + escape(text[at:])


def arguments(patterns: list[str], params: list[Param], text: str) -> dict | None:
    """What the text gives the kit, as the gateway reads it."""
    for one in patterns:
        found = re.fullmatch(one, text, flags=re.I)
        if found:
            kinds = {p.name: type(p.value) for p in params}
            return {k: kinds[k](v) for k, v in found.groupdict().items()}
    return None


class Bench:
    """A gateway to try programs on, one fresh set of records a try."""

    def __init__(self, root: Path, plan_jobs: list, port: int):
        self.root, self.jobs, self.port, self.tried = root, plan_jobs, port, 0
        shutil.rmtree(root, ignore_errors=True)
        bench.prepare(root, "new", plan_jobs, port)

    def try_(self, n: int, program: str, args: dict) -> tuple[bool, int, str]:
        """Whether the program alone brings job `n` to its right end."""
        self.tried += 1
        base = f"http://127.0.0.1:{self.port}"
        bench.post(f"{base}/job", {"n": n})
        got = bench.post(f"{base}/call", {"tool": "gateway_execute", "arguments": {"program": program, "arguments": args}})[0]
        if got["failed"]:
            return False, 0, got["text"]
        out = json.loads(got["text"])
        answer = out["result"] if out["result"] is not None else out.get("printed", "")
        bench.post(f"{base}/done", {"n": n, "answer": str(answer)})
        last = cost.rows(self.root / "jobs.jsonl")[-1]
        return last["ok"], out["calls"], str(answer)


def finished(runs: list[Path]) -> list[dict]:
    """Each job of the runs with its text and the programs that ran in it."""
    out = []
    for run in runs:
        plan = json.loads((run / "run.json").read_text())
        ends = {r["job"]: r for r in cost.rows(run / "jobs.jsonl") if r["event"] == "done"}
        calls = cost.rows(run / "calls.jsonl")
        for n, (family, seed) in enumerate(plan["jobs"], 1):
            programs = [c["arguments"]["program"] for c in calls if c["job"] == n and not c["failed"] and "program" in c["arguments"]]
            out.append({"family": family, "seed": seed, "text": jobs.make(family, seed).text, "ok": ends.get(n, {}).get("ok", False), "programs": programs})
    return out


def join_wordings(best: Candidate, others: list[Candidate], trial, places: dict) -> None:
    """Give `best` the patterns of the same job in other words: the program is
    the same, so another candidate's arguments must be its own under some
    order of names. The order that does that candidate's job is the one."""
    for other in others:
        if other is best or arguments(best.patterns, best.params, other.text) is not None:
            continue
        # A value that only one wording says is fixed in the other's program.
        written = lambda kit: {(type(c.value), c.value) for c in constants(kit.program)}
        ours, theirs_ = {(type(p.value), p.value) for p in best.params}, {(type(p.value), p.value) for p in other.params}
        fixed = {p.name: p.value for p in best.params if (type(p.value), p.value) in written(other) - theirs_}
        free = [p for p in best.params if p.name not in fixed]
        said = [p for p in other.params if (type(p.value), p.value) not in written(best) - ours]
        if len(free) != len(said) or len(free) > 6:
            continue
        for order in itertools.permutations(free):
            pairs = list(zip(order, said))
            if any(mine.shape() != theirs.shape() or type(mine.value) is not type(theirs.value) for mine, theirs in pairs):
                continue
            renamed = [Param(mine.name, theirs.value, theirs.said) for mine, theirs in pairs]
            args = {**fixed, **{p.name: p.value for p in renamed}}
            ok, _, _ = trial(places[other.text], best.program, args)
            if ok:
                best.patterns.append(pattern(other.text, renamed))
                best.did.append((other.text, args))
                break


def freeze(kit: Candidate) -> None:
    """Fix the arguments that never took two values."""
    for param in list(kit.params):
        if len({str(args[param.name]) for _, args in kit.did}) >= 2:
            continue
        kit.program = kit.program.replace(f'args["{param.name}"]', repr(param.value))
        group = f"(?P<{param.name}>{param.shape()})"
        kit.patterns = [p.replace(group, escape(param.said)) for p in kit.patterns]
        kit.params.remove(param)
    # A wording that does not say every argument left cannot start the kit.
    kit.patterns = [p for p in kit.patterns if all(f"(?P<{param.name}>" in p for param in kit.params)]


def learn(runs: list[Path], check: list, port: int, scratch: Path, model: str) -> tuple[list[dict], dict]:
    past = finished(runs)
    plan_jobs = [[p["family"], p["seed"]] for p in past]
    rig = Bench(scratch, plan_jobs + check, port)
    kits, notes = [], []

    def dropped(run: dict, why: str) -> None:
        notes.append({"family": run["family"], "seed": run["seed"], "kept": False, "why": why})

    try:
        candidates = []
        places = {p["text"]: n for n, p in enumerate(past, 1)}
        for p in past:
            for program in p["programs"] if p["ok"] else []:
                made = lift(program, p["text"], p["family"])
                if not made:
                    dropped(p, "its values cannot be found again in the wording")
                    continue
                own = {x.name: x.value for x in made.params}
                ok, made.calls, _ = rig.try_(places[p["text"]], made.program, own)
                if not ok:
                    dropped(p, "does not do its own job again once its values are arguments")
                    continue
                made.did.append((p["text"], own))
                bad = False
                for q in past:
                    args = arguments(made.patterns, made.params, q["text"]) if q is not p else None
                    if args is not None:
                        ok, _, _ = rig.try_(places[q["text"]], made.program, args)
                        bad |= not ok
                        made.did.append((q["text"], args))
                if bad:
                    dropped(p, "takes another past job by its wording and does it wrong")
                else:
                    candidates.append(made)
        while candidates:
            best = max(candidates, key=lambda c: (len(c.did), -c.calls, -len(c.program)))
            join_wordings(best, candidates, rig.try_, places)
            family = best.family
            candidates = [c for c in candidates if arguments(best.patterns, best.params, c.text) is None and c.text not in {t for t, _ in best.did}]
            freeze(best)
            row = {"family": family, "learned_from": len(best.did), "checked": 0, "failed": 0}
            for n, (f, seed) in enumerate(check, len(plan_jobs) + 1):
                args = arguments(best.patterns, best.params, jobs.make(f, seed).text)
                if args is not None:
                    ok, _, said = rig.try_(n, best.program, args)
                    row["checked"] += 1
                    row["failed"] += not ok
                    if not ok:
                        row["why"] = said[:300]
            row["kept"] = row["checked"] >= MIN_CHECKED and not row["failed"]
            notes.append(row)
            if row["kept"]:
                kits.append(describe(best, row, rig))
        found = [r for run in runs for r in cost.judge(run, model)]
        spent = {"runs": len(found), "model": model, "usd": round(sum(r["usd"] for r in found), 5), "programs_tried": rig.tried}
    finally:
        bench.finish(scratch)
    return kits, {"considered": notes, "cost": spent}


def shape_of(server: str, name: str) -> str:
    """The gateway's own fingerprint of a tool's two schemas."""
    tool = next(t for t in world.definitions(server) if t["name"] == name)
    canonical = json.dumps([tool["inputSchema"], tool.get("outputSchema")], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def describe(kit: Candidate, row: dict, rig: Bench) -> dict:
    used = sorted(set(re.findall(r'["\'](\w+:\w+)["\']', kit.program)))
    kinds = {str: "string", int: "integer"}
    slots = {p.name: {"type": kinds[type(p.value)], "description": f"as in: {hint(kit, p)}"} for p in kit.params}
    return {
        "name": re.sub(r"[^a-z0-9]+", "-", kit.family.lower()).strip("-"),
        "description": re.sub(r"\(\?P<(\w+)>.*?\)(?=[^)]|$)", r"<\1>", unescape(kit.patterns[0])),
        "jobs": kit.patterns,
        "input_schema": {"type": "object", "properties": slots, "required": sorted(slots)},
        "tools": [{"tool": t, "shape": shape_of(*t.split(":"))} for t in used],
        "program": kit.program,
        "evidence": {k: row[k] for k in ("learned_from", "checked", "failed")},
    }


def hint(kit: Candidate, param: Param) -> str:
    return str(kit.did[0][1].get(param.name, param.value))


def unescape(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text)


def as_yaml(kit: dict) -> str:
    """JSON is YAML; the program is a block so that a person can read it."""
    out = [f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in kit.items() if k not in ("program", "jobs")]
    out += ["jobs:"] + [f"  - {json.dumps(p, ensure_ascii=False)}" for p in kit["jobs"]]
    return "\n".join([*out, "program: |2", *("  " + line for line in kit["program"].rstrip().splitlines())]) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kits", type=Path)
    parser.add_argument("--from", dest="runs", type=Path, nargs="+", required=True)
    parser.add_argument("--check-jobs", type=bench.parse_jobs, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--scratch", type=Path, default=Path("learn-scratch"))
    parser.add_argument("--model", default="haiku-5.5", help="the price of the runs learned from")
    a = parser.parse_args()
    kits, told = learn([r.resolve() for r in a.runs], a.check_jobs, a.port, a.scratch.resolve(), a.model)
    a.kits.mkdir(parents=True, exist_ok=True)
    for kit in kits:
        (a.kits / f"{kit['name']}.yaml").write_text(as_yaml(kit))
    (a.kits / "learned.json").write_text(json.dumps(told, indent=1) + "\n")
    print(json.dumps(told, indent=1))


if __name__ == "__main__":
    main()
