# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""What a job costs, worked out from what the model was sent and what it sent.

An agent behind a shell carries a large prompt of its own, so its token total
says little about the job. This prices the job as an ordinary client would
meet it, on assumptions that are the same for every arm:

- each job is a conversation of its own: HOST tokens of system prompt, the
  arm's tool definitions, the job, then the turns that were really taken;
- a turn is a group of calls sent together, seen in the log as calls that
  follow each other faster than a model answers;
- the model writes its calls and `THINK` tokens a turn beside them;
- text is counted at `BYTES` bytes a token;
- the prompt prefix is cached: written at the cache-write price once, read at
  the cache-read price on later turns.

Where the agent's token counts were kept as `usage.json`, the turns, the
thinking and the size of what was read are the provider's counts, less the
agent's fixed prompt and the shell text around each call; only HOST and the
tool definitions stay assumed. `model_runner.py` runs carry the provider's
counts for the whole job, and those are used as they are.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import statistics
from collections import defaultdict
from pathlib import Path


HOST, THINK, BYTES, SAME_TURN = 3000, 80, 3.6, 0.8

#: Dollars per million tokens: input, cache write, cache read, output.
#: https://platform.claude.com/docs/en/about-claude/pricing.md, 2026-12-25.
PRICES = {
    "haiku-5.5": (0.10, 0.125, 0.01, 0.50),
    "haiku-4.5": (1.00, 1.25, 0.10, 5.00),
    "sonnet-5.6": (2.00, 2.50, 0.10, 10.00),
}


def tokens(value) -> int:
    text = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return round(len(text.encode()) / BYTES)


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def turns(calls: list[dict]) -> list[list[dict]]:
    out: list[list[dict]] = []
    last = 0.0
    for call in sorted(calls, key=lambda c: c["began"]):
        # A script says which calls it sent together.
        together = out and call["turn"] == out[-1][-1]["turn"] if "turn" in call else call["began"] - last < SAME_TURN
        if out and together:
            out[-1].append(call)
        else:
            out.append([call])
        last = max(last, call["at"])
    return out


def price(defs: int, text: str, taken: list[list[dict]], answer: str, model: str) -> dict:
    _, write, read, output = PRICES[model]
    prefix, fresh = 0, HOST + defs + tokens(text)
    dollars = sent = written = 0.0
    for turn in [*taken, None]:
        said = THINK + (tokens(answer) if turn is None else sum(tokens(c["arguments"]) + tokens(c["tool"]) for c in turn))
        dollars += (prefix * read + fresh * write + said * output) / 1e6
        sent += prefix + fresh
        written += said
        prefix += fresh
        fresh = said + (sum(tokens(c["seen"]) for c in turn) if turn else 0)
    return {"usd": dollars, "input": int(sent), "output": int(written), "turns": len(taken) + 1}


def seconds(stamp: str) -> float:
    return dt.datetime.fromisoformat(stamp).timestamp()


def own_command(line: str) -> str:
    """The agent's command inside the line its host's shell was started with."""
    found = re.search(r"eval '(.*)' && pwd -P", line, re.S)
    return found.group(1).replace("""'"'"'""", "'") if found else line


def measured(run: Path) -> dict:
    """Job number to its turns as (context, new output) token counts, from the
    provider's counts that were kept for an agent as `usage.json`. The message
    that opens a job is not a turn of it: a client is handed its job. `setup`
    is the agent's prompt before the first."""
    path = run / "usage.json"
    if not path.exists():
        return {}
    usage = json.loads(path.read_text())
    ends, opened = [], {}
    for row in rows(run / "jobs.jsonl"):
        if row["event"] == "start":
            opened[row["job"]] = row["at"]
        else:
            ends.append((row["job"], opened[row["job"]], row["at"]))

    def job_at(moment: float) -> int:
        return next((job for job, began, ended in ends if began <= moment <= ended), 0)

    calls = [(c["began"], own_command(c.get("command", "")), c) for c in rows(run / "calls.jsonl")]
    context = lambda m: m["input_tokens"] + m["cache_creation_input_tokens"] + m["cache_read_input_tokens"]
    said = usage["per_message"]
    out: dict = {"model": said[0]["model"], "setup": context(said[0]), "messages": len(said), "jobs": {}, "denied": defaultdict(int)}
    out["total"] = sum(context(m) + m["output_tokens"] for m in said)
    out["rule_breaks"] = defaultdict(int)
    for _, command, call in calls:
        out["rule_breaks"][call["job"]] += broke_rules(command)
    for refusal in usage.get("refused") or []:
        # A refusal is kept without its time. Its job is the one that made
        # other calls to the same tool; job 0 is "not known".
        tool = re.search(r"/t call (\S+)", refusal["command"])
        made = {c["job"] for _, _, c in calls if tool and c["tool"] == tool.group(1)}
        out["denied"][made.pop() if len(made) == 1 else 0] += 1
    wrapped = 0
    for one, after in zip(said, [*said[1:], None]):
        began, until = seconds(one["time"]), seconds(after["time"]) if after else float("inf")
        # The shell text around a call is the harness's, not the job's.
        sent = [(command, call) for at, command, call in calls if began <= at < until]
        around = sum(max(tokens(command) - tokens(call["arguments"]), 0) for command, call in sent)
        # A conversation only grows, so a message that read more than the next
        # one did has the counts of several requests added up.
        requests = -(-context(one) // context(after)) if after else 1
        if job := job_at(began):
            turn = (context(one) // requests - wrapped, max((one["output_tokens"] - around) // requests, 1))
            out["jobs"].setdefault(job, []).extend([turn] * requests)
        wrapped += around
    return out


def price_measured(defs: int, text: str, turns_: list[tuple[int, int]], model: str) -> dict:
    _, write, read, output = PRICES[model]
    head = HOST + defs + tokens(text)
    start, prefix = turns_[0][0], 0
    dollars = sent = 0.0
    for context, said in turns_:
        whole = head + max(context - start, 0)
        dollars += (prefix * read + max(whole - prefix, 0) * write + said * output) / 1e6
        sent += whole
        prefix = whole
    return {"usd": dollars, "input": int(sent), "output": sum(o for _, o in turns_), "turns": len(turns_)}


def broke_rules(command: str) -> bool:
    """A shell command of the agent's that did more than one tool call, or
    worked on an answer in the shell instead of reading it."""
    if not re.search(r"/t (?:call|program)", command):
        return False
    command = re.sub(r"<<\s*'?EOF'?.*?\nEOF", "", command, flags=re.S)
    return bool(re.search(r"\bfor \w+ in |\bwhile |[|]", command)) or len(re.findall(r"/t (?:call|program)", command)) > 1


def judge(run: Path, model: str) -> list[dict]:
    import jobs

    plan = json.loads((run / "run.json").read_text())
    log, all_calls = rows(run / "jobs.jsonl"), rows(run / "calls.jsonl")
    defs = tokens([{k: t[k] for k in ("name", "description", "inputSchema")} for t in plan["tools"]])
    provider = run / "metered.json"
    metered = {r["job"]: r for r in json.loads(provider.read_text())} if provider.exists() else {}
    seen = measured(run)
    if seen:
        # `claude-haiku-5-5` is priced as `haiku-5.5`.
        family_, *version = seen["model"].removeprefix("claude-").split("-")
        model = f"{family_}-{'.'.join(version[:2])}"
    out = []
    for n, (family, seed) in enumerate(plan["jobs"], 1):
        # A job done over by a second model ends with the last one's verdict.
        end = next((r for r in reversed(log) if r["job"] == n and r["event"] == "done"), None)
        calls = [c for c in all_calls if c["job"] == n]
        job = jobs.make(family, seed)
        taken = turns(calls)
        row = price(defs, job.text, taken, end["answer"] if end else "", model)
        if n in seen.get("jobs", {}):
            row = price_measured(defs, job.text, seen["jobs"][n], model)
        if n in metered:
            row = {k: metered[n][k] for k in ("usd", "input", "output", "turns")}
        out.append(
            {
                "arm": plan["arm"], "model": f"no model, script at {model} prices" if plan.get("scripted") else model, "run": run.name, "family": family, "seed": seed, **row,
                "ok": bool(end and end["ok"]), "blocked": bool(seen and seen["denied"][n] and not (end and end["ok"])), "unwanted": end.get("unwanted", 0) if end else None,
                "calls": len(calls), "failed_calls": sum(c["failed"] for c in calls),
                "seen_bytes": sum(len(c["seen"].encode()) for c in calls), "rule_breaks": seen["rule_breaks"][n] if seen else 0,
            }
        )
    return out


def summary(found: list[dict]) -> list[dict]:
    """One row an arm and model. Cost per finished job counts the failed ones."""
    groups = defaultdict(list)
    for row in found:
        groups[row["arm"], row["model"]].append(row)
    return [
        {
            "arm": arm, "model": model, "jobs": len(g), "ok": sum(r["ok"] for r in g),
            "usd_per_job": statistics.mean(r["usd"] for r in g),
            "usd_per_finished_job": sum(r["usd"] for r in g) / max(sum(r["ok"] for r in g), 1),
            "input_tokens": round(statistics.mean(r["input"] for r in g)),
            "output_tokens": round(statistics.mean(r["output"] for r in g)),
            "turns": round(statistics.mean(r["turns"] for r in g), 1),
            "unwanted_changes": sum(r["unwanted"] or 0 for r in g), "rule_breaks": sum(r["rule_breaks"] for r in g),
        }
        for (arm, model), g in groups.items()
    ]


def left_out(runs: list[tuple[Path, str]]) -> list[tuple[Path, str]]:
    """The runs to judge; one that something other than its model ended is
    named and left out."""
    kept = []
    for run, model in runs:
        plan = json.loads((run / "run.json").read_text())
        if plan.get("stopped"):
            done = sum(r["event"] == "done" for r in rows(run / "jobs.jsonl"))
            print(f"{run.name}: left out, {done} of {len(plan['jobs'])} jobs handed in: {plan['stopped']}")
        else:
            kept.append((run, model))
    return kept


def report(runs: list[tuple[Path, str]]) -> list[dict]:
    runs = left_out(runs)
    found = [row for run, model in runs for row in judge(run, model)]
    for row in found:
        if row["blocked"]:
            print(f"{row['run']} {row['family']}: blocked by the harness, counted neither right nor wrong")
    found = [row for row in found if not row["blocked"]]
    if not found:
        return found
    print("| Arm | Model | Finished | Turns | Input tokens | Output tokens | $ per job | $ per finished job | Unwanted changes |")
    print("|---|---|---|---|---|---|---|---|---|")
    for s in summary(found):
        print(f"| {s['arm']} | {s['model']} | {s['ok']} of {s['jobs']} | {s['turns']} | {s['input_tokens']:,} | {s['output_tokens']:,} | {s['usd_per_job']:.5f} | {s['usd_per_finished_job']:.5f} | {s['unwanted_changes']} |")
    print("\n| Family | " + " | ".join(sorted({f"{r['arm']} {r['model']}" for r in found})) + " |")
    arms = sorted({f"{r['arm']} {r['model']}" for r in found})
    print("|---|" + "---|" * len(arms))
    for family in dict.fromkeys(r["family"] for r in found):
        cells = []
        for arm in arms:
            g = [r for r in found if r["family"] == family and f"{r['arm']} {r['model']}" == arm]
            cells.append(f"{sum(r['ok'] for r in g)}/{len(g)}, ${statistics.mean(r['usd'] for r in g):.5f}" if g else "")
        print(f"| {family} | " + " | ".join(cells) + " |")
    for run, _ in runs:
        if seen := measured(run):
            print(f"\n{run.name}: {seen['total']:,} tokens through the agent, of which its fixed set-up text {seen['setup'] * seen['messages'] / max(seen['total'], 1):.0%} ({seen['setup']:,} a turn)", end="")
            if seen["denied"][0]:
                print(f"; {seen['denied'][0]} refused calls whose job is not known", end="")
    print()
    broken = [f"{r['run']} {r['family']}" for r in found if r["rule_breaks"]]
    if broken:
        print("\nJobs where a shell command did more than one tool call:", ", ".join(broken))
    return found
