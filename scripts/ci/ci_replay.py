#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Replays past CI runs: where the time went, and what the packed lane (packed_lane.py) would have done instead.

    ci_replay.py fetch DIR --since 2026-12-16      save ci.yml's pull request runs and their jobs (`gh api`, read only)
    ci_replay.py times DIR                         waiting and running, for lane and train runs
    ci_replay.py catches DIR                       of the red lane runs, how many the packed lane would have shown red
    ci_replay.py queue DIR [--machines 21,28,40]   waits today and with the packed lane, from a queue model
    ci_replay.py aftermath DIR [--full 162 --lane 31]
                                                   with the full run after the merge: what would have been undone, and
                                                   how long the branch would have been red (minutes per run given)

What it can and cannot say. `catches` goes by job: the packed lane runs the same steps, so a job that was red is red
there, and a run whose red jobs are all left to the full run after the merge is one the lane would have shown green. `queue` is a
model: one line for the machines, first come first served, a fixed number of them. Compare its "today" row with the
observed one before reading the others. `aftermath` counts pull requests, not runs, and is an estimate: it takes a pull
request as merged at its first run whose packed checks hold nothing red. Many runs were cancelled by a newer commit
before every packed check had finished, so it gives a sure count and an upper one. It cannot see two pull requests
that fail only together. It sees ci.yml's pull request runs only; other work on the same machines is
inside the machine count.
"""
from __future__ import annotations

import argparse
import collections
import heapq
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import packed_lane  # noqa: E402

POOL = "ubuntu-24.04"
MERGED = "merged.txt"  # beside the runs: one `<merged at> <head branch>` line per merged pull request
# On a pull request only, so never part of the run after the merge.
PULL_ONLY = {"OS-sensitive diff carries the os-int label"}
# Not lane pull requests: they route to other jobs, or are red on purpose.
OTHER = ("throwaway/", "red/", "proof/", "probe/", "wip/")
# Jobs that only fold the results of others, by the name on the run page.
FOLDS = {str(packed_lane.jobs()[j].get("name", j)) for j, why in packed_lane.LEFT.items() if why == packed_lane._FOLD}


def at(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))] if ordered else float("nan")


def gh(path: str) -> dict:
    out = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def fetch(folder: Path, repo: str, since: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    runs, page = [], 1
    while True:
        got = gh(f"repos/{repo}/actions/workflows/ci.yml/runs?event=pull_request&per_page=100&page={page}")["workflow_runs"]
        runs += [{k: r[k] for k in ("id", "head_branch", "created_at", "conclusion", "run_attempt", "status")} for r in got]
        if not got or got[-1]["created_at"] < since:
            break
        page += 1
    for run in runs:
        path = folder / f"{run['id']}.json"
        if run["status"] != "completed" or run["created_at"] < since or path.exists():
            continue
        jobs, page = [], 1
        while True:
            got = gh(f"repos/{repo}/actions/runs/{run['id']}/jobs?filter=all&per_page=100&page={page}")["jobs"]
            keep = ("name", "conclusion", "created_at", "started_at", "completed_at", "labels", "runner_id", "run_attempt")
            jobs += [{k: j.get(k) for k in keep} for j in got]
            if len(got) < 100:
                break
            page += 1
        path.write_text(json.dumps({**run, "jobs": jobs}), encoding="utf-8")


def fetch_merged(folder: Path, repo: str, since: str, base: str) -> None:
    rows, page = [], 1
    while True:
        got = gh(f"repos/{repo}/pulls?state=closed&base={base}&sort=updated&direction=desc&per_page=100&page={page}")
        rows += [f"{p['merged_at']} {p['head']['ref']}\n" for p in got if (p["merged_at"] or "") >= since]
        if not got or got[-1]["updated_at"] < since:
            break
        page += 1
    (folder / MERGED).write_text("".join(sorted(rows)), encoding="utf-8")


def load(folder: Path) -> list[dict]:
    return [r for p in sorted(folder.glob("*.json")) if (r := json.loads(p.read_text(encoding="utf-8")))["jobs"]]


def kind(run: dict) -> str:
    branch = run["head_branch"]
    return "train" if branch.startswith("train/") else "other" if branch.startswith(OTHER) else "lane"


def tasks(run: dict) -> list[dict]:
    """The run's jobs that had a machine, each with the job it waited for (`after`), if any."""
    start = at(run["created_at"])
    out = [{"name": j["name"], "pool": j["labels"][0], "made": at(j["created_at"]), "start": at(j["started_at"]),
            "end": at(j["completed_at"]), "after": None, "kind": kind(run)}
           for j in run["jobs"] if j["runner_id"] and j["started_at"] and j["completed_at"] and j["labels"]]
    for t in out:
        if t["made"] - start < 60:
            continue
        before = [o for o in out if o is not t and o["end"] <= t["made"] + 15]
        last = max(before, key=lambda o: o["end"], default=None)
        if last and t["made"] - last["end"] < 180:
            t["after"] = last
    return out


def path_wait(last: dict, made: str = "made", start: str = "start") -> float:
    """Minutes spent waiting for a machine along the chain that ends with `last`."""
    total, t = 0.0, last
    while t is not None:
        total += t[start] - t[made]
        t = t["after"]
    return total / 60


def passed(run: dict) -> bool:
    return run["conclusion"] == "success" and run["run_attempt"] == 1


def times(runs: list[dict]) -> None:
    waits = collections.defaultdict(list)
    for name in ("lane", "train"):
        wall, wait, machine, count = [], [], [], []
        for run in runs:
            t = tasks(run)
            if kind(run) != name or not passed(run) or len(t) < 30:
                continue
            last = max(t, key=lambda x: x["end"])
            wall.append((last["end"] - at(run["created_at"])) / 60)
            wait.append(path_wait(last))
            machine.append(sum(x["end"] - x["start"] for x in t) / 60)
            count.append(len(t))
        print(f"{name}: {len(wall)} passing runs, median {pct(count, .5)} machine-jobs, {pct(machine, .5):.0f} machine-minutes; "
              f"start to green {pct(wall, .5):.0f} min (p90 {pct(wall, .9):.0f}), of it waiting {pct(wait, .5):.0f} (p90 {pct(wait, .9):.0f})")
    for run in runs:
        for t in tasks(run):
            waits[t["pool"]].append((t["start"] - t["made"]) / 60)
    for pool, w in sorted(waits.items(), key=lambda x: -len(x[1])):
        print(f"  {pool}: {len(w)} jobs waited, median {pct(w, .5):.0f} min, p90 {pct(w, .9):.0f}")


def shown_names() -> dict[str, tuple[str, ...]]:
    """pack -> how its jobs' names start on a run page."""
    jobs = packed_lane.jobs()
    out = {}
    for pack, names in packed_lane.PACKS.items():
        shown = []
        for name in names:
            job, _, value = name.partition(":")
            if job == "lib-part":
                shown += ["Linux shard lib-", "Linux lib test binary (part"]
            else:
                shown.append(str(jobs[job].get("name", job)).split("${{")[0] + value)
        out[pack] = tuple(shown)
    return out


def red_jobs(run: dict) -> set[str]:
    """Jobs that failed and passed on no other attempt; jobs that only fold others' results are left out."""
    seen = collections.defaultdict(set)
    for j in run["jobs"]:
        seen[j["name"]].add(j["conclusion"])
    return {n for n, c in seen.items() if c & {"failure", "timed_out"} and "success" not in c and n not in FOLDS}


def catches(runs: list[dict]) -> None:
    packs = shown_names()
    inside = tuple(n for names in packs.values() for n in names)
    lane = [(run, red) for run in runs if kind(run) == "lane" and (red := red_jobs(run))]
    missed = [(run, red) for run, red in lane if not any(n.startswith(inside) for n in red)]
    print(f"red lane runs: {len(lane)}; the packed lane shows red: {len(lane) - len(missed)}; left for the full run after the merge: {len(missed)}")
    for pack, names in packs.items():
        hit = [red for _, red in lane if any(n.startswith(names) for n in red)]
        alone = sum(all(n.startswith(names) for n in red) for red in hit)
        print(f"  {pack}: red in {len(hit)}, the only red one in {alone}")
    why = collections.Counter(n.split(" (")[0].split(" / ")[0] for _, red in missed for n in red)
    print("  left for after the merge:", ", ".join(f"{n} {c}" for n, c in why.most_common(8)))


def pack_minutes(runs: list[dict]) -> dict[str, float]:
    """What a pack runs: the medians of its jobs in passing runs. The set-up they would now share is not taken off."""
    minutes = collections.defaultdict(list)
    for run in runs:
        if kind(run) == "lane" and passed(run):
            for t in tasks(run):
                minutes[t["name"]].append((t["end"] - t["start"]) / 60)
    median = {n: pct(v, .5) for n, v in minutes.items()}
    find = lambda start: max((m for n, m in median.items() if n.startswith(start)), default=0.0)  # noqa: E731
    out = {}
    for pack, names in shown_names().items():
        if pack.startswith("lib-"):  # its own build, a fifth of both run legs, and a gateway where its rows need one
            legs = find("Linux shard lib-a") + find("Linux shard lib-b")
            extra = find("Linux gateway binary") if int(pack[4:]) in packed_lane.sandbox_parts() else 0
            out[pack] = find(f"Linux lib test binary (part {pack[4:]}") + legs / 5 + extra
        else:
            out[pack] = sum(find(n) for n in names)
    return out


def simulate(work: list[dict], machines: int) -> None:
    """First come, first served on POOL; every other pool keeps the wait it had. Fills `q_made`, `q_start`, `q_end`."""
    order = {id(t): n for n, t in enumerate(work)}
    then = collections.defaultdict(list)
    events: list[tuple] = []
    for t in work:
        if t["after"] is not None and id(t["after"]) in order:
            then[id(t["after"])].append(t)
        else:
            heapq.heappush(events, (t["made"], 0, order[id(t)], t))
    line: list[tuple] = []
    free = machines
    while events:
        now, done, _, t = heapq.heappop(events)
        if not done:
            t["q_made"] = now
            if t["pool"] == POOL:
                heapq.heappush(line, (now, order[id(t)], t))
            else:
                t["q_start"] = now + t["start"] - t["made"]
                heapq.heappush(events, (t["q_start"] + t["end"] - t["start"], 1, order[id(t)], t))
        else:
            t["q_end"] = now
            free += t["pool"] == POOL
            for u in then[id(t)]:
                heapq.heappush(events, (max(now, now + u["made"] - t["end"]), 0, order[id(u)], u))
        while free and line:
            _, _, u = heapq.heappop(line)
            free -= 1
            u["q_start"] = now
            heapq.heappush(events, (now + u["end"] - u["start"], 1, order[id(u)], u))


def queue(runs: list[dict], machines: list[int]) -> None:
    minutes = pack_minutes(runs)
    print("minutes per pack:", ", ".join(f"{p} {m:.0f}" for p, m in minutes.items()), f"= {sum(minutes.values()):.0f}")
    today = {r["id"]: tasks(r) for r in runs}
    full = [r for r in runs if kind(r) == "lane" and len(r["jobs"]) > 30]
    normal = pct([sum(t["end"] - t["start"] for t in today[r["id"]]) for r in full if passed(r)], .5)

    def pack_tasks(run: dict) -> list[dict]:
        spent = sum(t["end"] - t["start"] for t in today[run["id"]])
        share = 1.0 if run["conclusion"] in ("success", "failure") else min(1.0, spent / normal)  # a superseded run stops early
        made = at(run["created_at"])
        return [{"name": p, "pool": POOL, "made": made, "start": made, "end": made + m * 60 * share, "after": None,
                 "kind": "lane"} for p, m in minutes.items()]

    packed = {r["id"]: pack_tasks(r) for r in full}
    cases = {
        "today": today,
        "packed lane beside the full run on every pull request": {i: t + packed.get(i, []) for i, t in today.items()},
        "packed lane in place of the full lane run": {i: packed.get(i, t) for i, t in today.items()},
    }
    judged = {name: [r for r in runs if kind(r) == name and passed(r) and len(r["jobs"]) > 30] for name in ("lane", "train")}
    for name, chosen in judged.items():
        seen = [(max(t["end"] for t in today[r["id"]]) - at(r["created_at"])) / 60 for r in chosen]
        print(f"observed {name}: {pct(seen, .5):.0f} min (p90 {pct(seen, .9):.0f}), n={len(seen)}")
    for k in machines:
        for case, table in cases.items():
            simulate([t for ts in table.values() for t in ts], k)
            for name, chosen in judged.items():
                total, wait = [], []
                for r in chosen:
                    mine = table[r["id"]]
                    if name == "lane" and "beside" in case:
                        mine = mine[len(today[r["id"]]):]
                    last = max(mine, key=lambda t: t["q_end"])
                    total.append((last["q_end"] - at(r["created_at"])) / 60)
                    wait.append(path_wait(last, "q_made", "q_start"))
                print(f"{k} machines, {case}, {name}: {pct(total, .5):.0f} min (p90 {pct(total, .9):.0f}), waiting {pct(wait, .5):.0f}")


def reached(runs: list[dict], merged: set[str]) -> tuple[list[dict], list[dict], int]:
    """Merged pull requests the packed lane would have let through red: (sure, only possible, all that were looked at).
    Sure: every packed check of that run had passed. Possible: none was red, but the run was cancelled first."""
    inside = tuple(n for names in shown_names().values() for n in names)
    branches = collections.defaultdict(list)
    for run in sorted(runs, key=lambda r: r["created_at"]):
        if kind(run) == "lane" and run["head_branch"] in merged and len(run["jobs"]) > 30:
            branches[run["head_branch"]].append(run)
    sure, possible = [], []
    for mine in branches.values():
        for run in mine:
            red = red_jobs(run) - PULL_ONLY
            packed = [j for j in run["jobs"] if j["name"].startswith(inside) and j["name"] not in PULL_ONLY]
            if any(n.startswith(inside) for n in red):
                continue  # the lane was red, so it was not merged at this commit
            done = bool(packed) and all(j["conclusion"] == "success" for j in packed)
            if red:
                (sure if done else possible).append(run)
            if red or done:
                break
    return sure, possible, len(branches)


def batches(merges: list[float], full: float) -> tuple[list[int], list[float]]:
    """One full run at a time, the newest push next: the size of each batch, and each merge's wait for its run."""
    sizes, waits, now, i = [], [], 0.0, 0
    while i < len(merges):
        now = max(now, merges[i])
        mine = [m for m in merges[i:] if m <= now]
        sizes.append(len(mine))
        waits += [now - m for m in mine]
        i += len(mine)
        now += full
    return sizes, waits


def aftermath(runs: list[dict], rows: list[list[str]], full: float, lane: float) -> None:
    sure, possible, seen = reached(runs, {name for _, name in rows})
    trains = [r for r in runs if kind(r) == "train" and len(r["jobs"]) > 30]
    print(f"merged pull requests: {seen}; let through by the packed lane and red after the merge: {len(sure)} for sure, "
          f"{len(sure) + len(possible)} at most")
    print(f"merge trains: {len(trains)}, red for sure {sum(bool(red_jobs(r) - PULL_ONLY) for r in trains)}")
    why = collections.Counter(n.split(" (")[0].split(" / ")[0] for r in sure + possible for n in red_jobs(r) - PULL_ONLY)
    print("  red there:", ", ".join(f"{n} {c}" for n, c in why.most_common(6)))
    merges = sorted(at(when) / 60 for when, _ in rows)
    sizes, waits = batches(merges, full)
    print(f"batches of one full run at a time ({full:.0f} min): {len(sizes)} for {len(merges)} merges, {sizes.count(1)} of one "
          f"change, median {pct(sizes, .5)}, p90 {pct(sizes, .9)}, largest {max(sizes)}")
    again = [max((at(j["completed_at"]) - at(j["created_at"])) / 60 for j in r["jobs"]
                 if j["name"] in red_jobs(r) and j["started_at"] and j["completed_at"]) for r in sure + possible]
    red = [w + full + pct(again, .5) + lane for w in waits]
    days = (merges[-1] - merges[0]) / 1440
    print(f"red from the merge to its undo: median {pct(red, .5) / 60:.1f} h, p90 {pct(red, .9) / 60:.1f} h (wait {pct(waits, .5):.0f} min, "
          f"full run {full:.0f}, rerun {pct(again, .5):.0f}, undo's packed lane {lane:.0f})")
    for name, count in (("sure", len(sure)), ("at most", len(sure) + len(possible))):
        print(f"  {name}: {count / days:.1f} a day over {days:.0f} days, so red about {100 * count * pct(red, .5) / 1440 / days:.0f}% of the time")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("fetch", "times", "catches", "queue", "aftermath"))
    ap.add_argument("folder", type=Path)
    ap.add_argument("--repo", default="MikkoParkkola/mcp-gateway")
    ap.add_argument("--since", default="")
    ap.add_argument("--machines", default="21")
    ap.add_argument("--base", default="docs/ranking-1-release-line")
    ap.add_argument("--full", type=float, default=162, help="start to green of a full run, minutes (`times`, train)")
    ap.add_argument("--lane", type=float, default=31, help="start to green of the packed lane, minutes (`queue`)")
    args = ap.parse_args(argv[1:])
    if args.command == "fetch":
        if not args.since:
            ap.error("fetch needs --since")
        fetch(args.folder, args.repo, args.since)
        fetch_merged(args.folder, args.repo, args.since, args.base)
        return 0
    runs = [r for r in load(args.folder) if r["created_at"] >= args.since]
    if args.command == "queue":
        queue(runs, [int(k) for k in args.machines.split(",")])
    elif args.command == "aftermath":
        rows = [line.split(" ", 1) for line in (args.folder / MERGED).read_text(encoding="utf-8").splitlines()]
        aftermath(runs, [r for r in rows if r[0] >= args.since], args.full, args.lane)
    else:
        {"times": times, "catches": catches}[args.command](runs)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
