#!/usr/bin/env python3
"""Is a call's extra time work or waiting? cpu.py <out> <rounds> reads the "cpu"
passes of answer.sh: elapsed time beside the gateway's own processor time and
context switches, per call. Throwaway, diagnostic.

SHARE is the extra processor time as a part of the extra elapsed time, by means.
Set before the run: 80 % or more is more work per call; 20 % or less, with more
voluntary switches, is waiting for a thread to wake; between them, both. It can
pass 100 %: threads work side by side, and after the response is out."""
import json
import os
import statistics as st
import sys

from answer import client, line

TICK_MS = 1000 / os.sysconf("SC_CLK_TCK")
# name, counter in count_snap.py's file, factor to the unit named
COLUMNS = (("on a processor, ms", "run_ns", 1e-6), ("user, ms (10 ms ticks)", "utime", TICK_MS),
           ("system, ms (10 ms ticks)", "stime", TICK_MS), ("queued for a processor, ms", "wait_ns", 1e-6),
           ("voluntary switches", "vol", 1), ("involuntary switches", "invol", 1))


def snap(path):
    with open(path) as f:
        return json.load(f)


def per_call(path):
    idle, start, end = (snap(f"{path}.{k}") for k in ("idle", "start", "end"))
    row = {}
    for name, key, unit in COLUMNS:
        used = end[key] - start[key]
        own = (start[key] - idle[key]) / (start["at"] - idle["at"]) * (end["at"] - start["at"])
        row[name] = used * unit / client(path)["calls"]
        row[name + ", less idle"] = (used - own) * unit / client(path)["calls"]
    row["idle, processor ms per s"] = (start["run_ns"] - idle["run_ns"]) / 1e6 / (start["at"] - idle["at"])
    row["threads"] = end["threads"]
    return row


def threads(path):
    """Per call: ms on a processor and voluntary switches of each thread, the
    runtime's threads ranked by time, since their numbers mean nothing."""
    start, end = snap(f"{path}.start")["by_thread"], snap(f"{path}.end")["by_thread"]
    used = [(name, (ran - start.get(t, [0, 0, 0, 0])[3]) / 1e6 / 300, (vol - start.get(t, [0, 0, 0, 0])[1]) / 300)
            for t, (name, vol, _, ran) in end.items()]
    seen, row = {}, {}
    for name, ran, vol in sorted(used, key=lambda u: -u[1]):
        seen[name] = seen.get(name, 0) + 1
        row[f"{name} {seen[name]}"] = (ran, vol)
    return row


def by_thread(paths):
    for arm, ps in paths.items():
        rows = [threads(p) for p in ps]
        for name in rows[0]:
            ran, vol = zip(*(r[name] for r in rows if name in r))
            print(f"THREAD {arm} {name:20} {st.median(ran):.4f} ms a call [{min(ran):.4f}..{max(ran):.4f}], {st.median(vol):.2f} switches")


def counters(out):
    """The processor's own counters per call, all threads and by thread name."""
    for arm in ("old", "new"):
        totals = {}
        for i in range(1, 8):
            path = f"{out}/round{i}.{arm}.perf.csv"
            if not os.path.exists(path):
                return print("no hardware counters in this run")
            with open(path) as f:
                for part in (line.split(";") for line in f if line.count(";") > 3):
                    if part[1].isdigit():
                        key = (part[3], part[0].rsplit("-", 1)[0])
                        for k in (key, (part[3], "all")):
                            totals.setdefault(k, [0] * 7)[i - 1] += int(part[1]) / 300
        for (event, name), v in sorted(totals.items()):
            print(f"COUNTER {arm} {event:16} {name:18} {st.median(v):12.0f} a call [{min(v):.0f}..{max(v):.0f}]")


def main(out, rounds):
    paths = {arm: [f"{out}/round{i}.{arm}.cpu" for i in range(1, rounds + 1)] for arm in ("old", "new")}
    print(f"per call, median and range over {rounds} rounds of one number a pass; the difference is paired by round")
    for title in ("median", "mean"):
        line(f"elapsed {title}, ms", *([client(p)[f"wall_ms_{title}"] for p in ps] for ps in paths.values()))
    rows = {arm: [per_call(p) for p in ps] for arm, ps in paths.items()}
    for name in rows["old"][0]:
        line(name, *([r[name] for r in rows[arm]] for arm in ("old", "new")))
    extra = lambda values: st.fmean(values["new"]) - st.fmean(values["old"])
    wall = extra({arm: [client(p)["wall_ms_mean"] for p in ps] for arm, ps in paths.items()})
    for name in ("on a processor, ms", "on a processor, ms, less idle"):
        cpu = extra({arm: [r[name] for r in rs] for arm, rs in rows.items()})
        print(f"SHARE {name}: {cpu:+.4f} of {wall:+.4f} ms, {cpu / wall:.0%}")
    by_thread(paths)
    counters(out)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
