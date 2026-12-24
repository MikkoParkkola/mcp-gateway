#!/usr/bin/env python3
"""Hand-overs per tools/call, arm A (v3.5.0) against arm X, every pass shown:
handover.py <out> <calls> <reps> <traces>. Writes handover.json and prints
median [lowest..highest] per arm and X/A. Throwaway, diagnostic."""
import collections
import json
import pathlib
import re
import statistics
import sys

SYSCALL = re.compile(r"^(\d+)\s+(\d+\.\d+) ([a-z_0-9]+)\(")


def syscalls(lines, t0, t1):
    """{syscall: count} between two clock marks; a resumed line is not a second call."""
    n = collections.Counter()
    for line in lines:
        m = SYSCALL.match(line)
        if m and t0 <= float(m.group(2)) <= t1:
            n[m.group(3)] += 1
    return n


assert syscalls(["7 1.5 futex(0x1, FUTEX_WAIT <unfinished ...>", "7 1.6 <... futex resumed>) = 0",
                 "7 9.0 futex(0x1)", "8 1.7 read(3, \"\", 1) = 0"], 1, 2) == {"futex": 1, "read": 1}

if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1])
    calls, reps, traces = map(int, sys.argv[2:5])
    report = {}
    for arm in "AX":
        rows = collections.defaultdict(list)
        busiest = []
        for i in range(1, reps + 1):
            s = [json.loads((out / f"{arm}.plain{i}.snap{k}.json").read_text()) for k in range(3)]
            c = json.loads((out / f"{arm}.plain{i}.client.json").read_text())
            rows["wall_p50_ms"].append(c["wall_ms_median"])
            rows["wall_mean_ms"].append(c["wall_ms_mean"])
            rows["voluntary"].append((s[1]["vol"] - s[0]["vol"]) / calls)
            rows["involuntary"].append((s[1]["invol"] - s[0]["invol"]) / calls)
            rows["idle_voluntary_per_s"].append((s[2]["vol"] - s[1]["vol"]) / 2)
            rows["cpu_ms"].append((s[1]["utime"] + s[1]["stime"] - s[0]["utime"] - s[0]["stime"]) * 10 / calls)
            rows["threads"].append(s[1]["threads"])
            per = [(v[1] - s[0]["by_thread"].get(t, [0, 0, 0])[1]) / calls for t, v in s[1]["by_thread"].items()]
            rows["threads_active"].append(sum(p > 0.05 for p in per))
            busiest.append([round(p, 2) for p in sorted(per, reverse=True)[:6]])
        for i in range(1, traces + 1):
            t0, t1 = (float((out / f"{arm}.trace{i}.t{k}").read_text()) for k in range(2))
            with open(out / f"{arm}.trace{i}.strace.log", errors="replace") as f:
                n = syscalls(f, t0, t1)
            rows["syscalls"].append(sum(n.values()) / calls)
            for name in ("futex", "epoll_pwait", "write", "writev", "read", "recvfrom", "sched_yield"):
                rows["sys_" + name].append(n[name] / calls)
        report[arm] = {"sha": (out / f"{arm}.sha").read_text().strip(), "rows": rows, "per_thread": busiest}
    (out / "handover.json").write_text(json.dumps(report, indent=1))

    def show(v):
        return f"{statistics.median(v):.3f} [{min(v):.3f}..{max(v):.3f}]"

    print(f"A {report['A']['sha'][:10]}  X {report['X']['sha'][:10]}  plain passes {reps}, traces {traces}")
    for key, a in report["A"]["rows"].items():
        x = report["X"]["rows"][key]
        base = statistics.median(a)
        ratio = f"{statistics.median(x) / base:.2f}" if base else "n/a"
        print(f"{key:22} A {show(a):28} X {show(x):28} X/A {ratio}")
    for arm in "AX":
        print(f"{arm} voluntary per call, busiest threads, each pass: {report[arm]['per_thread']}")
