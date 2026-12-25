#!/usr/bin/env python3
"""A v3.5.0, X the tip, Y the tip with the one line, from oneline.sh:
oneline.py <out> <reps> <traces> <loads>. Paired differences per round with a
95 % interval of their mean (normal approximation). Throwaway, diagnostic."""
import json
import pathlib
import re
import statistics
import sys


def wakes_after(lines, t0, t1):
    """Thread wake-ups per answer between an answer's writev and the next request."""
    after, answers, seen = 0, 0, False
    for line in lines:
        m = re.match(r"^\d+\s+(\d+\.\d+) (.*)$", line)
        if not m or not t0 <= float(m[1]) <= t1:
            continue
        text = m[2]
        if "POST /mcp" in text:
            seen = False
        elif text.startswith("writev("):
            seen, answers = True, answers + 1
        elif seen and ("FUTEX_WAKE" in text or text.startswith("write(") and r'"\1\0\0\0\0\0\0\0"' in text):
            after += 1
    return after / answers


assert wakes_after(["1 1.0 recvfrom(3, \"POST /mcp", "1 1.1 futex(0x1, FUTEX_WAKE_PRIVATE, 1) = 1",
                    "1 1.2 writev(3, x) = 1", r'1 1.3 write(4, "\1\0\0\0\0\0\0\0", 8) = 8',
                    "1 1.4 futex(0x1, FUTEX_WAIT_PRIVATE, 1"], 1, 2) == 1


def show(v):
    return f"{statistics.median(v):.3f} [{min(v):.3f}..{max(v):.3f}]"


def gap(p, q):
    d = [b - a for a, b in zip(p, q)]
    half = 1.96 * statistics.stdev(d) / len(d) ** 0.5
    return f"{statistics.mean(d):+.4f} (95% {statistics.mean(d) - half:+.4f}..{statistics.mean(d) + half:+.4f})"


if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1])
    reps, traces, loads = map(int, sys.argv[2:5])
    read = lambda name: json.loads((out / name).read_text())
    rows = {}
    for arm in "AXY":
        r = rows[arm] = {"wall_p50_ms": [], "wall_mean_ms": [], "voluntary": [], "wakes_after_answer": []}
        for i in range(1, reps + 1):
            c, s0, s1 = (read(f"{arm}.plain{i}.{k}.json") for k in ("client", "snap0", "snap1"))
            r["wall_p50_ms"].append(c["wall_ms_median"])
            r["wall_mean_ms"].append(c["wall_ms_mean"])
            r["voluntary"].append((s1["vol"] - s0["vol"]) / c["calls"])
        for i in range(1, traces + 1):
            t0, t1 = (float((out / f"{arm}.trace{i}.t{k}").read_text()) for k in (0, 1))
            with open(out / f"{arm}.trace{i}.strace.log", errors="replace") as f:
                r["wakes_after_answer"].append(wakes_after(f, t0, t1))
        if loads:
            m = [read(f"{arm}.load{i}.summary.json")["metrics"] for i in range(1, loads + 1)]
            r["load_call_p50_ms"] = [x["mcp_tools_call_latency"]["med"] for x in m]
            r["load_call_p95_ms"] = [x["mcp_tools_call_latency"]["p(95)"] for x in m]
    (out / "oneline.json").write_text(json.dumps(rows, indent=1))
    for key in rows["A"]:
        a, x, y = (rows[arm][key] for arm in "AXY")
        print(f"{key:18} A {show(a)}  X {show(x)}  Y {show(y)}")
        print(f"{'':18} tip minus v3.5.0 {gap(a, x)}   one line minus tip {gap(x, y)}")
