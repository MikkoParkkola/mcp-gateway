#!/usr/bin/env python3
"""Per-call counts for each arm and the difference against the first arm:
count_diff.py <out> <calls> NAME=REF...  Instructions (callgrind, inclusive
and exclusive, top 25 functions by difference), system calls (strace -c),
context switches, CPU ticks, threads and wall time (plain pass). Writes
count_verdict.json and prints a text report. Throwaway, diagnostic."""
import json
import pathlib
import re
import sys

out, calls = pathlib.Path(sys.argv[1]), int(sys.argv[2])
names = [pair.split("=", 1)[0] for pair in sys.argv[3:]]
LINE = re.compile(r"^\s*([\d,]+)\s+(?:\(\s*[\d.]+%\)\s+)?(.+?)\s*$")
HASH = re.compile(r"::h[0-9a-f]{16}")


def functions(path):
    """{function: Ir} from a callgrind_annotate listing, plus the program total."""
    total, fns = None, {}
    for line in path.read_text(errors="replace").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        ir, text = int(m.group(1).replace(",", "")), m.group(2)
        if text.startswith("PROGRAM TOTALS"):
            total = ir
            continue
        text = re.sub(r"\s+\[[^\]]*\]$", "", text)       # object file
        text = re.sub(r"^[^:]*[^:]:(?!:)", "", text, count=1)   # source file
        key = HASH.sub("", text)
        fns[key] = fns.get(key, 0) + ir
    return total, fns


def syscalls(path):
    counts = {}
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[-1] == "total" or not parts[0][0].isdigit():
            continue
        counts[parts[-1]] = counts.get(parts[-1], 0) + int(parts[3])
    return counts


report = {"diagnostic": "grades nothing", "calls": calls, "arms": {}, "diff": {}}
data = {}
for name in names:
    arm = {"sha": (out / f"{name}.sha").read_text().strip()}
    total, incl = functions(out / f"{name}.incl.txt")
    _, excl = functions(out / f"{name}.excl.txt")
    sc = syscalls(out / f"{name}.strace.txt")
    s0 = json.loads((out / f"{name}.snap0.json").read_text())
    s1 = json.loads((out / f"{name}.snap1.json").read_text())
    plain = json.loads((out / f"{name}.plain.json").read_text())
    arm["instructions_per_call"] = total / calls if total else None
    arm["syscalls_per_call"] = sum(sc.values()) / calls
    arm["syscalls_by_name_per_call"] = {k: v / calls for k, v in sorted(sc.items(), key=lambda kv: -kv[1])}
    arm["ctx_switches_per_call"] = {"voluntary": (s1["vol"] - s0["vol"]) / calls,
                                    "involuntary": (s1["invol"] - s0["invol"]) / calls}
    arm["cpu_ticks_per_call"] = (s1["utime"] + s1["stime"] - s0["utime"] - s0["stime"]) / calls
    arm["threads"] = [s0["threads"], s1["threads"]]
    arm["wall_ms_median_plain"] = plain["wall_ms_median"]
    report["arms"][name] = arm
    data[name] = (incl, excl, sc)


def top(base, other, n=25):
    keys = set(base) | set(other)
    rows = [(k, (other.get(k, 0) - base.get(k, 0)) / calls) for k in keys]
    rows.sort(key=lambda r: -abs(r[1]))
    return [{"function": k, "delta_ir_per_call": d,
             "base": base.get(k, 0) / calls, "other": other.get(k, 0) / calls} for k, d in rows[:n]]


pairs = [(names[i], names[j]) for j in range(len(names)) for i in range(j)]
for base, name in pairs:
    bi, be, bs = data[base]
    oi, oe, os_ = data[name]
    report["diff"][f"{name}-{base}"] = {
        "inclusive_top25": top(bi, oi), "exclusive_top25": top(be, oe),
        "syscalls": {k: (os_.get(k, 0) - bs.get(k, 0)) / calls for k in sorted(set(bs) | set(os_))
                     if os_.get(k, 0) != bs.get(k, 0)}}

(out / "count_verdict.json").write_text(json.dumps(report, indent=2))
for name, arm in report["arms"].items():
    print(f"{name}: Ir/call {arm['instructions_per_call']:,.0f}  syscalls/call {arm['syscalls_per_call']:.2f}  "
          f"ctxsw/call {arm['ctx_switches_per_call']}  ticks/call {arm['cpu_ticks_per_call']:.4f}  "
          f"threads {arm['threads']}  wall p50 {arm['wall_ms_median_plain']:.3f} ms")
for key, d in report["diff"].items():
    for kind in ("exclusive_top25", "inclusive_top25"):
        print(f"\n{key} {kind} (Ir per call)")
        for r in d[kind]:
            print(f"  {r['delta_ir_per_call']:+12,.0f}  {r['function'][:150]}")
    print(f"\n{key} syscalls per call: {d['syscalls']}")
