#!/usr/bin/env python3
"""One commit against the base under the workload's load: load.py <out> <reps>.
Each round gives one ratio X/A per figure. A figure is VOID when its ratios lie
further apart (highest minus lowest) than MAX_SPREAD, half of the 0.10 jump
looked for. Counters are per loop of one client (health, initialize,
tools/list, tools/call), as four requests share them. Throwaway, diagnostic."""
import json
import pathlib
import statistics
import sys

MAX_SPREAD = 0.05


def judge(a, x):
    """(median ratio, spread, usable) of the paired passes; None without a base."""
    if not all(a):
        return None
    r = [q / p for p, q in zip(a, x)]
    spread = max(r) - min(r)
    return statistics.median(r), spread, spread <= MAX_SPREAD


assert judge([1, 2], [1.1, 2.2])[2] and not judge([1, 1], [1.0, 1.1])[2] and judge([0, 1], [1, 1]) is None


def one_pass(out, label):
    m = json.loads((out / f"{label}.summary.json").read_text())["metrics"]
    s0, s1 = (json.loads((out / f"{label}.snap{k}.json").read_text()) for k in (0, 1))
    rate = lambda name: m[name].get("rate", m[name].get("value"))
    if rate("semantic_assertion_rate") < 1 or rate("http_error_rate") > 0:
        sys.exit(f"void: wrong or failed answers in {label}")
    secs = s1["at"] - s0["at"]
    loops = 50 / (m["iteration_duration"]["avg"] / 1000) * secs
    d = {k: s1[k] - s0[k] for k in ("vol", "invol", "utime", "stime", "run_ns", "wait_ns")}
    return {
        "call_p50_ms": m["mcp_tools_call_latency"]["med"], "call_p95_ms": m["mcp_tools_call_latency"]["p(95)"],
        "list_p50_ms": m["mcp_tools_list_latency"]["med"], "init_p50_ms": m["mcp_initialize_latency"]["med"],
        "health_p50_ms": m["health_latency"]["med"], "loops_per_s": loops / secs,
        "user_ms": d["utime"] * 10 / loops, "system_ms": d["stime"] * 10 / loops,
        "on_cpu_ms": d["run_ns"] / 1e6 / loops, "cpu_wait_ms": d["wait_ns"] / 1e6 / loops,
        "voluntary": d["vol"] / loops, "involuntary": d["invol"] / loops, "threads": s1["threads"],
    }


if __name__ == "__main__":
    out, reps = pathlib.Path(sys.argv[1]), int(sys.argv[2])
    rows = {arm: [one_pass(out, f"{arm}.load{i}") for i in range(1, reps + 1)] for arm in "AX"}
    shas = {arm: (out / f"{arm}.sha").read_text().strip() for arm in "AX"}
    (out / "load.json").write_text(json.dumps({"sha": shas, "rows": rows}, indent=1))
    print(f"A {shas['A'][:10]}  X {shas['X'][:10]}  passes {reps}, spread limit {MAX_SPREAD}")
    for key in rows["A"][0]:
        a, x = ([r[key] for r in rows[arm]] for arm in "AX")
        j = judge(a, x)
        show = lambda v: f"{statistics.median(v):.3f} [{min(v):.3f}..{max(v):.3f}]"
        verdict = "n/a" if j is None else f"{j[0]:.3f} spread {j[1]:.3f} {'ok' if j[2] else 'VOID'}"
        print(f"{key:14} A {show(a):28} X {show(x):28} X/A {verdict}")
