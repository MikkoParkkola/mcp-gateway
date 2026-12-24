#!/usr/bin/env python3
"""Score trial_configs.sh: each arm against `default`, paired by round. Diagnostic, grades nothing."""
import importlib.util
import json
import pathlib
import statistics
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ev", HERE.parent / "workload" / "eval_workload.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)

rows = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.strip()]
rounds = int(sys.argv[2])
by = {(r["arm"], r["label"].rsplit("-", 1)[1]): r for r in rows if not r["label"].endswith("-w")}
arms = sorted({r["arm"] for r in rows})
voids = [r for r in rows if "void" in r]
loads = [max(r["load1_start"], r["load1_end"]) for r in rows if "load1_start" in r]
report = {"diagnostic": "grades nothing", "rounds": rounds, "voided": voids,
          "load1_max": max(loads) if loads else None, "arms": {}}
for arm in arms:
    if arm == "default":
        continue
    for stat in ("p50", "p99"):
        pairs = [(by[(arm, str(n))][stat], by[("default", str(n))][stat]) for n in range(1, rounds + 1)
                 if stat in by.get((arm, str(n)), {}) and stat in by.get(("default", str(n)), {})]
        ratios = ev.paired_ratios([a for a, _ in pairs], [d for _, d in pairs])
        report["arms"].setdefault(arm, {})[stat] = {
            "n": len(ratios), "median": statistics.median(ratios) if ratios else None,
            "interval": ev.median_interval(ratios), "per_round": ratios}
for arm in arms:
    vals = [by[(arm, str(n))]["p50"] for n in range(1, rounds + 1) if "p50" in by.get((arm, str(n)), {})]
    report.setdefault("p50_ms", {})[arm] = statistics.median(vals) if vals else None
out = pathlib.Path(sys.argv[1]).with_name("trial_verdict.json")
out.write_text(json.dumps(report, indent=2))
print(json.dumps({k: report[k] for k in ("diagnostic", "rounds", "load1_max", "p50_ms")}, indent=2))
for arm, stats in report["arms"].items():
    for stat, s in stats.items():
        print(f"{arm} / default {stat}: median {s['median']} interval {s['interval']} (n={s['n']})")
print(f"voided reps: {len(voids)}")
