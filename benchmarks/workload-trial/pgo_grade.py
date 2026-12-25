#!/usr/bin/env python3
"""The verdict of pgo.sh: pgo_grade.py <eval_workload.py> <out>. Throwaway, diagnostic.
Fixed before the first measurement, not to be changed after it:
- the gain is REFUTED if the upper end of the 95 % interval of profiled/plain P50
  is over 0.85, or if a kind of ordinary request is slower (its interval above 1);
- P50 and P99 are read with the grader's own rule: the median over rounds, against
  the faster of 3.5.0 and 3.5.1, and no answer where a half-width is over its margin."""
import importlib.util
import json
import pathlib
import sys

ROUNDS, SIDE_ROUNDS, REFUTED_OVER = 144, 12, 0.85
spec = importlib.util.spec_from_file_location("ev", sys.argv[1])
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)
out = pathlib.Path(sys.argv[2])


def ratio(name, a, b):
    values = ev.paired_ratios(a, b)
    low, high = ev.median_interval(values)
    print(f"RATIO {name}: {ev.pooled(values):.4f} [{low:.4f}..{high:.4f}]")
    return low, high


runs = {arm: [json.loads((out / f"{arm}.{i}.json").read_text()) for i in range(1, ROUNDS + 1)]
        for arm in ("v350", "v351", "tip", "pgo")}
for metric, key, budget in (("P50", "wall_ms_median", ev.P50_BUDGET), ("P99", "wall_ms_p99", ev.P99_BUDGET)):
    ms = {arm: [r[key] for r in v] for arm, v in runs.items()}
    base = min(ev.pooled(ms["v350"]), ev.pooled(ms["v351"]))
    wide = []
    for arm, v in ms.items():
        half = ev.rel_half_width(v)
        if half > budget - 1 and arm != "tip":
            wide.append(arm)
        print(f"{metric} {arm:4} {ev.pooled(v):.4f} ms, half-width {half:.1%}, {ev.pooled(v) / base - 1:+.1%} over the faster 3.5")
    within = ev.pooled(ms["pgo"]) <= budget * base
    print(f"{metric} VERDICT, profiled: " + (f"no answer, too wide: {', '.join(wide)}" if wide else
                                             "within the limit" if within else "OVER the limit"))
    ends = ratio(f"{metric} pgo/tip", ms["pgo"], ms["tip"])
    ratio(f"{metric} pgo/v350", ms["pgo"], ms["v350"])
    ratio(f"{metric} pgo/v351", ms["pgo"], ms["v351"])
    if metric == "P50":
        upper = ends[1]

side = {arm: [json.loads((out / f"side.{arm}.{i}.json").read_text()) for i in range(1, SIDE_ROUNDS + 1)]
        for arm in ("tip", "pgo")}
slower = [kind for kind in side["tip"][0]
          if ratio(f"{kind} pgo/tip", *([r[kind]["ms"] for r in side[arm]] for arm in ("pgo", "tip")))[0] > 1]
print(f"GAIN {'REFUTED' if upper > REFUTED_OVER or slower else 'holds'}: upper end {upper:.4f}, line {REFUTED_OVER}; "
      f"slower kinds: {', '.join(slower) or 'none'}")
