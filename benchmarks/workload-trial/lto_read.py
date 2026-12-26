#!/usr/bin/env python3
"""The readings of lto.sh. Throwaway, diagnostic, grades nothing for the release.
    lto_read.py times <out> <eval_workload.py>
    lto_read.py names <out>
Fixed before the measurement: full link-time optimisation is kept only if the
upper end of the 95 % interval of fat/thin P50 is below 1.00 and the interval of
fat/thin P99 is not above 1. Otherwise it is dropped, with no repeat."""
import importlib.util
import json
import pathlib
import statistics as st
import sys

import names as n

PASSES, KIND_PASSES, NAME_PASSES = 144, 12, 21
MS_PER_CYCLE = 0.27e-6  # as measured on this kind of machine before
WORTH_NAMING = 0.003  # ms a call


def keep(p50, p99):
    """Whether fat is kept, from the two (low, high) intervals of fat/thin."""
    return p50[1] < 1.0 and p99[0] <= 1.0


def load(out, name, passes):
    return [json.loads((out / f"{name}.{i}.json").read_text()) for i in range(1, passes + 1)]


def times(out, grader):
    spec = importlib.util.spec_from_file_location("grader", grader)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)

    def compare(label, top, bottom):
        each = ev.paired_ratios(top, bottom)
        ends = ev.median_interval(each)
        print(f"RATIO {label}: {ev.pooled(each):.4f} [{ends[0]:.4f}..{ends[1]:.4f}]")
        return ends

    timed = {arm: load(out, arm, PASSES) for arm in ("v351", "thin", "fat")}
    intervals = []
    for metric, key in (("P50", "wall_ms_median"), ("P99", "wall_ms_p99")):
        ms = {arm: [p[key] for p in passes] for arm, passes in timed.items()}
        for arm in ms:
            print(f"{metric} {arm}: {ev.pooled(ms[arm]):.4f} ms, half-width {ev.rel_half_width(ms[arm]):.1%}")
        compare(f"{metric} thin/3.5.1", ms["thin"], ms["v351"])
        compare(f"{metric} fat/3.5.1", ms["fat"], ms["v351"])
        intervals.append(compare(f"{metric} fat/thin", ms["fat"], ms["thin"]))
    kinds = {arm: load(out, f"side.{arm}", KIND_PASSES) for arm in ("thin", "fat")}
    for kind in kinds["thin"][0]:
        compare(f"{kind} fat/thin", [p[kind]["ms"] for p in kinds["fat"]], [p[kind]["ms"] for p in kinds["thin"]])
    print(f"FULL LTO: {'KEEP' if keep(*intervals) else 'DROP'}")


def by_function(out):
    arms = ("v351", "thin")
    count = {arm: n.counted(out, arm, "stat", NAME_PASSES) for arm in arms}
    for arm in arms:
        idle = n.counted(out, arm, "idle", 7)
        for event, v in count[arm].items():
            print(f"COUNTER {arm} {event:16} {st.fmean(v) / n.CALLS:10.0f} a call; without calls "
                  f"{st.median(idle[event]) / 2:.0f} a second")
    for label, key in (("module and crate", n.group), ("function", lambda s, d: s)):
        got = {arm: n.rounds_of(out, arm, NAME_PASSES, key) for arm in arms}
        for event in ("cycles", "instructions"):
            old, new = got["v351"][event], got["thin"][event]
            for arm in arms:
                named = sum(st.fmean(v) for name, v in got[arm][event].items() if name not in ("[unknown]", "not named"))
                share = named * n.CALLS / st.fmean(count[arm][event + ":u"])
                print(f"COVERED {arm} {event}: {share:.1%}{'' if share >= 0.9 else ' UNDER 90 %, void'}")
            print(f"\n== {event}:u a call by {label}: 3.5.1, thin, difference (± is twice the standard error)")
            none = [0.0] * NAME_PASSES
            for name, gap, error in n.differences(old, new, NAME_PASSES, 60):
                ms = gap * MS_PER_CYCLE
                if event == "cycles" and abs(ms) < WORTH_NAMING:
                    continue
                cost = f"{ms:+.4f} ms " if event == "cycles" else ""
                print(f"{st.fmean(old.get(name, none)):9.0f} {st.fmean(new.get(name, none)):9.0f} "
                      f"{gap:+9.0f} ±{error:6.0f} {cost}{name[:180]}")
        print(f"\n== thin by {label}, every item of {WORTH_NAMING} ms or more")
        for name, value, error in n.largest(got["thin"]["cycles"], 60):
            if value * MS_PER_CYCLE >= WORTH_NAMING:
                print(f"{value:9.0f} ±{error:6.0f} {value * MS_PER_CYCLE:.4f} ms {name[:180]}")


def self_test():
    assert keep((0.95, 0.99), (0.97, 1.02))
    assert not keep((0.95, 1.00), (0.97, 1.02)), "an upper end at 1.00 is not below it"
    assert not keep((0.95, 0.99), (1.01, 1.05)), "P99 worse beyond its interval"
    print("ok")


if __name__ == "__main__":
    if sys.argv[1] == "--self-test":
        self_test()
    elif sys.argv[1] == "times":
        times(pathlib.Path(sys.argv[2]), sys.argv[3])
    else:
        by_function(sys.argv[2])
