#!/usr/bin/env python3
"""The readings of arms.sh. Throwaway, diagnostic, grades nothing for the release.
    arms_read.py times <out> <eval_workload.py>
    arms_read.py names <out>
Fixed before the measurement:
1. An arm is faster than another only if the upper end of the 95 % interval of
   their P50 ratio is below 1.00 and the interval of their P99 ratio is not
   above 1.
2. The changes go on only if kept is faster than base. If it is not, all are
   dropped.
3. If it is, each change stays only if the user cycles of its own functions
   (OWN below) fall from base to kept by more than twice the standard error. A
   change that fails this is taken out.
4. The atomics flag stays only if inline is faster than kept.
5. No repeat of the run to turn a verdict. The ratios to 3.5.1 are printed for
   the +5 % question and decide nothing here.
Tried and rejected: checking a wrapper's print only at its delivery (about 4.5k
cycles a call), as a second copy of the answer would stay until then."""
import importlib.util
import json
import pathlib
import re
import statistics as st
import sys

import names as n

PASSES, NAME_PASSES = 144, 21
MS_PER_CYCLE = 0.27e-6  # as measured on this kind of machine before
OWN = {
    "scopes and boxing": r"with_dispatch_scope|with_caller_slot|with_visibility_memo|TaskLocalFuture|collecting_http|relay::replay",
    "text rules": r"context_integrity|RegexSet|regex_automata|aho_corasick",
    "counters": r"mcp_gateway::counters::|MetaMcp>::count_call",
}


def faster(p50, p99):
    """From the two (low, high) intervals of new/old."""
    return p50[1] < 1.0 and p99[0] <= 1.0


def falls(old, new):
    """(new minus old, twice its standard error, whether that is a fall)."""
    gap = st.fmean(new) - st.fmean(old)
    error = 2 * ((st.variance(old) + st.variance(new)) / len(old)) ** 0.5
    return gap, error, gap < -error


def times(out, grader):
    spec = importlib.util.spec_from_file_location("grader", grader)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    ms = {}
    for arm in ("v351", "base", "kept", "inline"):
        passes = [json.loads((out / f"{arm}.{i}.json").read_text()) for i in range(1, PASSES + 1)]
        for metric, key in (("P50", "wall_ms_median"), ("P99", "wall_ms_p99")):
            v = ms[arm, metric] = [p[key] for p in passes]
            print(f"{metric} {arm}: {ev.pooled(v):.4f} ms, half-width {ev.rel_half_width(v):.1%}")

    def compare(new, old):
        ends = []
        for metric in ("P50", "P99"):
            each = ev.paired_ratios(ms[new, metric], ms[old, metric])
            low, high = ev.median_interval(each)
            print(f"RATIO {metric} {new}/{old}: {ev.pooled(each):.4f} [{low:.4f}..{high:.4f}]")
            ends.append((low, high))
        return faster(*ends)

    for arm in ("base", "kept", "inline"):
        compare(arm, "v351")
    print(f"THE CHANGES: {'GO ON to their own readings' if compare('kept', 'base') else 'DROP ALL'}")
    print(f"INLINE ATOMICS: {'KEEP' if compare('inline', 'kept') else 'DROP'}")


def by_function(out):
    arms = ("v351", "base", "kept")
    got = {arm: n.rounds_of(out, arm, NAME_PASSES, lambda symbol, dso: symbol) for arm in arms}
    for arm in arms:
        counted = st.fmean(n.counted(out, arm, "stat", NAME_PASSES)["cycles:u"])
        named = sum(st.fmean(v) for name, v in got[arm]["cycles"].items() if name != "[unknown]")
        share = named * n.CALLS / counted
        print(f"COVERED {arm}: {share:.1%}{'' if share >= 0.9 else ' UNDER 90 %, void'}; {counted / n.CALLS:.0f} cycles a call")
    for change, own in OWN.items():
        rounds = {}
        for arm in arms:
            mine = [v for name, v in got[arm]["cycles"].items() if re.search(own, name)]
            rounds[arm] = [sum(at) for at in zip(*mine)] if mine else [0.0] * NAME_PASSES
        gap, error, fell = falls(rounds["base"], rounds["kept"])
        print(f"CHANGE {change}: {' '.join(f'{arm} {st.fmean(rounds[arm]):.0f}' for arm in arms)}, {gap:+.0f} ±{error:.0f} "
              f"cycles, {gap * MS_PER_CYCLE:+.4f} ms: {'STAYS' if fell else 'OUT'}")
    for old, new in (("base", "kept"), ("v351", "kept")):
        print(f"\n== cycles:u a call, {new} minus {old} (± is twice the standard error)")
        for name, gap, error in n.differences(got[old]["cycles"], got[new]["cycles"], NAME_PASSES, 40):
            print(f"{gap:+9.0f} ±{error:6.0f} {name[:160]}")


def self_test():
    assert faster((0.95, 0.99), (0.97, 1.02))
    assert not faster((0.95, 1.00), (0.97, 1.02)), "an upper end at 1.00 is not below it"
    assert not faster((0.95, 0.99), (1.01, 1.05)), "P99 worse beyond its interval"
    assert falls([10, 11, 12], [1, 2, 3])[2]
    assert not falls([10, 11, 12], [9, 11, 12])[2], "a fall inside the error is none"
    assert not falls([1, 2, 3], [10, 11, 12])[2]
    for own in OWN.values():
        re.compile(own)
    print("ok")


if __name__ == "__main__":
    if sys.argv[1] == "--self-test":
        self_test()
    elif sys.argv[1] == "times":
        times(pathlib.Path(sys.argv[2]), sys.argv[3])
    else:
        by_function(sys.argv[2])
