#!/usr/bin/env python3
"""The readings of arms.sh. Throwaway, diagnostic, grades nothing for the release.
    arms_read.py whole <out> <block>            before a block's times are uploaded
    arms_read.py times <out> <eval_workload.py>

Question: does the set, taken as one change, bring the line under the limit
against 3.5.0 on the slow kind of machine? Below, "tip" is the arm base and
"set" the arm kept. Fixed before the run:

1. The set is accepted if the 95 % interval of set/tip P50 is wholly below 1.00
   and the interval of set/tip P99 is not wholly above 1.00. It then goes to
   review as one change, on this result. Otherwise it is dropped for good.
2. The limit is "met" on this machine only if the upper end of set/3.5.0 is at
   most 1.05 for P50 and at most 1.10 for P99. It is "over" if a lower end is
   above its limit, and "not settled" in every other case. After "not settled"
   there is no further run: the final graded test decides.
3. Only this run's times count. Nothing of an earlier run is added.
4. 1152 rounds: 8 jobs of 144. By the spread of the slow block of run
   51910037020 (kept/3.5.1) this gives about 1.0 point either side on P50, and
   about 80 % chance of an upper end below 1.05 if the true ratio is 1.035.
   Each round's ratio is taken inside its own job, then all are read together.
   A job's times are read whole or not at all: 144 passes of 900 calls for each
   arm, taken in the planned order. With one missing there is no verdict.
5. A job runs on the slow kind only. It first names the processor and times the
   stored 3.5.1 binary, which is no arm here: three passes, and a median P50
   below 0.25 ms is the fast kind. (Seen before: at most 0.119 on the fast
   kind, at least 0.315 on the slow.) The job then ends with exit code 75 and
   the line "WRONG MACHINE", before any round.
6. A job is repeated only when it ended that way, or when it was lost before
   uploading any times and the reason is the machine or GitHub. Every repeat is
   reported with run, job and reason. A failure of our own script is fixed and
   the whole run started again, with nothing kept. No step prints an arm's time
   before the verdict."""
import importlib.util
import json
import os
import pathlib
import sys
import tempfile

ROUNDS, BLOCK, CALLS = 1152, 144, 900
ARMS = ("v350", "base", "kept")
# As in arms.sh: round i takes the order at i % 6.
ORDERS = ("v350 base kept", "v350 kept base", "base v350 kept", "base kept v350", "kept v350 base", "kept base v350")
P50_LIMIT, P99_LIMIT = 1.05, 1.10


def passes(out, rounds):
    """{arm: [each round's pass]}; ends the program if one is missing or short."""
    got = {arm: [] for arm in ARMS}
    for arm in ARMS:
        for i in rounds:
            file = out / f"{arm}.{i}.json"
            if not file.is_file() or not file.stat().st_size:
                sys.exit(f"void: no times in {file.name}")
            one = json.loads(file.read_text())
            if one["calls"] != CALLS or len(one["times_ms"]) != CALLS:
                sys.exit(f"void: {file.name} does not hold {CALLS} calls")
            got[arm].append(one)
    return got


def whole(out, block):
    """A block's files, on the machine that wrote them; prints no time."""
    rounds = range((block - 1) * BLOCK + 1, block * BLOCK + 1)
    passes(out, rounds)
    want = [f"{arm}.{i}.json" for i in rounds for arm in ORDERS[i % 6].split()]
    found = sorted(out.glob("*.json"), key=lambda file: file.stat().st_mtime_ns)
    if [file.name for file in found] != want:
        sys.exit("void: the files are not the planned ones in the planned order")
    print(f"WHOLE: block {block}, {len(want)} passes of {CALLS} calls, in the planned order")


def accepted(p50, p99):
    """From the (low, high) intervals of set/tip."""
    return p50[1] < 1.0 and p99[0] <= 1.0


def limit(p50, p99):
    """From the (low, high) intervals of set/3.5.0."""
    if p50[0] > P50_LIMIT or p99[0] > P99_LIMIT:
        return "OVER"
    return "MET" if p50[1] <= P50_LIMIT and p99[1] <= P99_LIMIT else "NOT SETTLED"


def times(out, grader):
    spec = importlib.util.spec_from_file_location("grader", grader)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    ms = {}
    for arm, each in passes(out, range(1, ROUNDS + 1)).items():
        for metric, key in (("P50", "wall_ms_median"), ("P99", "wall_ms_p99")):
            v = ms[arm, metric] = [p[key] for p in each]
            jobs = [f"{ev.pooled(v[at:at + BLOCK]):.4f}" for at in range(0, ROUNDS, BLOCK)]
            print(f"{metric} {arm}: {ev.pooled(v):.4f} ms, by job {' '.join(jobs)}")

    def compare(new, old):
        ends = []
        for metric in ("P50", "P99"):
            each = ev.paired_ratios(ms[new, metric], ms[old, metric])
            low, high = ev.median_interval(each)
            jobs = [f"{ev.pooled(each[at:at + BLOCK]):.4f}" for at in range(0, ROUNDS, BLOCK)]
            print(f"RATIO {metric} {new}/{old}: {ev.pooled(each):.4f} [{low:.4f}..{high:.4f}], by job {' '.join(jobs)}")
            ends.append((low, high))
        return ends

    compare("base", "v350")
    print(f"THE SET: {'ACCEPTED' if accepted(*compare('kept', 'base')) else 'DROPPED FOR GOOD'}")
    print(f"THE LIMIT against 3.5.0, this machine: {limit(*compare('kept', 'v350'))}")


def self_test():
    assert accepted((0.95, 0.99), (0.97, 1.02))
    assert not accepted((0.95, 1.00), (0.97, 1.02)), "an upper end at 1.00 is not below it"
    assert not accepted((0.95, 0.99), (1.01, 1.05)), "P99 wholly above 1"
    assert limit((1.01, 1.05), (1.00, 1.10)) == "MET", "an upper end at the limit is within it"
    assert limit((1.01, 1.051), (1.00, 1.02)) == "NOT SETTLED"
    assert limit((1.01, 1.02), (1.00, 1.11)) == "NOT SETTLED", "P99 alone keeps it open"
    assert limit((1.051, 1.06), (1.00, 1.02)) == "OVER"
    assert limit((1.01, 1.02), (1.11, 1.12)) == "OVER"

    def refused(out):
        try:
            whole(out, 2)
        except SystemExit as end:
            return "void" in str(end.code)
        return False

    with tempfile.TemporaryDirectory() as folder:
        out = pathlib.Path(folder)
        good = json.dumps({"calls": CALLS, "times_ms": [0.4] * CALLS})
        at = 0
        for i in range(BLOCK + 1, 2 * BLOCK + 1):
            for arm in ORDERS[i % 6].split():
                at += 1
                (out / f"{arm}.{i}.json").write_text(good)
                os.utime(out / f"{arm}.{i}.json", ns=(at, at))
        whole(out, 2)
        one = out / "kept.200.json"
        os.utime(one, ns=(at + 1, at + 1))
        assert refused(out), "a pass out of order"
        one.write_text(json.dumps({"calls": CALLS - 1, "times_ms": [0.4] * (CALLS - 1)}))
        assert refused(out), "a short pass"
        one.unlink()
        assert refused(out), "a missing pass"
    print("ok")


if __name__ == "__main__":
    if sys.argv[1] == "--self-test":
        self_test()
    elif sys.argv[1] == "whole":
        whole(pathlib.Path(sys.argv[2]), int(sys.argv[3]))
    else:
        times(pathlib.Path(sys.argv[2]), sys.argv[3])
