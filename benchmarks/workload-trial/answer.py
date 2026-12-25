#!/usr/bin/env python3
"""Reads the passes of answer.sh. Throwaway, diagnostic.
answer.py gate <pass>          ends red if the probe saw under 99 % of the calls
answer.py sum <out> <rounds>   both versions, round by round, in ms"""
import json
import statistics as st
import sys

T95 = {21: 2.086}  # Student's t, two-sided, for that many rounds


def client(path):
    with open(path + ".json") as f:
        return json.load(f)


def seen(path):
    """Per call: ms to the answer, ms from it to the response, reads, same thread."""
    with open(path + ".bt", errors="replace") as f:
        rows = [line.split() for line in f if line.startswith("answer ")]
    return [(int(a) / 1e6, int(b) / 1e6, int(n), int(same)) for _, a, b, n, same in rows]


def gate(path):
    rows, sent = seen(path), client(path)["calls"]
    one = sum(r[2] == 1 for r in rows)
    with open(path + ".bt", errors="replace") as f:
        blind = sum(int(line.split()[1]) for line in f if line.startswith("@no_read:"))
    print(f"SEEN {path.rsplit('/', 1)[-1]}: {len(rows)} of {sent}, {one} with one read over 100 bytes; "
          f"{blind} responses without an answer read, {sent - len(rows) - blind} calls without a response")
    if not 0.99 * sent <= len(rows) <= sent:
        sys.exit("void: the probe did not see the calls one by one")


def line(name, old, new):
    diff = [b - a for a, b in zip(old, new)]
    half = T95[len(diff)] * st.stdev(diff) / len(diff) ** 0.5
    mean = st.fmean(diff)
    show = lambda v: f"{st.median(v):.4f} [{min(v):.4f}..{max(v):.4f}]"
    print(f"{name:34} old {show(old)}  new {show(new)}  new-old {mean:+.4f} (95 % {mean - half:+.4f}..{mean + half:+.4f})")


def summary(out, rounds):
    names = [f"{out}/round{i}" for i in range(1, rounds + 1)]
    arms = ("old", "new")
    probe = {arm: [seen(f"{n}.{arm}.probe") for n in names] for arm in arms}
    print(f"ms, median and range over {rounds} rounds of one number a pass; the difference is paired by round")
    for title, stat in (("median", st.median), ("mean", st.fmean)):
        for how in ("plain", "waited", "probe"):
            key = f"wall_ms_{title}"
            line(f"whole call, {how}, {title}", *([client(f"{n}.{arm}.{how}")[key] for n in names] for arm in arms))
        for name, col in (("request to answer", 0), ("answer to response", 1)):
            line(f"{name}, {title}", *([stat([r[col] for r in p]) for p in probe[arm]] for arm in arms))
    # A call with a second long read has an uncertain start: the same without them.
    line("answer to response, one read, median",
         *([st.median([r[1] for r in p if r[2] == 1] or [float("nan")]) for p in probe[arm]] for arm in arms))
    for arm in arms:
        rows = [r for p in probe[arm] for r in p]
        print(f"{arm}: {len(rows)} calls, one read {sum(r[2] == 1 for r in rows) / len(rows):.1%}, "
              f"same thread {sum(r[3] for r in rows) / len(rows):.1%}")
        cost = [client(f"{n}.{arm}.probe")["wall_ms_median"] - client(f"{n}.{arm}.waited")["wall_ms_median"] for n in names]
        print(f"{arm}: the probe adds {st.median(cost):+.4f} ms to the median call [{min(cost):+.4f}..{max(cost):+.4f}]")


if __name__ == "__main__":
    if sys.argv[1] == "gate":
        gate(sys.argv[2])
    else:
        summary(sys.argv[2], int(sys.argv[3]))
