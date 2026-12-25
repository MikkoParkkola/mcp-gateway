#!/usr/bin/env python3
"""Where a call's time goes, from phases.bt: phases.py <out> <passes>. The
median of each phase per pass in microseconds, then the median of the passes
with the lowest and highest. Throwaway, diagnostic."""
import pathlib
import statistics
import sys

PHASES = ("request to backend", "backend", "answer to response", "response to next request")


def one(path):
    rows = [list(map(int, line.split()[1:])) for line in path.read_text().splitlines() if line.startswith("call ")]
    if len(rows) < 19000:
        sys.exit(f"void: {path.name} holds {len(rows)} calls")
    cols = list(zip(*rows))
    return [statistics.median(c) / 1000 for c in cols[:4]] + [100 * statistics.mean(cols[4])]


if __name__ == "__main__":
    out, passes, names = pathlib.Path(sys.argv[1]), int(sys.argv[2]), (sys.argv[3:] or ["AXY"])[0]
    arms = {arm: list(zip(*(one(out / f"{arm}.json.phase{i}.bt.txt") for i in range(1, passes + 1)))) for arm in names}
    show = lambda v: f"{statistics.median(v):7.1f} [{min(v):.1f}..{max(v):.1f}]"
    for k, name in enumerate((*PHASES, "same thread, %")):
        print(f"PHASE {name:26} " + "  ".join(f"{arm} {show(arms[arm][k])}" for arm in names))
    for arm in names:
        print("RAWPHASE", arm, [[round(x, 1) for x in p] for p in zip(*arms[arm])])
