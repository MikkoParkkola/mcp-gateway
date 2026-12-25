#!/usr/bin/env python3
"""The answering phase by function, from split.bt: split.py <A.txt> <Y.txt>.
Inclusive microseconds per call: a function's share of the samples times the
mean length of the phase. A function counts once per stack. Throwaway."""
import collections
import re
import sys


def read(path):
    """(stacks as (set of names, leaf, count), other maps)."""
    stacks, maps, cur = [], {}, None
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("@stacks["):
            cur = []
        elif cur is not None and (m := re.match(r"\]: (\d+)$", line)):
            if cur:
                stacks.append((set(cur), cur[0], int(m[1])))
            cur = None
        elif cur is not None and line.strip():
            m = re.match(r"\s+[0-9a-f]+ (.*?)(?:\+0x[0-9a-f]+|\+\d+)? \(.*\)$", line)
            cur.append(name(m[1]) if m else "?")
        elif m := re.match(r"@(\w+)(?:\[(\d+)\])?: (\d+)$", line):
            maps[m[1], m[2]] = int(m[3])
    return stacks, maps


def name(raw):
    return re.sub(r"::h[0-9a-f]{16}$", "", raw)


def table(path):
    stacks, maps = read(path)
    phases, total = maps["phases", None], sum(n for _, _, n in stacks)
    mean = maps["phase_ns", None] / phases / 1000
    incl, leaf = collections.Counter(), collections.Counter()
    for names, last, n in stacks:
        leaf[last] += n
        for f in names:
            incl[f] += n
    scale = mean / total
    print(f"{path}: {phases} phases, mean {mean:.1f} us, {total} samples; per phase: off the processor "
          f"{maps.get(('off', None), 0) / phases:.3f}, page faults {maps.get(('faults', None), 0) / phases:.3f}, "
          f"another thread wrote {maps.get(('other_writer', None), 0) / phases:.3f}")
    calls = {k[1]: v / phases for k, v in maps.items() if k[0] == "calls"}
    print("  system calls per phase, by number:", {k: round(v, 3) for k, v in sorted(calls.items(), key=lambda x: -x[1])[:12]})
    return {f: n * scale for f, n in incl.items()}, {f: n * scale for f, n in leaf.items()}


if __name__ == "__main__":
    (ai, al), (yi, yl) = table(sys.argv[1]), table(sys.argv[2])
    for title, a, y in (("inclusive", ai, yi), ("itself only", al, yl)):
        print(f"SPLIT {title}, us per call: combined tree, v3.5.0, function")
        for f in sorted(set(a) | set(y), key=lambda f: -max(a.get(f, 0), y.get(f, 0)))[:160]:
            if max(a.get(f, 0), y.get(f, 0)) >= 0.15:
                print(f"SPLIT {y.get(f, 0):7.2f} {a.get(f, 0):7.2f}  {f[:200]}")
