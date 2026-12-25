#!/usr/bin/env python3
"""Two phases of a call by function, from split.bt: split.py <A.txt> <Y.txt>.
Inclusive microseconds per call. In the answering phase one thread is always
busy, so a function's share of the samples times the mean length; after the
response, samples times the sampling interval. A function counts once per
stack. Throwaway."""
import collections
import re
import sys

TICK_US = 1e6 / 9973


def read(path):
    """({map: stacks as (set of names, leaf, count)}, other maps)."""
    stacks, maps, cur, key = collections.defaultdict(list), {}, None, ""
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if m := re.match(r"@(stacks|afterown|afterother)\[", line):
            cur, key = [], m[1]
        elif cur is not None and (m := re.match(r"\]: (\d+)$", line)):
            stacks[key].append((set(cur) or {"(no stack)"}, cur[0] if cur else "(no stack)", int(m[1])))
            cur = None
        elif cur is not None and line.strip():
            m = re.match(r"\s+[0-9a-f]+ (.*?)(?:\+0x[0-9a-f]+|\+\d+)? \(.*\)$", line)
            cur.append(name(m[1]) if m else "?")
        elif m := re.match(r"@(\w+)(?:\[(\d+)\])?: (\d+)$", line):
            maps[m[1], m[2]] = int(m[3])
    return stacks, maps


def name(raw):
    return re.sub(r"::h[0-9a-f]{16}$", "", raw)


def weigh(stacks, scale):
    incl, leaf = collections.Counter(), collections.Counter()
    for names, last, n in stacks:
        leaf[last] += n * scale
        for f in names:
            incl[f] += n * scale
    return incl, leaf


def table(path):
    stacks, maps = read(path)
    phases, total = maps["phases", None], sum(n for _, _, n in stacks["stacks"])
    mean = maps["phase_ns", None] / phases / 1000
    print(f"{path}: {phases} phases, mean {mean:.1f} us, {total} samples; per phase: off the processor "
          f"{maps.get(('off', None), 0) / phases:.3f}, page faults {maps.get(('faults', None), 0) / phases:.3f}, "
          f"another thread wrote {maps.get(('other_writer', None), 0) / phases:.3f}")
    calls = {k[1]: v / phases for k, v in maps.items() if k[0] == "calls"}
    print("  system calls per phase, by number:", {k: round(v, 3) for k, v in sorted(calls.items(), key=lambda x: -x[1])[:12]})
    afters = maps["afters", None]
    busy = {k: sum(n for _, _, n in stacks[k]) * TICK_US / afters for k in ("afterown", "afterother")}
    print(f"  after the response: {afters} gaps, mean {maps['after_ns', None] / afters / 1000:.1f} us; busy in it: "
          f"the writing thread {busy['afterown']:.1f} us, other threads {busy['afterother']:.1f} us")
    return [weigh(stacks["stacks"], mean / total)] + [weigh(stacks[k], TICK_US / afters) for k in ("afterown", "afterother")]


if __name__ == "__main__":
    a_all, y_all = table(sys.argv[1]), table(sys.argv[2])
    for part, a_part, y_part in zip(("SPLIT", "OWN", "OTHER"), a_all, y_all):
        for title, a, y in zip(("inclusive", "itself only"), a_part, y_part):
            print(f"{part} {title}, us per call: combined tree, v3.5.0, function")
            for f in sorted(set(a) | set(y), key=lambda f: -max(a[f], y[f]))[:400]:
                if max(a[f], y[f]) >= 0.3:
                    print(f"{part} {y[f]:7.2f} {a[f]:7.2f}  {f[:200]}")
