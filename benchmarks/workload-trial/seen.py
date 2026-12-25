#!/usr/bin/env python3
"""Why phases.bt misses calls, from events.bt: seen.py <events> <calls>.
Prints the order of reads and writes in a call, most common first, and the step
at which the rule of phases.bt gives up. Throwaway, diagnostic."""
import collections
import sys

lines = open(sys.argv[1], errors="replace").read().splitlines()
calls = int(sys.argv[2])
events = sorted((int(p[1]), p[2], int(p[3])) for p in map(str.split, lines) if p and p[0] == "e" and len(p) == 5)
print("lines by call:", dict(collections.Counter(kind for _, kind, _ in events)))
print("kernel counts:", [line for line in lines if line.startswith("@n[")])

# A request starts at a read from the client that follows anything else.
groups, last = [], ""
for _, kind, size in events:
    if kind == "recvfrom" and last != "recvfrom":
        groups.append([])
    if groups:
        groups[-1].append((kind, size))
    last = kind
print(f"{len(groups)} requests seen, {calls} sent")
step = lambda kind, size: f"{kind}{'' if kind == 'writev' else '>200' if size > 200 else '>100' if size > 100 else '<=100'}"
for order, n in collections.Counter(tuple(step(*e) for e in g) for g in groups).most_common(12):
    print(f"ORDER {n:5}  {' '.join(order)}")

# The rule of phases.bt, step by step.
RULE = (("recvfrom", 200), ("write", 100), ("read", 100), ("writev", -1))
reached = collections.Counter()
for group in groups:
    at = 0
    for kind, size in group:
        if at < 4 and kind == RULE[at][0] and size > RULE[at][1]:
            at += 1
    reached[at] += 1
print("steps of the rule reached, of 4:", dict(sorted(reached.items())))
