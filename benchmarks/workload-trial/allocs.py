#!/usr/bin/env python3
"""Allocations per operation from a callgrind file: allocs.py <file> <operations>.
Counts calls into the allocator's three entries for Rust code, so libraries in
C are left out. The background tick is included. Throwaway, diagnostic."""
import collections
import re
import sys

ENTRIES = ("mi_malloc_aligned", "mi_zalloc_aligned", "mi_realloc_aligned")


def entry_calls(lines):
    """Calls into each entry. A name is written once, later only its number."""
    names, counts, callee = {}, collections.Counter(), None
    for line in lines:
        if m := re.match(r"c?fn=(\(\d+\))(?: (.*))?$", line):
            if m[2]:
                names[m[1]] = m[2]
            if line.startswith("cfn="):
                callee = names[m[1]]
        elif line.startswith("calls=") and callee in ENTRIES:
            counts[callee] += int(line[6:].split()[0])
    return counts


assert entry_calls(["fn=(1) a", "cfn=(2) mi_malloc_aligned", "calls=3 0", "1 9", "fn=(4) b", "cfn=(2)", "calls=2 0",
                    "cfn=(1)", "calls=7 0"]) == {"mi_malloc_aligned": 5}

if __name__ == "__main__":
    ops = int(sys.argv[2])
    with open(sys.argv[1], errors="replace") as f:
        found = entry_calls(line.rstrip("\n") for line in f)
    print(f"allocations per operation {sum(found.values()) / ops:.1f} ",
          " ".join(f"{name}={found[name] / ops:.1f}" for name in ENTRIES))
