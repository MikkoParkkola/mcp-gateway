#!/usr/bin/env python3
"""Context switches, CPU ticks and thread count summed over every task of one
process: count_snap.py <pid> <out.json>. Throwaway, diagnostic."""
import json
import os
import sys

pid, out = sys.argv[1:3]
vol = invol = 0
tasks = os.listdir(f"/proc/{pid}/task")
for t in tasks:
    for line in open(f"/proc/{pid}/task/{t}/status"):
        if line.startswith("voluntary_ctxt_switches"):
            vol += int(line.split()[1])
        elif line.startswith("nonvoluntary_ctxt_switches"):
            invol += int(line.split()[1])
stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
with open(out, "w") as f:
    json.dump({"threads": len(tasks), "vol": vol, "invol": invol,
               "utime": int(stat[11]), "stime": int(stat[12])}, f)
