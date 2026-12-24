#!/usr/bin/env python3
"""Context switches, CPU ticks and thread count summed over every task of one
process, and the switches of each thread: count_snap.py <pid> <out.json>.
Throwaway, diagnostic."""
import json
import os
import sys

pid, out = sys.argv[1:3]
threads = {}
for t in os.listdir(f"/proc/{pid}/task"):
    vol = invol = 0
    for line in open(f"/proc/{pid}/task/{t}/status"):
        if line.startswith("Name:"):
            name = line.split(None, 1)[1].strip()
        elif line.startswith("voluntary_ctxt_switches"):
            vol = int(line.split()[1])
        elif line.startswith("nonvoluntary_ctxt_switches"):
            invol = int(line.split()[1])
    threads[t] = [name, vol, invol]
stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
with open(out, "w") as f:
    json.dump({"threads": len(threads), "vol": sum(v[1] for v in threads.values()),
               "invol": sum(v[2] for v in threads.values()),
               "utime": int(stat[11]), "stime": int(stat[12]), "by_thread": threads}, f)
