#!/usr/bin/env python3
"""Counters of one process, summed over its live threads: context switches (and
each thread's own), user and system ticks, nanoseconds on a processor and
waiting for one (schedstat): count_snap.py <pid> <out.json>. Throwaway,
diagnostic. /proc/<pid>/schedstat is the main thread only, so every task is
read; a thread that ended between two snapshots takes its counts with it."""
import json
import os
import sys
import time

pid, out = sys.argv[1:3]
threads, run_ns, wait_ns = {}, 0, 0
for t in os.listdir(f"/proc/{pid}/task"):
    try:
        status = open(f"/proc/{pid}/task/{t}/status").read().splitlines()
        sched = open(f"/proc/{pid}/task/{t}/schedstat").read().split()
    except FileNotFoundError:  # the thread ended while we looked
        continue
    vol = invol = 0
    for line in status:
        if line.startswith("Name:"):
            name = line.split(None, 1)[1].strip()
        elif line.startswith("voluntary_ctxt_switches"):
            vol = int(line.split()[1])
        elif line.startswith("nonvoluntary_ctxt_switches"):
            invol = int(line.split()[1])
    threads[t] = [name, vol, invol, int(sched[0])]
    run_ns += int(sched[0])
    wait_ns += int(sched[1])
stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
rss_kb = next(int(line.split()[1]) for line in open(f"/proc/{pid}/status") if line.startswith("VmRSS"))
with open(out, "w") as f:
    json.dump({"at": time.time(), "minflt": int(stat[7]), "majflt": int(stat[9]), "rss_kb": rss_kb,"threads": len(threads), "vol": sum(v[1] for v in threads.values()),
               "invol": sum(v[2] for v in threads.values()), "utime": int(stat[11]), "stime": int(stat[12]),
               "run_ns": run_ns, "wait_ns": wait_ns, "by_thread": threads}, f)
