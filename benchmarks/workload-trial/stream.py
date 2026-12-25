#!/usr/bin/env python3
"""One case of stream.sh: stream.py <out> <reps> <traces> <case>. Wake-ups are
counted after the last write of an answer: with a notification, the writes
before it belong to the call. Throwaway, diagnostic."""
import json
import pathlib
import re
import sys

from oneline import gap, show


def wakes_after_last_write(lines, t0, t1):
    """Thread wake-ups per call from an answer's last writev to the next request."""
    total, calls, pending = 0, 0, None
    for line in lines:
        m = re.match(r"^\d+\s+(\d+\.\d+) (.*)$", line)
        if not m or not t0 <= float(m[1]) <= t1:
            continue
        text = m[2]
        if "POST /mcp" in text:
            if pending is not None:
                total, calls = total + pending, calls + 1
            pending = None
        elif text.startswith("writev("):
            pending = 0
        elif pending is not None and ("FUTEX_WAKE" in text or
                                      text.startswith("write(") and r'"\1\0\0\0\0\0\0\0"' in text):
            pending += 1
    return total / calls


W = "1 1.{} {}".format
assert wakes_after_last_write([W(0, "recvfrom(3, \"POST /mcp"), W(1, "writev(3"), W(2, "futex(0x1, FUTEX_WAKE_PRIVATE, 1)"),
                               W(3, "writev(3"), W(4, "futex(0x1, FUTEX_WAKE_PRIVATE, 1)"), W(5, "recvfrom(3, \"POST /mcp")], 1, 2) == 1

if __name__ == "__main__":
    out, case = pathlib.Path(sys.argv[1]), sys.argv[4]
    reps, traces = int(sys.argv[2]), int(sys.argv[3])
    read = lambda name: json.loads((out / name).read_text())
    rows, seen = {}, {}
    for arm in "AXY":
        r = rows[arm] = {"wall_p50_ms": [], "wall_mean_ms": [], "voluntary": [], "wakes_after_last_write": []}
        clients = [read(f"{arm}.{case}.plain{i}.client.json") for i in range(1, reps + 1)]
        seen[arm] = {k: sorted({c[k] / c["calls"] for c in clients}) for k in ("streams", "notifications")}
        for i, c in enumerate(clients, 1):
            s0, s1 = (read(f"{arm}.{case}.plain{i}.snap{k}.json") for k in (0, 1))
            r["wall_p50_ms"].append(c["wall_ms_median"])
            r["wall_mean_ms"].append(c["wall_ms_mean"])
            r["voluntary"].append((s1["vol"] - s0["vol"]) / c["calls"])
        for i in range(1, traces + 1):
            l = f"{arm}.{case}.trace{i}"
            t0, t1 = (float((out / f"{l}.t{k}").read_text()) for k in (0, 1))
            with open(out / f"{l}.strace.log", errors="replace") as f:
                r["wakes_after_last_write"].append(wakes_after_last_write(f, t0, t1))
    (out / f"stream-{case}.json").write_text(json.dumps({"seen": seen, "rows": rows}, indent=1))
    want = {"json": (0, 0), "quiet": (1, 0), "note": (1, 1)}[case]
    for arm in "XY":
        if seen[arm] != {"streams": [want[0]], "notifications": [want[1]]}:
            print(f"VOID {case}: arm {arm} did not take the path meant: {seen[arm]}")
    print(f"== {case}: per call seen by the client {seen}")
    for key in rows["A"]:
        a, x, y = (rows[arm][key] for arm in "AXY")
        print(f"{key:23} A {show(a)}  X {show(x)}  Y {show(y)}")
        print(f"{'':23} tip minus v3.5.0 {gap(a, x)}   patched minus tip {gap(x, y)}")
        ratio = [q / p for p, q in zip(a, y)]
        print(f"{'':23} patched minus v3.5.0 {gap(a, y)}   patched / v3.5.0 - 1 {gap([1] * len(ratio), ratio)}")
