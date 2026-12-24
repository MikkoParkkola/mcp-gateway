# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The W4 hang record of scripts/ci/test_with_memory_log.py: the facts R1 to R9 a hung W4 row keeps, read before
anything is killed, and their cause classes K0 to K10 (rows W16 and W17 judge both). Split from that file unchanged,
to keep it under the 800-line ceiling. Standard library only."""
from __future__ import annotations

import contextlib
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple


class W4Files(NamedTuple):
    """The files a W4 run's shells write: the marker (sleeper's pid, command's pid), R5, R2 before and after, R3."""
    marker: Path
    wrapper: Path
    pre: Path
    post: Path
    trap: Path


LINUX = sys.platform.startswith("linux")


def real_load() -> float | None:
    """The host's 1-minute load: the real /proc/loadavg (never the rows' stub), or the OS's figure off Linux."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        return float(Path("/proc/loadavg").read_text().split()[0]) if LINUX else os.getloadavg()[0]
    return None


class Clock:
    """The row's start on the system's time since boot, in clock ticks (the unit /proc gives a start time in), and
    the one offset that puts a file's wall-clock time on that same clock (D2)."""
    def __init__(self) -> None:
        self.tick = os.sysconf("SC_CLK_TCK")
        self.wall = time.time()
        boot = time.clock_gettime(time.CLOCK_BOOTTIME) if LINUX else 0.0
        self.offset = self.wall - boot
        self.start_ticks = boot * self.tick

    def ticks_at(self, path: Path) -> float | None:
        with contextlib.suppress(OSError):
            return (path.stat().st_mtime - self.offset) * self.tick
        return None

    def since_start(self, path: Path) -> float | None:
        with contextlib.suppress(OSError):
            return round(path.stat().st_mtime - self.wall, 3)
        return None


def _mask(status: str, key: str) -> int:
    line = next(l for l in status.splitlines() if l.startswith(key + ":"))
    return int(line.split()[1], 16)


def _exited(handle: int) -> bool:
    """A pidfd reads as ready once its process has exited."""
    poll = select.poll()
    poll.register(handle, select.POLLIN)
    return bool(poll.poll(0))


def bound_read(pid: int, parents: set[int], low: float, high: float, held: dict[int, int]) -> dict:
    """R6 for one pid, kept only if it names the row's own process (Linux). A handle that names this one process is
    taken first; the facts are read; then the handle says whether that process is still the same live one. Its start
    time must lie between the row's start and the moment its pid was written (one tick either way), and its parent
    must be one of `parents`. A process gone is "dead", a complete answer; anything else is "not confirmed". A
    confirmed pid's handle is left open in `held`, so the caller can ask again after reading R7; the caller closes it."""
    try:
        handle = os.pidfd_open(pid)
    except ProcessLookupError:
        return {"identity": "dead"}
    except OSError:
        return {"identity": "not confirmed"}
    try:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            status = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            stat = status = None
        if _exited(handle):
            return {"identity": "dead"}
        if stat is None or status is None:  # alive, but its facts could not be read
            return {"identity": "not confirmed"}
        fields = stat.rsplit(")", 1)[1].split()  # after the name: state, ppid, pgrp, ...; starttime is field 22
        state, ppid, started = fields[0], int(fields[1]), int(fields[19])
        if not (low - 1 <= started <= high + 1) or ppid not in parents:
            return {"identity": "not confirmed"}
        held[pid] = handle
        return {"identity": "confirmed", "state": state,
                **{k: _mask(status, f) for k, f in (("ign", "SigIgn"), ("cgt", "SigCgt"), ("blk", "SigBlk"),
                                                     ("pnd", "SigPnd"), ("shd", "ShdPnd"))}}
    finally:
        if held.get(pid) != handle:
            os.close(handle)


def orphan_adopter(excluded: set[int | None]) -> int | None:
    """The process that adopts this row's orphans, measured (D3): a `cat` whose shell has exited, read for its new
    parent. It shares the row's ancestry, and no shell between is a subreaper, so the row's orphans go there too.
    Never one of `excluded` (this Python and the pids the run itself started): those give None.

    The orphan reads a pipe this Python holds open, so it lives until it has been read and ends when the pipe closes:
    no timer (a `sleep 2` once ended before a loaded host got to the read) and nothing to kill."""
    read_end, write_end = os.pipe()
    try:
        with contextlib.suppress(OSError, ValueError, IndexError):
            sh = subprocess.run(["sh", "-c", "exec 3<&0; cat <&3 >/dev/null 2>&1 & echo $!"], stdin=read_end,
                                capture_output=True, text=True)
            orphan = int(sh.stdout.split()[0])
            adopter = int(Path(f"/proc/{orphan}/stat").read_text().rsplit(")", 1)[1].split()[1])
            return None if adopter in excluded | {os.getpid()} else adopter
        return None
    finally:
        os.close(read_end)
        os.close(write_end)


def _pids(path: Path) -> list[int] | None:
    with contextlib.suppress(OSError, ValueError):
        return [int(x) for x in path.read_text().split()]
    return None


def _ps() -> str | None:
    """One ps snapshot for R7: pid, parent, group, state, elapsed time and program name. Never a process's
    arguments. None when ps failed or could not be started at all, so either is a missing R7."""
    try:
        ps = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,pgid=,stat=,etime=,comm="],
                            capture_output=True, text=True)
    except OSError:
        return None
    return ps.stdout if ps.returncode == 0 else None


def _select(ps: str | None, roles: dict[int, str], wrapper: int | None, group_private: bool, group: int | None,
            refused: set[int]) -> list[dict] | None:
    """R7 from one ps snapshot: the named pids, every descendant of the wrapper, and, only when the wrapper's group
    is the row's own, every other member of that group. A pid in `refused` (one whose identity was not confirmed, or
    whose process is gone and whose number may be reused) is never listed, by any route. None when ps gave no table:
    a missing R7, not an empty one."""
    if ps is None:
        return None
    table = {}
    for line in ps.splitlines():
        f = line.split(None, 5)
        if len(f) == 6:
            table[int(f[0])] = {"pid": int(f[0]), "ppid": int(f[1]), "pgid": int(f[2]), "state": f[3],
                                "etime": f[4], "comm": f[5]}
    if not table:
        return None
    found = {pid: role for pid, role in roles.items() if pid not in refused}
    if wrapper is not None:
        # Walked apart from the roles: a named command or sleeper is walked through, keeping its role.
        visited, frontier = {wrapper}, [wrapper]
        while frontier:
            parent = frontier.pop()
            for pid, row in table.items():
                if row["ppid"] == parent and pid not in visited and pid not in refused:
                    visited.add(pid)
                    found.setdefault(pid, "descendant")
                    frontier.append(pid)
    if group_private and group is not None:
        for pid, row in table.items():
            if row["pgid"] == group and pid not in refused:
                found.setdefault(pid, "group")
    return [dict(table[pid], role=role) for pid, role in sorted(found.items()) if pid in table]


def hang_record(sig: str, files: W4Files, outer: subprocess.Popen, clock: Clock, load_start: float | None,
                stdout: bytes | None, stderr: bytes | None) -> dict:
    """The facts R1 to R9 of a W4 hang, read before anything is killed and only read: nothing is signalled."""
    outer_rc = outer.poll()
    marker = _pids(files.marker)
    written = bool(marker)
    sleeper, command = (marker + [None, None])[:2] if written else (None, None)
    r5 = None
    with contextlib.suppress(OSError, ValueError, IndexError):
        parts = files.wrapper.read_text().split()
        wrapper_pid = int(parts[0])
        # The stat line read by the outer shell: after "(name)", state then ppid then pgrp.
        tail = files.wrapper.read_text().rsplit(")", 1)
        group = int(tail[1].split()[2]) if len(tail) == 2 else None
        r5 = {"pid": wrapper_pid, "group": group}
    post = (_pids(files.post) or [None])[0]  # an empty file: kill's status not yet written
    reached = files.pre.exists()
    r2 = {"reached": reached, "status": post} if (not reached or post is not None) else None
    record = {
        "signal": sig, "linux": LINUX,
        "R1": {"written": written, "child": sleeper, "command": command},
        "R2": r2,
        "R3": {"trap_ran": files.trap.exists()},
        "R4": {"running": outer_rc is None, "status": outer_rc},
        "R5": r5,
        "R6": None,
        "R8": {"stdout": (stdout or b"").decode(errors="replace"), "stderr": (stderr or b"").decode(errors="replace")},
        "R9": {"load_start": load_start, "load_limit": real_load(), "to_marker": clock.since_start(files.marker),
               "to_kill": clock.since_start(files.pre)},
    }
    wrapper = r5["pid"] if r5 else None
    roles = {pid: role for pid, role in ((wrapper, "wrapper"), (command, "command"), (sleeper, "sleeper")) if pid}
    if LINUX and r5:
        adopter = orphan_adopter({outer.pid, wrapper, command, sleeper})
        adopters = {adopter} if adopter is not None else set()
        low = clock.start_ticks
        held: dict[int, int] = {}
        try:
            w = bound_read(wrapper, {outer.pid} | (adopters if outer_rc is not None else set()), low,
                           clock.ticks_at(files.wrapper) or low, held)
            c = {"identity": "dead"} if command is None else bound_read(
                command, {wrapper} | (adopters if w["identity"] == "dead" else set()), low,
                clock.ticks_at(files.marker) or low, held)
            s = {"identity": "dead"} if sleeper is None else bound_read(
                sleeper, {command} | (adopters if c["identity"] == "dead" else set()), low,
                clock.ticks_at(files.marker) or low, held)
            ps = _ps()
            # A confirmed process that has exited by now may have lost its number to another process before the
            # snapshot: its number is dropped from R7. One still alive here was alive throughout the snapshot.
            gone = sorted(pid for pid, handle in held.items() if _exited(handle))
        finally:
            for handle in held.values():
                os.close(handle)
        record["R6"] = {"wrapper": w, "command": c}
        record["adopter"] = adopter
        if gone:
            # Checked once the snapshot is taken: these exited before, during or just after it.
            record["gone_at_recheck"] = gone
        # No fact is kept from a pid whose identity is not confirmed, nor from a dead one's number, which the system
        # may already have handed to another process.
        refused = set(gone)
        for pid, seen in ((wrapper, w), (command, c), (sleeper, s)):
            if pid and seen["identity"] != "confirmed":
                refused.add(pid)
                if seen["identity"] == "not confirmed":
                    record.setdefault("not_confirmed", []).append(pid)
        record["R7"] = _select(ps, roles, wrapper if wrapper not in refused else None,
                               r5["group"] == wrapper, r5["group"], refused)
    else:
        record["R7"] = _select(_ps(), roles, wrapper, bool(r5) and r5["group"] == wrapper,
                               r5["group"] if r5 else None, set())
    return record


def classify_hang(record: dict) -> str:
    """A W4 hang record's cause class: the first row of this ordered list that matches. The class names where the cause
    is; it designs no fix. K1 to K6 are named causes; K7 to K10 are not (K7 and K8 are snapshots of one moment, K9 has
    two stories a snapshot cannot tell apart), and neither is K0, a capture that failed."""
    r6 = record.get("R6")
    if (any(record.get(f) is None for f in ("R1", "R2", "R3", "R4", "R5", "R7", "R8", "R9"))
            or (record["linux"] and r6 is None)
            or (record["linux"] and record["R5"]["group"] is None)  # D1: only off Linux is the group n/a
            or (r6 is not None and any(r6[w]["identity"] == "not confirmed" for w in ("wrapper", "command")))
            or _r9_incomplete(record)):
        return "K0"
    # A stopped process that is only a fellow member of the wrapper's group selects nothing.
    if any(p["state"].startswith("T") for p in record["R7"] if p["role"] != "group"):
        return "K1"
    if not record["R1"]["written"]:
        return "K2"
    if not record["R2"]["reached"]:
        return "K3"
    if record["R2"]["status"] != 0:
        return "K4"
    if record["R3"]["trap_ran"]:
        return "K5"
    if r6 is None:
        return "K6 to K9, not separable here"
    w, c = r6["wrapper"], r6["command"]
    w_alive, c_alive = w["identity"] == "confirmed", c["identity"] == "confirmed"
    sig, term = _bit(record["signal"]), _bit("TERM")
    # Pending is the union of the thread's set and the process's. A blocked set alone selects nothing: a signal that is
    # blocked need never have been sent.
    if w_alive and w["ign"] & sig:
        return "K6"
    if w_alive and (w["pnd"] | w["shd"]) & sig:
        return "K7"
    if c_alive and (c["pnd"] | c["shd"]) & term:
        return "K8"
    # K8 above already took a command holding TERM.
    if w_alive and w["cgt"] & sig and not (w["pnd"] | w["shd"]):
        return "K9"
    return "K10"


def _r9_incomplete(record: dict) -> bool:
    """R9 lacks a fact it must hold: either load, the marker's time when the marker was written, or the kill's time
    when the kill line was reached. A time is n/a only for an event that did not happen."""
    r9 = record["R9"]
    return (r9["load_start"] is None or r9["load_limit"] is None
            or (record["R1"]["written"] and r9["to_marker"] is None)
            or (record["R2"]["reached"] and r9["to_kill"] is None))


def _bit(sig: str) -> int:
    """The mask bit /proc/PID/status uses for a signal: bit n-1 for signal n."""
    return 1 << (signal.Signals["SIG" + sig].value - 1)


def _canned(sig: str = "INT") -> dict:
    """A complete Linux record that meets none of the classes K0 to K9, so it is K10: the marker was written, the kill
    returned 0, the trap did not run, and the wrapper and the command are alive, confirmed, stopped neither, and neither
    ignore, catch nor hold any signal."""
    def proc() -> dict:
        return {"identity": "confirmed", "state": "S", "ign": 0, "cgt": 0, "blk": 0, "pnd": 0, "shd": 0}
    return {
        "signal": sig, "linux": True,
        "R1": {"written": True, "child": 1003, "command": 1002},
        "R2": {"reached": True, "status": 0},
        "R3": {"trap_ran": False},
        "R4": {"running": True, "status": None},
        "R5": {"pid": 1001, "group": 1001},
        "R6": {"wrapper": proc(), "command": proc()},
        "R7": [{"pid": p, "ppid": pp, "pgid": 1001, "state": "S", "etime": "00:10", "comm": c, "role": r}
               for p, pp, c, r in ((1001, 1000, "bash", "wrapper"), (1002, 1001, "bash", "command"),
                                   (1003, 1002, "sleep", "sleeper"), (1004, 1001, "sleep", "descendant"))]
               + [{"pid": 1005, "ppid": 1, "pgid": 1001, "state": "S", "etime": "00:10", "comm": "sh", "role": "group"}],
        "R8": {"stdout": "", "stderr": "memory 00:00:00 start: ..."},
        "R9": {"load_start": 21.0, "load_limit": 22.0, "to_marker": 0.5, "to_kill": 0.6},
    }


def _role(record: dict, role: str) -> dict:
    return next(p for p in record["R7"] if p["role"] == role)


# One setter per class row of the ordered list: each makes the canned record meet that row's condition. "K7p" and "K8p"
# put the signal in the process-wide pending set instead of the thread's.
_MEETS = {
    "K0": lambda r: r.update(R9=None),
    "K1": lambda r: _role(r, "wrapper").update(state="T"),
    "K2": lambda r: r["R1"].update(written=False, child=None, command=None),
    "K3": lambda r: r["R2"].update(reached=False, status=None),
    "K4": lambda r: r["R2"].update(status=1),
    "K5": lambda r: r["R3"].update(trap_ran=True),
    "K6": lambda r: r["R6"]["wrapper"].update(ign=_bit(r["signal"])),
    "K7": lambda r: r["R6"]["wrapper"].update(pnd=_bit(r["signal"])),
    "K7p": lambda r: r["R6"]["wrapper"].update(shd=_bit(r["signal"])),
    "K8": lambda r: r["R6"]["command"].update(pnd=_bit("TERM")),
    "K8p": lambda r: r["R6"]["command"].update(shd=_bit("TERM")),
    "K9": lambda r: r["R6"]["wrapper"].update(cgt=_bit(r["signal"])),
}
# Pairs no real record can meet together: a kill status needs the kill line (K3, K4); a caught signal is neither
# ignored (K6) nor, for K9, pending in the wrapper (K7). The command's pending TERM (K8) can sit beside K9's wrapper,
# so that pair is checked: only the order keeps it K8.
_EXCLUSIVE = {("K3", "K4"), ("K6", "K9"), ("K7", "K9"), ("K7p", "K9")}


def _met(*classes: str) -> dict:
    record = _canned()
    for c in reversed(classes):  # the upper class last, so it is the one surely met
        _MEETS[c](record)
    return record


def classifier_rows() -> list[tuple[str, bool, str]]:
    """W16: the ordered list of classes, on canned records only (no timing)."""
    order = list(_MEETS)
    checks = [(c, (c,), c[:2]) for c in order] + [("K10", (), "K10")]
    # Every pair of rows a record can meet together, neighbours or not, must print the upper row.
    checks += [(f"{a}+{b}", (a, b), a[:2]) for i, a in enumerate(order) for b in order[i + 1:]
               if a[:2] != b[:2] and (a, b) not in _EXCLUSIVE]
    wrong = []
    for name, classes, want in checks:
        got = classify_hang(_met(*classes))
        if got != want:
            wrong.append(f"{name}: {got}, want {want}")
    out = [("W16 each class row, and each pair of rows met together, prints the upper class",
            not wrong, f"{len(wrong)} of {len(checks)} wrong: " + "; ".join(wrong))]
    # Facts that must select nothing: a stopped process that is only a member of the wrapper's group, and a signal
    # that is only blocked.
    quiet = _canned()
    _role(quiet, "group").update(state="T")
    quiet["R6"]["wrapper"].update(blk=_bit("INT"))
    quiet["R6"]["command"].update(blk=_bit("TERM"))
    got = classify_hang(quiet)
    out.append(("W16 a stopped group member and a blocked signal select nothing", got == "K10", f"got {got}"))
    # A process that has exited is a complete R6 answer, not a missing one, and its sets are n/a: a dead wrapper whose
    # last sets ignored and held the signal, beside a dead command that held TERM, is neither K0 nor K6 to K9.
    gone = _canned()
    sig = _bit(gone["signal"])
    gone["R6"]["wrapper"].update(identity="dead", ign=sig, pnd=sig, cgt=sig)
    gone["R6"]["command"].update(identity="dead", pnd=_bit("TERM"))
    got = classify_hang(gone)
    out.append(("W16 dead processes are an answer: not K0, and their sets select nothing", got == "K10", f"got {got}"))
    # K9 needs the wrapper to hold nothing pending, not merely not the signal sent.
    other = _met("K9")
    other["R6"]["wrapper"].update(shd=_bit("CHLD"))
    got = classify_hang(other)
    out.append(("W16 a caught signal beside another pending one is not K9", got == "K10", f"got {got}"))
    # The K0 forms: a fact missing, R6 missing on Linux, the wrapper's or the command's identity not confirmed.
    k0 = []
    for fact in ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9"):
        r = _canned()
        r[fact] = None
        k0.append((fact + " missing", r))
    for who in ("wrapper", "command"):
        r = _canned()
        r["R6"][who] = {"identity": "not confirmed"}
        k0.append((who + " identity not confirmed", r))
    r = _canned()
    r["R5"]["group"] = None
    k0.append(("R5 group missing on Linux", r))
    # R9's own facts: a load missing, or a time missing for an event that happened.
    for key in ("load_start", "load_limit", "to_marker", "to_kill"):
        r = _canned()
        r["R9"][key] = None
        k0.append(("R9 " + key + " missing", r))
    bad = [f"{n}: {got}" for n, r in k0 if (got := classify_hang(r)) != "K0"]
    out.append(("W16 every K0 form prints K0", not bad, "; ".join(bad)))
    # A time is n/a for an event that did not happen: no marker (K2), no kill line (K3); neither is K0.
    na = []
    for c, key in (("K2", "to_marker"), ("K3", "to_kill")):
        r = _met(c)
        r["R9"][key] = None
        if (got := classify_hang(r)) != c:
            na.append(f"{c} with {key} n/a: {got}")
    out.append(("W16 a time for an event that did not happen may be n/a", not na, "; ".join(na)))
    # R7 on a canned ps table: the walk goes through the named command to its stopped child outside the group (so the
    # record is K1), a lone member of the private group is listed, and a refused pid is listed by no route (as the
    # sleeper, as a descendant, or as a group member). No table at all is a missing R7.
    ps = "\n".join(" ".join(map(str, f)) for f in (
        (1001, 1000, 1001, "S", "00:10", "bash"), (1002, 1001, 1001, "S", "00:10", "bash"),
        (1003, 1002, 1001, "S", "00:10", "sleep"), (1006, 1002, 2000, "T", "00:10", "sleep"),
        (1007, 1, 1001, "S", "00:10", "sh"), (1008, 1002, 1001, "S", "00:10", "sleep"),
        (1009, 1, 1001, "S", "00:10", "sh")))
    listed = _select(ps, {1001: "wrapper", 1002: "command", 1003: "sleeper"}, 1001, True, 1001, {1003, 1008, 1009})
    roles = {p["pid"]: p["role"] for p in listed or []}
    want = {1001: "wrapper", 1002: "command", 1006: "descendant", 1007: "group"}
    stopped = _canned()
    stopped["R7"] = listed
    got = classify_hang(stopped) if listed else None
    out.append(("W16 R7 walks through the command, lists the group, never a refused pid; no table is missing",
                roles == want and got == "K1" and _select("", {}, None, False, None, set()) is None,
                f"roles {roles}, want {want}; class {got}"))
    # Off Linux R6 is n/a: K0 to K5 are still told apart, rows 7 to 10 are one answer.
    off = []
    for c, want in (("K5", "K5"), (None, "K6 to K9, not separable here")):
        r = _met(c) if c else _canned()
        r.update(linux=False, R6=None)
        r["R5"]["group"] = None  # n/a off Linux, never K0 there
        if (got := classify_hang(r)) != want:
            off.append(f"{c or 'none'}: {got}, want {want}")
    out.append(("W16 off Linux: R6 n/a is not K0, and K6 to K9 are one answer", not off, "; ".join(off)))
    return out
