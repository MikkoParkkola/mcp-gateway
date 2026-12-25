# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fixture scripts for the compile-cgroup tests: the filesystem emulator wrapper and the child
process it runs. test_compile_cgroup.py imports both."""

# This is a filesystem emulator, not a gate: it never calculates a verdict,
# converts counters, returns CMD's status, or prints a compile-cgroup record.
WRAPPER = r'''
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

base = Path(os.environ["CG_FIXTURE"])
cfg = json.loads((base / "config.json").read_text())
name = Path(sys.argv[0]).name
args = sys.argv[1:]
root = base / "cgroups"

def event(value):
    with (base / "events").open("a") as stream:
        stream.write(value + "\n")

def put(path, value):
    if value is not None:
        path.write_text(str(value) + "\n")

if name == "sudo":
    with (base / "sudo.jsonl").open("a") as stream:
        stream.write(json.dumps(args) + "\n")
    os.execvp(args[0], args)  # Exercise delegation without real privileges.
if name == "getconf" and args == ["PAGESIZE"]:
    if cfg["getconf"] is None:
        sys.exit(1)
    print(cfg["getconf"])
    sys.exit(0)

if name == "mkdir":
    targets = [Path(a) for a in args if not a.startswith("-")]
    groups = [p for p in targets if p.parent == root and p.name.startswith("covpart-")]
    if groups and cfg["setup_delay"]:
        (base / "setup-ready").touch()
        deadline = time.monotonic() + cfg["setup_limit"]
        while base.exists() and not (base / "setup-release").exists():
            if time.monotonic() >= deadline:
                print("fixture: setup was never released", file=sys.stderr)
                sys.exit(1)
            time.sleep(cfg["setup_poll"])
    if groups and not (root.stat().st_mode & stat.S_IWUSR):
        print("fixture: cgroup root is not writable", file=sys.stderr)
        sys.exit(1)
    result = subprocess.run([cfg["real"][name], *args])
    if result.returncode == 0:
        for group in groups:
            event("create:" + group.name)
            (base / "group").write_text(str(group))
            (group / "cgroup.controllers").write_text(cfg["controllers"])
            (group / "cgroup.procs").write_text("")
            if cfg["move_fails"]:
                (group / "cgroup.procs").chmod(0o400)
            if cfg["kill_exists"]:
                (group / "cgroup.kill").write_text("")
            if cfg["peak_exists"]:
                (group / "memory.peak").write_text("unsettled\n")
            put(group / "memory.stat", cfg["memstat"])
            put(group / "memory.pressure", cfg["pressure"])
            if cfg["remove_fails"]:
                (group / "child").mkdir()
    sys.exit(result.returncode)

group_file = base / "group"
group = Path(group_file.read_text()) if group_file.exists() else None
if name == "tee":
    if str(root / "cgroup.subtree_control") in args and cfg["subtree_fails"]:
        sys.exit(1)
    if group is not None and str(group / "cgroup.kill") in args and cfg["kill_fails"]:
        sys.exit(1)
state_file = base / "state.json"
state = json.loads(state_file.read_text()) if state_file.exists() else {"killed": False, "polls": 0}
if group is not None:
    kill = group / "cgroup.kill"
    if kill.exists() and kill.read_text().strip() == "1" and not state["killed"]:
        state["killed"] = True
        event("kill:1")

mapped = {"/proc/meminfo": str(base / "meminfo"),
          "/proc/pressure/memory": str(base / "pressure")}
args = [mapped.get(a, a) for a in args]
reads = {str(base / "vmstat"): "vmstat", str(base / "meminfo"): "meminfo",
         str(base / "pressure"): "pressure", str(root / "cgroup.controllers"): "root-controllers"}
if group is not None:
    reads.update({str(group / "cgroup.procs"): "procs",
                  str(group / "memory.peak"): "peak",
                  str(group / "cgroup.controllers"): "controllers",
                  str(group / "memory.stat"): "memstat",
                  str(group / "memory.pressure"): "pressure"})
paths = set(args)
# Also observe commands such as `wc -l < cgroup.procs`.
if name in ("cat", "awk", "sed", "grep", "wc", "head", "tail", "cut"):
    incoming = os.fstat(0)
    for path in reads:
        try:
            info = os.stat(path)
        except FileNotFoundError:
            continue
        if (info.st_dev, info.st_ino) == (incoming.st_dev, incoming.st_ino):
            paths.add(path)
    for path, label in reads.items():
        if path not in paths:
            continue
        if label == "procs" and state["killed"]:
            if cfg["procs_fails"]:
                event("unreadable:procs")
                sys.exit(1)
            state["polls"] += 1
            event("poll:" + str(state["polls"]))
            if cfg["empty_after"] is not None and state["polls"] >= cfg["empty_after"]:
                (group / "cgroup.procs").write_text("")
                if not state.get("settled"):
                    state["settled"] = True
                    # Premature peak reads find invalid data; final vmstat
                    # reads find invalid counters. Only post-kill draining
                    # publishes the measured values, synchronously with a poll.
                    put(group / "memory.peak", cfg["peak"])
                    (base / "vmstat").write_text(cfg["after"])
                    event("empty")
        else:
            phase = "after-kill" if state["killed"] else "before-kill"
            event("read:" + label + ":" + phase)
state_file.write_text(json.dumps(state))

if name == "rmdir" and group is not None and str(group) in args:
    event("rmdir")
    if (group / "cgroup.procs").read_text().strip():
        print("fixture: cgroup still populated", file=sys.stderr)
        sys.exit(1)
    # Only the kernel's pseudo-files disappear automatically. A real child
    # directory remains and makes real rmdir fail (G10c).
    for path in group.iterdir():
        if path.is_file():
            path.unlink()
os.execv(cfg["real"][name], [cfg["real"][name], *args])
'''

CHILD = r'''
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

base = Path(os.environ["CG_FIXTURE"])
cfg = json.loads((base / "config.json").read_text())
group_file = base / "group"
group = Path(group_file.read_text()) if group_file.exists() else None
moved = (group / "cgroup.procs").read_text() if group is not None else ""
(base / "command.json").write_text(json.dumps({"pid": os.getpid(), "moved": moved,
                                              "argv": sys.argv[1:]}))

def finish():
    if group is not None:
        (group / "cgroup.procs").write_text("".join(
            str(900000001 + index) + "\n" for index in range(cfg["leftovers"])))
    (base / "vmstat").write_text("pswpin unsettled\npswpout unsettled\n")
    with (base / "events").open("a") as stream:
        stream.write("cmd:return\n")

if cfg["mode"] in ("signal", "descendant"):
    grandchild = None
    if cfg["mode"] == "descendant":
        grandchild = subprocess.Popen([sys.executable, "-c",
                                      f"import time; time.sleep({cfg['grandchild_sleep']})"])
        (base / "grandchild").write_text(str(grandchild.pid))
    def receive(number, frame):
        (base / "signal").write_text(signal.Signals(number).name)
        if grandchild is not None:
            # Reap the grandchild so a zombie cannot masquerade as a survivor.
            grandchild.wait()
        finish()
        sys.exit(cfg["signal_status"] if cfg["signal_status"] is not None else 128 + number)
    signal.signal(signal.SIGTERM, receive)
    signal.signal(signal.SIGINT, receive)
    signal.signal(signal.SIGHUP, receive)
    (base / "ready").write_text("ready\n")
    while True:
        time.sleep(cfg["child_poll"])
finish()
if cfg["mode"] == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
sys.exit(cfg["status"])
'''
