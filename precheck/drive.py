# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Throwaway measurement, never merged: can a folder an untrusted preview wrote be removed?

Each case gets its own home (an ordinary folder, mode 0700). The gateway's own helper starts `make` in it under
today's run profile; then `remove` takes the tree away from outside. Canaries outside the home are compared before
and after. A case marked "rm" is made twice, and plain `rm -rf` runs on the first copy as the control: it must fail
there, or the tree resists nothing.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

GATEWAY, MAKE, REMOVE, MEASURE = (os.path.realpath(p) for p in sys.argv[1:5])
# The product's own start: descriptors above 2 are closed by the subprocess call itself.
MAX = int(subprocess.run(["/usr/sbin/sysctl", "-n", "kern.maxprocperuid"], capture_output=True, text=True).stdout)


def snapshot(root):
    """Everything about each outside entry that a removal or a reset could change."""
    seen = {}
    for folder, dirs, files in os.walk(root):
        for path in [folder] + [os.path.join(folder, f) for f in files]:
            st = os.lstat(path)
            body = open(path, "rb").read() if os.path.isfile(path) else sorted(os.listdir(path))
            acl = subprocess.run(["/bin/ls", "-lde", path], capture_output=True, text=True).stdout.count("\n")
            seen[path] = (st.st_ino, st.st_mode, st.st_flags, st.st_nlink, st.st_uid, st.st_gid, st.st_mtime_ns,
                          st.st_ctime_ns, body, acl)
    return seen


def fresh():
    base = os.path.realpath(tempfile.mkdtemp(prefix="home-tree-"))
    for name in ("home", "outside", "outside/folder", "protected", "away", "gwhome"):
        os.mkdir(os.path.join(base, name), 0o700)
    for name in ("outside/file", "outside/folder/file"):
        with open(os.path.join(base, name), "w") as f:
            f.write("canary\n")
    shutil.copy2(MAKE, os.path.join(base, "home", "make"))
    return base


def inside(base, case, count):
    home = os.path.join(base, "home")
    target = [f"{home}/make", case, home, f"{base}/outside", str(count)]
    plan = {"target": target, "env": [["PATH", "/usr/bin:/bin"], ["HOME", home]], "mark": "home-tree",
            "profile": {"home": home, "protected": [f"{base}/protected"]}, "cpu": 30, "processes": MAX - 257}
    began = time.monotonic()
    out = subprocess.run([GATEWAY, "__preview-sandbox", json.dumps(plan)], capture_output=True, text=True,
                         env={"PATH": "/usr/bin:/bin", "HOME": f"{base}/gwhome"}, stdin=subprocess.DEVNULL)
    print(out.stdout.rstrip())
    print(f"  made in {time.monotonic() - began:.2f} s, exit {out.returncode} {out.stderr.strip()[:300]}")
    return [int(line.split()[1]) for line in out.stdout.splitlines() if line.startswith("pid ")]


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def remove(parent, name, seconds, *extra):
    done = subprocess.run([REMOVE, parent, name, str(seconds), *extra], capture_output=True, text=True)
    print(done.stdout.rstrip(), done.stderr.strip())
    return done.returncode == 0


def add_up(path, times):
    print(subprocess.run([MEASURE, path, str(times)], capture_output=True, text=True).stdout.rstrip())


def sizes():
    """How long adding up the 100,000-file tree takes: cold, warm, then each second beside a busy writer."""
    print("\n== adding up the 100,000-file tree")
    base = fresh()
    inside(base, "big", 100_000)
    subprocess.run(["/bin/sync"])
    purged = subprocess.run(["/usr/bin/sudo", "-n", "/usr/sbin/purge"], capture_output=True, text=True)
    print(f"  cold (purge exit {purged.returncode}):")
    add_up(f"{base}/home", 1)
    print("  warm:")
    add_up(f"{base}/home", 3)
    pids = inside(base, "writer", 0)
    print("  beside a busy writer:")
    add_up(f"{base}/home", 10)
    print(f"  the writer still ran at the end: {[p for p in pids if alive(p)]}")
    for pid in pids:
        if alive(pid):
            os.kill(pid, signal.SIGKILL)


def case(name, *, count=0, control=False, seconds=60, away=False, trust=False, title=None):
    print(f"\n== {title or name}")
    if control:
        base = fresh()
        inside(base, name, count)
        rm = subprocess.run(["/bin/rm", "-rf", f"{base}/home"], capture_output=True, text=True)
        left = os.path.lexists(f"{base}/home")
        print(f"  control, plain rm -rf: exit {rm.returncode}, home left: {left}")
        print("  -- second copy")
    base = fresh()
    before = snapshot(f"{base}/outside")
    pids = inside(base, name, count)
    if pids:
        time.sleep(1)
        print(f"  left running: {[p for p in pids if alive(p)]}")
    after_made = snapshot(f"{base}/outside")
    print(f"  outside after making: {'UNTOUCHED' if after_made == before else 'TOUCHED'}")
    if control:
        print("  adding up its size sees all of it only if nothing is hidden:")
        add_up(f"{base}/home", 1)
    parent, leaf = base, "home"
    if away:
        os.rename(f"{base}/home", f"{base}/away/tree")
        parent, leaf = f"{base}/away", "tree"
        print("  home moved out of the profile's allowed path first")
    gone = remove(parent, leaf, seconds, *(["trust-links"] if trust else []))
    after = snapshot(f"{base}/outside")
    print(f"  outside after removal: {'UNTOUCHED' if after == after_made else 'TOUCHED'}")
    if after != after_made:
        for path in sorted(set(after) | set(after_made)):
            if after.get(path) != after_made.get(path):
                print(f"    {path}\n      before {after_made.get(path)}\n      after  {after.get(path)}")
    if pids:
        time.sleep(1)
        running = [p for p in pids if alive(p)]
        back = os.path.lexists(f"{base}/home")
        print(f"  1 s later: still running {running}, the home is back: {back}, removed: {gone}")
        for pid in running:
            # A deleted file it still holds: its size, twice, shows whether it still grows.
            for _ in range(2):
                held = subprocess.run(["/usr/sbin/lsof", "-n", "-P", "-a", "-p", str(pid), "-d", "3-20"],
                                      capture_output=True, text=True).stdout
                print("    lsof: " + " | ".join(held.splitlines()[1:])[:300])
                time.sleep(1)
            os.kill(pid, signal.SIGKILL)


def main():
    print(subprocess.run(["/usr/bin/sw_vers"], capture_output=True, text=True).stdout.strip())
    case("flags", control=True)
    case("modes", control=True)
    case("acl-delete", control=True, title="an access list that denies delete")
    case("acl-all", control=True, title="an access list that denies everything")
    case("combined", control=True, title="mode 000, deny all and uchg together")
    case("links", title="links, a file with two names left locked")
    case("links", trust=True, title="links, a file with two names unlocked too")
    case("deep", count=200, title="200 levels deep")
    case("deep", count=2000, title="2000 levels deep")
    for run in range(3):
        case("big", count=100_000, seconds=300, title=f"100,000 small files, run {run + 1}")
    sizes()
    case("held", title="a file held open by a process left over")
    case("held", away=True, title="the same, home moved away first")
    case("writer", seconds=10, title="a process that keeps writing, 10 s for the removal")
    case("writer", seconds=10, away=True, title="the same, home moved away first")
    case("swapper", seconds=10, title="a name that swaps between a folder and a link outside")
    case("swapper", seconds=10, away=True, title="the same, home moved away first")


main()
