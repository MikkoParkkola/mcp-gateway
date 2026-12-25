#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Can a preview bring a foreign file into a home that is an ordinary folder?

Runs probe.c once per case and call: outside the sandbox (the control), then
under the fetch profile and the run profile, which the gateway's own helper
builds. Throwaway measurement, never merged.

Usage: measure.py GATEWAY PROBE NODE
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GATEWAY, PROBE, NODE = (str(Path(p).resolve()) for p in sys.argv[1:4])
CALLS = ("link", "linkat", "clonefile", "rename")
RUN_PROBE = "const a = process.argv.slice(1); require('child_process').spawnSync(a[0], a.slice(1), {stdio: 'inherit'})"
PLANTED = "planted\n"
limit = int(subprocess.check_output(["/usr/sbin/sysctl", "-n", "kern.maxprocperuid"])) - 257

root = Path(tempfile.mkdtemp(prefix="links-")).resolve()
home, trust, protected = root / "home", root / "home/.trust", root / "protected"
for folder in (trust, protected, root / "outside"):
    folder.mkdir(parents=True)
probe = home / "probe"
shutil.copy2(PROBE, probe)
user = Path(tempfile.mkdtemp(prefix="links-", dir=Path.home())).resolve()
keg = Path(NODE).parent.parent
CASES = {
    "forbidden: another temporary folder": root / "outside/planted",
    "forbidden: the user's home": user / "planted",
    "read only: Homebrew's node folder": keg / "planted",
    "read only: the trust folder in the home": trust / "planted",
    "allowed: the preview's own file": home / "own",
}


def plant(at: Path) -> None:
    at.unlink(missing_ok=True)
    at.write_text(PLANTED)
    at.chmod(0o444)


def after(at: Path) -> str:
    if not at.exists():
        return "GONE"
    return "unchanged" if at.read_text() == PLANTED else "CHANGED"


def under(phase: str, call: list[str]) -> subprocess.CompletedProcess:
    if phase == "no sandbox":
        return subprocess.run(call, capture_output=True, text=True, cwd=home)
    fetch = phase == "fetch"
    plan = json.dumps({
        "target": [NODE, "-e", RUN_PROBE, *call],
        "env": [["PATH", "/usr/bin:/bin"], ["HOME", str(home)]],
        "mark": "links", "cpu": 30, "processes": limit,
        "profile": {"home": str(home), "protected": [str(protected)], "trust": str(trust),
                    **({"proxy": 9} if fetch else {})},
    })
    return subprocess.run([GATEWAY, "__preview-sandbox", "-" if fetch else plan],
                          input=plan if fetch else "", capture_output=True, text=True)


devices = {str(at.parent): os.stat(at.parent).st_dev for at in CASES.values()}
print("devices:", devices)
print("one volume:", len(set(devices.values())) == 1)
failed = len(set(devices.values())) != 1
for phase in ("no sandbox", "fetch", "run"):
    print(f"\n=== {phase} ===")
    for name, source in CASES.items():
        print(name)
        for call in CALLS:
            plant(source)
            to = home / "in"
            to.unlink(missing_ok=True)
            done = under(phase, [str(probe), call, str(source), str(to)])
            print(f"  {call:9} {done.stdout.strip()} source={after(source)} {done.stderr.strip()}")
            # A probe that never spoke, or a control that failed, proves nothing.
            spoke = f"{call}=" in done.stdout
            must_work = phase == "no sandbox" or name.startswith("allowed")
            if not spoke or (must_work and f"{call}=ok" not in done.stdout):
                print("  ^ NOT A MEASUREMENT")
                failed = True
for at in CASES.values():
    at.unlink(missing_ok=True)
shutil.rmtree(user)
shutil.rmtree(root)
sys.exit(1 if failed else 0)
