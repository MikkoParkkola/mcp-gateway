#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Throwaway: how long hdiutil refuses, and what it lists after a detach.

Usage: measure_image_busy.py <minutes with one worker> <minutes with three>
Every round is create, attach, a few files, detach, as a preview does them.
A round that is not ordinary prints one JSON line; the numbers come last.
"""

import json
import os
import plistlib
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

TOOL = "/usr/bin/hdiutil"
TRIES = 3
LOOK = 10.0  # how long the product looks for proof, in seconds
LOCK = threading.Lock()
SEEN: dict[str, list] = {}


def run(*args):
    """Exit status, output, error text and seconds of one hdiutil call."""
    began = time.monotonic()
    done = subprocess.run(
        [TOOL, *map(str, args)], stdin=subprocess.DEVNULL, capture_output=True, check=False
    )
    said = done.stderr.decode(errors="replace").strip()
    return done.returncode, done.stdout, said, round(time.monotonic() - began, 3)


def note(key, value):
    with LOCK:
        SEEN.setdefault(key, []).append(value)


def tell(**what):
    with LOCK:
        print(json.dumps(what), flush=True)


def disk_of(image):
    """The image's whole disk as listed; '' when not listed, None if unread."""
    status, out, _, _ = run("info", "-plist")
    if status != 0:
        return None
    for entry in plistlib.loads(out).get("images", []):
        if entry.get("image-path") == str(image):
            names = [e.get("dev-entry", "") for e in entry.get("system-entities", [])]
            return min(filter(None, names), key=len, default="listed without a disk")
    return ""


def after_detach(folder, disk):
    """What the first look after a good detach shows, and when each is gone."""
    image, mount = folder / "home.sparseimage", folder / "mnt"
    began = time.monotonic()
    first, gone = None, {}
    while True:
        looked = round(time.monotonic() - began, 3)
        listed = disk_of(image)
        now = {
            "mounted": os.path.ismount(mount),
            "listed": listed != "",
            "node": os.path.exists(disk),
        }
        first = first or now
        for what, there in now.items():
            if there:
                gone.pop(what, None)
            else:
                gone.setdefault(what, looked)
        if not any(now.values()) or looked > LOOK:
            return first, {what: gone.get(what, "never") for what in now}


def detach(folder, disk, where):
    """Up to ten plain tries a second apart, then one by force."""
    for attempt in range(1, 12):
        force = ["-force"] if attempt == 11 else []
        status, _, said, took = run("detach", *force, disk)
        note(f"{where}: detach seconds", took)
        if status == 0:
            first, gone = after_detach(folder, disk)
            for what, there in first.items():
                note(f"{where}: {what} at the first look", there)
            if any(first.values()):
                tell(at=where, after_good_detach=first, gone_after=gone, attempt=attempt)
            return True
        note(f"{where}: detach refused", said)
        tell(at=where, detach_refused=said, seconds=took, attempt=attempt)
        time.sleep(1)
    return False


def clean_failed(folder, where):
    """The product's cleanup of a refused step; seconds, and what it found."""
    began = time.monotonic()
    image = folder / "home.sparseimage"
    while True:
        disk = disk_of(image)
        if disk or time.monotonic() - began > LOOK:
            break
        time.sleep(1)
    found = bool(disk)
    freed = detach(folder, disk, f"{where} cleanup") if disk else disk == ""
    return round(time.monotonic() - began, 3), found, freed


def create(folder):
    kind = "create -size 1g -type SPARSE -fs APFS -volname mcp-preview".split()
    return run(*kind, folder / "home.sparseimage")


def attach(folder):
    options = "-nobrowse -noautoopen -owners on -mountpoint".split()
    return run("attach", *options, folder / "mnt", folder / "home.sparseimage")


def one_round(base, where, number):
    began = time.monotonic()
    for attempt in range(1, TRIES + 1):
        folder = base / where[0] / f"{number}-{attempt}"
        (folder / "mnt").mkdir(parents=True)
        step, (status, out, said, took) = "create", create(folder)
        if status == 0:
            note(f"{where}: create seconds", took)
            step, (status, out, said, took) = "attach", attach(folder)
        if status == 0:
            note(f"{where}: attach seconds", took)
            break
        cleaned, found, freed = clean_failed(folder, where)
        note(f"{where}: {step} refused", said)
        tell(
            at=where, round=number, attempt=attempt, refused=step, said=said, seconds=took,
            image_file=(folder / "home.sparseimage").exists(), left_attached=found,
            cleanup_seconds=cleaned, cleaned=freed,
            since_round_began=round(time.monotonic() - began, 3),
        )
        time.sleep(1)
    else:
        note(f"{where}: rounds with no home after {TRIES} tries", number)
        return
    if attempt > 1:
        note(f"{where}: worked at try", attempt)
        tell(at=where, round=number, worked_at_try=attempt,
             since_round_began=round(time.monotonic() - began, 3))
    for i in range(50):
        (folder / "mnt" / str(i)).write_bytes(b"x" * 20000)
    if detach(folder, out.split()[0].decode(), where):
        (folder / "home.sparseimage").unlink(missing_ok=True)


def worker(base, where, name, end):
    number = 0
    while time.monotonic() < end:
        number += 1
        one_round(base, where, f"{name}{number}")
        note(f"{where}: rounds", 1)


def load(base, stop):
    """Every core busy, and 16 MB written to the disk five times a second."""
    busy = [
        subprocess.Popen(["/usr/bin/yes"], stdout=subprocess.DEVNULL)
        for _ in range(os.cpu_count() or 3)
    ]
    while not stop.wait(0.2):
        (base / "load").write_bytes(os.urandom(1 << 24))
    for one in busy:
        one.kill()
        one.wait()


def main():
    base = Path(os.path.realpath(tempfile.mkdtemp(dir=os.environ.get("RUNNER_TEMP"))))
    stop = threading.Event()
    loading = threading.Thread(target=load, args=(base, stop))
    loading.start()
    try:
        for workers, minutes in ((1, sys.argv[1]), (3, sys.argv[2])):
            end = time.monotonic() + 60 * float(minutes)
            threads = [
                threading.Thread(target=worker, args=(base, f"{workers} at once", name, end))
                for name in "abc"[:workers]
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
    finally:
        stop.set()
        loading.join()
    for key in sorted(SEEN):
        got = SEEN[key]
        if key.endswith("seconds"):
            got = sorted(got)
            middle, high = got[len(got) // 2], got[int(len(got) * 0.99)]
            print(f"SUM {key}: n={len(got)} median={middle} p99={high} max={got[-1]}")
        else:
            print(f"SUM {key}: {({str(g): got.count(g) for g in got}) if len(got) else 0}")


if __name__ == "__main__":
    main()
