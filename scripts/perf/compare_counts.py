# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Throwaway: compare the raw counts that count_calls.sh saved for each commit.

Usage: compare_counts.py DIR NAME...   DIR/NAME holds one commit's raw files.
       compare_counts.py --self-test
"""
import pathlib
import re
import sys
import tempfile

ROUNDS = (1, 2, 3)
# The test runner prints `test <name> ... ` in front of the line.
LINE = r"PER_CALL_COUNTS calls=(\d+) allocations=(\d+) bytes=(\d+)"


def one(pattern, text, what):
    found = re.findall(pattern, text, re.M)
    if len(found) != 1:
        sys.exit(f"{what}: {len(found)} matches, not one")
    return found[0]


def read(folder):
    """(allocations, bytes, instructions) of one call, one value per round."""
    rows = []
    for n in ROUNDS:
        calls, allocations, size = map(int, one(LINE, (folder / f"plain-{n}.log").read_text(), f"{folder}: plain-{n}"))
        totals = []
        for count in (100, 1100):
            name = f"callgrind-{n}-{count}"
            logged = one(LINE, (folder / f"{name}.log").read_text(), f"{folder}: {name}.log")
            if int(logged[0]) != count:
                sys.exit(f"{folder}: {name} served {logged[0]} calls")
            text = (folder / f"{name}.out").read_text(errors="replace")
            # The file's own sum over everything it lists, written once at its end.
            totals.append(int(one(r"^totals: *(\d+)$", text, f"{folder}: {name}.out")))
        rows.append((allocations / calls, size / calls, (totals[1] - totals[0]) / 1000))
    return list(zip(*rows))


def compare(root, names):
    tools = {name: (root / name / "toolchain.txt").read_text() for name in names}
    if len(set(tools.values())) != 1:
        sys.exit(f"the builds differ in toolchain or features: {tools}")
    print(tools[names[0]])
    before = None
    for name in names:
        print(name, (root / name / "commit.txt").read_text().strip())
        rows = read(root / name)
        for k, what in enumerate(("allocations", "bytes", "instructions")):
            middle = sorted(rows[k])[1]
            change = "" if before is None else f"   against the one before: {middle - before[k]:+.1f}"
            print(f"  {what:13} {middle:12.1f}   rounds {[round(v, 1) for v in rows[k]]}{change}")
        before = [sorted(r)[1] for r in rows]


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for name, each in (("base", 50), ("one", 40)):
            folder = root / name
            folder.mkdir()
            (folder / "toolchain.txt").write_text("rustc\n")
            (folder / "commit.txt").write_text(name)
            prefix = "\nrunning 1 test\ntest gateway::server::x::per_call_counts ... "
            end = "\nok\n\ntest result: ok. 1 passed\n"
            for n in ROUNDS:
                (folder / f"plain-{n}.log").write_text(
                    f"{prefix}PER_CALL_COUNTS calls=1000 allocations={each * 1000} bytes=9000{end}")
                for count in (100, 1100):
                    log = f"{prefix}PER_CALL_COUNTS calls={count} allocations=1 bytes=1{end}"
                    (folder / f"callgrind-{n}-{count}.log").write_text(log)
                    (folder / f"callgrind-{n}-{count}.out").write_text(
                        f"events: Ir\nsummary: {7000 + each * count}\n\nfn=(1)\ntotals: {7000 + each * count}\n")
            assert read(folder) == [(each,) * 3, (9,) * 3, (each,) * 3], read(folder)
        compare(root, ["base", "one"])


if sys.argv[1:] == ["--self-test"]:
    self_test()
else:
    compare(pathlib.Path(sys.argv[1]), sys.argv[2:])
