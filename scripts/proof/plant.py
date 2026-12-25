#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Plant faults in a throwaway copy of crates/gateway-access and run the proof.

A proof that still passes with a fault in the code is worth nothing for that
fault. This never touches the working tree.

    plant.py published          put the fixed, published access bugs back, one
                                at a time; every one must make the proof fail
    plant.py sweep [N] [SEED]   plant N small faults (default 60) picked from
                                every place one fits, one at a time, and print
                                how many the proof caught and which it missed

No test runs: only the proof decides. A fault that no longer compiles is not
counted.
"""

import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "crates/gateway-access"
sys.path.insert(0, str(Path(__file__).parent))
from contracts import split_ghost  # noqa: E402

# (name, file, text as it is, text with the bug back)
PUBLISHED = [
    (
        "GHSA-vx6f-j6gr-v958: a tool request that overlaps nothing becomes every tool",
        "exchange.rs",
        "    if tools.is_empty() && !ask.tools.is_empty() {\n        return Err(IssueRefusal::NoTool);\n    }\n",
        "",
    ),
    (
        "GHSA-vx6f-j6gr-v958: a backend request that overlaps nothing still gets a token",
        "exchange.rs",
        "    if backends.is_empty() {\n        return Err(IssueRefusal::NoBackend);\n    }\n",
        "",
    ),
    (
        "GHSA-v6p4-fhpp-5mpc: an address decides without having been verified",
        "identity.rs",
        "        facts.opted_in && facts.verified\n    }\n}\n\n/// Whether the address",
        "        facts.opted_in\n    }\n}\n\n/// Whether the address",
    ),
    (
        "GHSA-v6p4-fhpp-5mpc: a rule that needs an address is judged without a trusted one",
        "identity.rs",
        "        return RuleVerdict::Stop;\n",
        "        return RuleVerdict::Match;\n",
    ),
    (
        "GHSA-89h6-rm4x-9rw7: a caller with no credential is an admin when authentication is off",
        "admin.rs",
        "        Credential::AuthOff | Credential::PublicPath => false,\n"
        "        Credential::LocalOperator",
        "        Credential::PublicPath => false,\n"
        "        Credential::AuthOff | Credential::LocalOperator",
    ),
    (
        "GHSA-89h6-rm4x-9rw7: a rebound name reaches a loopback gateway",
        "browser.rs",
        "        None => facts.bind_is_loopback && facts.loopback,\n",
        "        None => facts.bind_is_loopback,\n",
    ),
]

SWAPS = [
    (r"&&", "||"), (r"\|\|", "&&"), (r"==", "!="), (r"!=", "=="),
    (r"(?<![-=<>])<(?!=)(?= )", "<="), (r"<=", "<"), (r"(?<![-=])>(?!=)(?= \w)", ">="), (r"\btrue\b", "false"),
    (r"\bfalse\b", "true"), (r"!(?=[a-z])", ""), (r"\bSome\(i\)", "None"), (r"\+= 1", "+= 2"),
    (r"\ballowed_tools\b", "denied_tools"), (r"\bdeny\b", "allow"), (r"\ballow\b", "deny"),
    (r"\bserver\b", "tool"), (r"\bNone => false", "None => true"), (r"\bemail\b", "domain"),
    (r"\bbackends\b", "tools"), (r"let mut i = 0", "let mut i = 1"),
]


def judge(fault: tuple[str, str, str]) -> str:
    """`caught`, `missed` or `unbuildable` for one changed file of the crate."""
    _, file, text = fault
    with tempfile.TemporaryDirectory(prefix="gateway-proof-") as scratch:
        copy = Path(scratch) / "crate"
        shutil.copytree(CRATE, copy)
        (copy / "src" / file).write_text(text)
        run = subprocess.run([str(ROOT / "scripts/proof/verify.sh"), str(copy)],
                             capture_output=True, text=True, check=False)
    if run.returncode == 0:
        return "missed"
    said = run.stdout + run.stderr
    # Only the prover's own verdict counts as a catch, never a compile error.
    return "caught" if re.search(r"verification results:: \d+ verified, [1-9]\d* errors", said) else "unbuildable"


def places() -> list[tuple[str, str, str]]:
    found = []
    for path in sorted((CRATE / "src").glob("*.rs")):
        if path.stem in ("proof", "witnesses", "lib"):
            continue
        lines = path.read_text().splitlines()
        depth = 0
        for number, line in split_ghost(path.read_text())[0]:
            stripped = line.strip()
            if stripped.startswith(("#[", "#!")) or depth:
                depth += line.count("(") - line.count(")") + line.count("[") - line.count("]")
                continue
            if stripped.startswith(("//", "use ", "pub mod", "assert", "pub fn", "fn ", "pub struct", "pub enum")):
                continue
            if re.fullmatch(r"(pub )?\w+: [\w<>&'\[\] ,()]+,", stripped) and "(" not in stripped:
                continue
            for pattern, new in SWAPS:
                for hit in re.finditer(pattern, line):
                    changed = lines.copy()
                    changed[number - 1] = line[:hit.start()] + new + line[hit.end():]
                    label = f"{path.name}:{number}: `{stripped}` -> `{changed[number - 1].strip()}`"
                    found.append((label, path.name, "\n".join(changed) + "\n"))
    return found


def published() -> int:
    faults = []
    for name, file, old, new in PUBLISHED:
        text = (CRATE / "src" / file).read_text()
        if text.count(old) != 1:
            print(f"plant.py: {name}: its place in {file} has moved; update PUBLISHED", file=sys.stderr)
            return 2
        faults.append((name, file, text.replace(old, new)))
    failed = 0
    for fault in faults:
        verdict = judge(fault)
        failed += verdict != "caught"
        print(f"{verdict:12} {fault[0]}", flush=True)
    return 1 if failed else 0


def sweep(count: int, seed: int) -> int:
    faults = places()
    random.Random(seed).shuffle(faults)
    tally = {"caught": 0, "missed": 0, "unbuildable": 0}
    with ThreadPoolExecutor(2) as pool:
        for start in range(0, len(faults), 2):
            if tally["caught"] + tally["missed"] >= count:
                break
            batch = faults[start:start + 2]
            for fault, verdict in zip(batch, pool.map(judge, batch)):
                tally[verdict] += 1
                if verdict == "missed":
                    print(f"missed       {fault[0]}", flush=True)
    print(f"{tally['caught']} caught, {tally['missed']} missed, {tally['unbuildable']} did not build "
          f"(of {len(faults)} places)")
    return 0


def control() -> None:
    """The unchanged crate must pass, or every fault below would look caught."""
    if judge(("nothing", "admin.rs", (CRATE / "src/admin.rs").read_text())) != "missed":
        sys.exit("plant.py: the proof does not hold for the crate as it is")


if __name__ == "__main__":
    if sys.argv[1:2] in (["published"], ["sweep"]):
        control()
    if sys.argv[1:2] == ["published"]:
        sys.exit(published())
    if sys.argv[1:2] == ["sweep"]:
        more = [int(a) for a in sys.argv[2:4]]
        sys.exit(sweep(*(more + [60, 7][len(more):])))
    sys.exit(__doc__)
