#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Refuse a function in crates/gateway-access that the proof would skip.

The verifier checks a function only when it carries a contract, and says
nothing about one that does not. This reads the crate's source and fails on:

- a function outside a `verus!` block with no `verus_spec` attribute;
- an attribute that switches checking off for an item;
- code that exists in a normal build but not under the verifier, or the other
  way round, beyond the few known places;
- a module the crate root does not name.

    contracts.py [CRATE_DIR]     check
    contracts.py --count [DIR]   print code lines proved and lines of contract
"""

import re
import sys
from pathlib import Path

ESCAPES = ("external_body", "external_fn_specification", "verifier::external", "assume(", "admit(",
           "assume_specification", "exec_allows_no_decreases_clause")
# `#[cfg(not(verus_only))]` may guard only these lines: a redacted Debug, a
# marker field, its value, and a drop of clearances that only the prover reads.
# The reverse: `#[cfg(verus_only)]` may add ghost code, never code that runs.
PROVER_ONLY = ("use ", "verus!", "proof!", "proof_decl!", "mod proof;", "mod witnesses;", "asked: Ghost<",
               "grounds: Ghost<", "asked: verus_exec_expr!(Ghost(", "grounds: verus_exec_expr!(Ghost(",
               "admitted: Ghost<", "admitted: verus_exec_expr!(Ghost(",
               "admitted: self.admitted,", "because: Ghost<", "because: verus_exec_expr!(Ghost(")
NORMAL_ONLY = ("impl core::fmt::Debug for TrustedEmail", "drop((admin, content));")


def split_ghost(text: str) -> tuple[list[tuple[int, str]], int]:
    """The (line number, line) pairs outside `verus!` blocks, and how many are inside."""
    outside, inside, ghost = [], False, 0
    for number, line in enumerate(text.splitlines(), 1):
        if re.match(r"verus! \{$", line):
            inside = True
        if inside:
            ghost += 1
            if line == "}" and number_closes_block(text, number):
                inside = False
        else:
            outside.append((number, line))
    return outside, ghost


def number_closes_block(text: str, number: int) -> bool:
    """A `}` in column one closes the block when the braces since it opened balance."""
    lines = text.splitlines()
    start = max(i for i, line in enumerate(lines[:number], 1) if line == "verus! {")
    body = "\n".join(re.sub(r"//.*|'[{}]'", "", line) for line in lines[start - 1:number])
    return body.count("{") == body.count("}")


def check(crate: Path) -> tuple[list[str], int, int]:
    problems, code_lines, ghost_lines = [], 0, 0
    root = (crate / "src/lib.rs").read_text()
    named = set(re.findall(r"^(?:pub )?mod (\w+);", root, re.M))
    for path in sorted((crate / "src").rglob("*.rs")):
        name = path.relative_to(crate)
        text = path.read_text()
        if path.name != "lib.rs" and path.stem not in named:
            problems.append(f"{name}: not a module of the crate root, so nothing proves it")
        for escape in ESCAPES:
            for number, line in enumerate(text.splitlines(), 1):
                if escape in line and not line.lstrip().startswith("//"):
                    problems.append(f"{name}:{number}: `{escape}` takes something on trust")
        lines = [line.strip() for line in text.splitlines()]
        for number, (line, guarded) in enumerate(zip(lines, lines[1:]), 2):
            if line == "#[cfg(not(verus_only))]" and not guarded.startswith(NORMAL_ONLY):
                problems.append(f"{name}:{number}: code the verifier never sees: `{guarded}`")
            if line == "#[cfg(verus_only)]" and not guarded.startswith(PROVER_ONLY):
                problems.append(f"{name}:{number}: code only the verifier sees: `{guarded}`")
        outside, ghost = split_ghost(text)
        if path.stem in ("proof", "witnesses"):
            ghost_lines += len(text.splitlines())
            continue
        ghost_lines += ghost
        attributes: list[str] = []
        depth = 0
        for number, line in outside:
            stripped = line.strip()
            if stripped.startswith("#[") or depth:
                attributes.append(stripped)
                depth += line.count("(") - line.count(")") + line.count("[") - line.count("]")
                ghost_lines += 1
                continue
            if stripped.startswith("//") or not stripped:
                continue
            if stripped.startswith("fn fmt("):
                attributes.append("verus_spec(")  # the one Debug, allowed above
            if re.match(r"(?:pub(?:\([^)]*\))? )?(?:const )?fn \w+", stripped):
                if not any("verus_spec(" in a for a in attributes):
                    problems.append(f"{name}:{number}: no contract: `{stripped}`")
            attributes = []
            code_lines += 1
    return problems, code_lines, ghost_lines


def main(arguments: list[str]) -> int:
    count = "--count" in arguments
    paths = [a for a in arguments if a != "--count"]
    crate = Path(paths[0]) if paths else Path(__file__).parents[2] / "crates/gateway-access"
    problems, code_lines, ghost_lines = check(crate)
    for problem in problems:
        print(problem, file=sys.stderr)
    if count:
        print(f"proved code lines: {code_lines}\ncontract and proof lines: {ghost_lines}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
