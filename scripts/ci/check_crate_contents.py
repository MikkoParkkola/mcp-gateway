#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The packaged `.crate` fits the registry and lacks nothing but tests.

    check_crate_contents.py <file.crate> [repository root]

1. Size: crates.io refuses an upload above 10,485,760 bytes, after the other
   channels have published. This fails at 8,000,000.
2. Missing files: `include` in Cargo.toml leaves tests out by name, so a
   product file with a test's name would be missing for anyone who installs.
   Every file git tracks under src/ and examples/ and that the crate lacks must
   be a module only tests use, for every feature and platform, or a file whose
   name no shipped source names. Anything else fails, known or not. The build
   script and the web UI folder it reads must be there whole (the build stays
   silent without the folder). Product code may not name CARGO_MANIFEST_DIR: an
   installed program has no source tree.
   An embedded file outside those folders is left to the compile of the
   unpacked crate (packaged-tests.sh build), which runs on Linux.
3. Leftovers: nothing under tests/ is in the crate, and the test-only modules
   whose name the patterns miss may not grow beyond the number recorded here.

The module walk is the one in scripts/release/check_identity_sources.py.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tarfile
import tomllib
from collections import Counter
from pathlib import Path

LIMIT = 8_000_000
# Test-only modules the name patterns leave in the crate. Lower it when it falls.
LEFTOVERS = 80
UI_FOLDER = "src/gateway/ui/shell"

_WALK = Path(__file__).resolve().parents[1] / "release" / "check_identity_sources.py"
_spec = importlib.util.spec_from_file_location("check_identity_sources", _WALK)
walk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(walk)

SOURCE_TREE = re.compile(r'\b(?:option_)?env!\s*[(\[{]\s*"CARGO_MANIFEST_DIR"')


def reads_source_tree(text: str) -> list[int]:
    """Lines that name the source tree, outside comments, strings and items that compile only under test."""
    code = walk.mask(text)
    gated = walk.gated_spans(code)
    return [
        text.count("\n", 0, m.start()) + 1 for m in SOURCE_TREE.finditer(text)
        if not code[m.start()].isspace() and not any(s <= m.start() < e for s, e in gated)
    ]


def missing_files(root: Path, members: set[str], test_only: set[str]) -> list[str]:
    """Why each tracked file the crate lacks should be in it."""
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--", "src", "examples"],
                            capture_output=True, text=True, check=True)
    lacking = sorted(set(listed.stdout.split("\0")) - {""} - members)
    shipped = [root / n for n in members if n.endswith(".rs") and n not in test_only]
    # A line that is a comment as a whole embeds nothing.
    words = {w for path in shipped if path.is_file() for line in path.read_text(encoding="utf-8").splitlines()
             if not line.lstrip().startswith("//") for w in re.findall(r"[\w.-]+", line)}

    found = []
    build = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["package"].get("build")
    if build not in members:
        found.append(f"missing from the crate: the build script ({build or 'Cargo.toml names none'})")
    if not any(n.startswith(f"{UI_FOLDER}/") for n in members):
        found.append(f"missing from the crate: {UI_FOLDER}, which the build script embeds")
    for name in lacking:
        if name.startswith(f"{UI_FOLDER}/"):
            found.append(f"missing from the crate: {name} (the build script embeds the web UI)")
        elif name.endswith(".rs") and name not in test_only:
            found.append(f"missing from the crate: {name} (not a module that only tests use)")
        elif not name.endswith(".rs") and Path(name).name in words:
            found.append(f"missing from the crate: {name} (a shipped source names it)")
    return found


def problems(crate: Path, root: Path, limit: int = LIMIT, leftovers: int = LEFTOVERS) -> list[str]:
    root = root.resolve()
    with tarfile.open(crate) as archive:
        members = {m.name.split("/", 1)[1]: m.size for m in archive if m.isfile()}
    modules = {path.resolve().relative_to(root).as_posix(): is_test for path, is_test in walk.module_files(root).items()}
    test_only = {name for name, is_test in modules.items() if is_test}
    size = crate.stat().st_size
    folders = Counter()
    for name, count in members.items():
        folders["/".join(name.split("/")[:2]) if "/" in name else name] += count
    print(f"{crate.name}: {size:,} bytes of {limit:,}, {len(members)} files; largest, uncompressed:")
    for name, count in folders.most_common(6):
        print(f"  {count:>12,}  {name}")

    found = []
    if size > limit:
        found.append(f"the crate has {size:,} bytes, above {limit:,}: leave files out in Cargo.toml `include`")
    found += missing_files(root, members.keys(), test_only)
    found += [f"{name}:{line}: product code names CARGO_MANIFEST_DIR, which an installed program does not have"
              for name in sorted(modules.keys() - test_only)
              for line in reads_source_tree((root / name).read_text(encoding="utf-8"))]
    found += [f"{name} is a test: leave it out in Cargo.toml `include`" for name in sorted(members) if name.startswith("tests/")]
    # Under src/ only: a test also compiles a module of the build script, which the crate needs.
    extra = sorted(name for name in test_only & members.keys() if name.startswith("src/"))
    print(f"test-only modules in the crate: {len(extra)} (recorded: {leftovers})")
    if len(extra) > leftovers:
        found.append(
            f"{len(extra)} test-only modules are in the crate, {leftovers} are recorded: give new ones a name "
            f"`include` leaves out, such as *_tests.rs: {', '.join(extra)}"
        )
    return found


def main(argv: list[str]) -> int:
    # A workflow names the file with a glob: no match arrives as the pattern itself, several as several files.
    crates = [Path(a) for a in argv if a.endswith(".crate")]
    roots = [Path(a) for a in argv if not a.endswith(".crate")]
    if len(crates) != 1 or not crates[0].is_file() or len(roots) > 1:
        print(f"::error::expected exactly one existing .crate file and at most one folder, got: {' '.join(argv) or 'nothing'}")
        return 2
    root = roots[0] if roots else Path(__file__).resolve().parents[2]
    found = problems(crates[0], root)
    for problem in found:
        print(f"::error::{problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
