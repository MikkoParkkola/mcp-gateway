#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The packaged `.crate` fits the registry and holds all the product code.

    check_crate_contents.py <file.crate> [repository root]

1. Size: crates.io refuses an upload above 10,485,760 bytes, after the other
   channels have published. This fails at 8,000,000.
2. Product files: `include` in Cargo.toml leaves tests out by name, so a
   product file with a test's name would be missing for anyone who installs.
   Every module a build without `test` can reach must be in the crate, for
   every feature and platform, and so must each file it embeds, the build
   script, and the web UI folder the build script reads (it stays silent when
   the folder is missing). Product code may not name CARGO_MANIFEST_DIR: an
   installed program has no source tree.
3. Leftovers: test-only modules whose name the patterns miss may not grow
   beyond the number recorded here.

The module walk is the one in scripts/release/check_identity_sources.py.
"""

from __future__ import annotations

import importlib.util
import re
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

EMBED = re.compile(r'\binclude(?:_str|_bytes)?!\s*[(\[{]\s*"([^"]+)"')
SOURCE_TREE = re.compile(r'\b(?:option_)?env!\s*[(\[{]\s*"CARGO_MANIFEST_DIR"')
PATH_MOD = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')


def product_matches(pattern: re.Pattern, text: str) -> list[re.Match]:
    """Matches outside comments, strings and items that compile only under test."""
    code = walk.mask(text)
    gated = walk.gated_spans(code)
    return [
        m for m in pattern.finditer(text)
        if not code[m.start()].isspace() and not any(s <= m.start() < e for s, e in gated)
    ]


def required(root: Path) -> tuple[dict[str, str], list[str], set[str]]:
    """(file the crate must hold -> why, refused lines, test-only modules)."""
    need: dict[str, str] = {}
    refused: list[str] = []
    test_only: set[str] = set()
    rel = lambda p: p.resolve().relative_to(root).as_posix()

    build = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["package"].get("build")
    if build:
        script = root / build
        need[build] = "the build script"
        for m in product_matches(PATH_MOD, script.read_text(encoding="utf-8")):
            need[rel(script.parent / m.group(1))] = f"a module of {build}"
    for asset in sorted((root / UI_FOLDER).rglob("*")):
        if asset.is_file():
            need[rel(asset)] = "the build script embeds the web UI"
    for path, is_test in walk.module_files(root).items():
        if is_test:
            test_only.add(rel(path))
            continue
        need[rel(path)] = "a product module"
        text = path.read_text(encoding="utf-8")
        line = lambda m: f"{rel(path)}:{text.count(chr(10), 0, m.start()) + 1}"
        for m in product_matches(EMBED, text):
            need[rel(path.parent / m.group(1))] = f"embedded at {line(m)}"
        refused += [line(m) for m in product_matches(SOURCE_TREE, text)]
    return need, refused, test_only


def problems(crate: Path, root: Path, limit: int = LIMIT, leftovers: int = LEFTOVERS) -> list[str]:
    root = root.resolve()
    with tarfile.open(crate) as archive:
        members = {m.name.split("/", 1)[1]: m.size for m in archive if m.isfile()}
    need, refused, test_only = required(root)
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
    found += [f"missing from the crate: {n} ({why})" for n, why in sorted(need.items()) if n not in members]
    found += [f"{at}: product code names CARGO_MANIFEST_DIR, which an installed program does not have" for at in refused]
    extra = sorted((test_only & members.keys()) - need.keys())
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
