#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check that a directory of release assets is complete before it is published.

Every release binary must ship with an SPDX SBOM and a Sigstore bundle, every
SBOM with its own bundle, and SHA256SUMS.txt must list every binary and SBOM
and carry a bundle too. Signatures themselves are verified by `cosign
verify-blob` (sign-release-assets.sh); this checks that nothing is missing and
that each SBOM describes this crate, so a release cannot go out with a binary
that has no signature or an SBOM of some other build.

    python3 scripts/release/check_release_assets.py DIR --version V --doc DOC [--doc DOC ...] NAME...
    python3 scripts/release/check_release_assets.py DIR --version V --sbom-only NAME...

NAME is each expected binary asset name (mcp-gateway-linux-x86_64, ...); DOC each
document asset (the man page, mcp-gateway.1), required on every full check.
Exit 0 when complete, 1 with one line per problem otherwise.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

SBOM = ".spdx.json"
BUNDLE = ".sigstore.json"
SUMS = "SHA256SUMS.txt"
# The client-only download's binaries; checked before the full product's
# broader `mcp-gateway-` prefix. Their SBOM root is the release's recorded
# client root: `mcp-gateway` when the client is a second bin of the same
# package, `mcp-gateway-cli` when it is its own crate.
CLIENT_PREFIX = "mcp-gateway-cli-"
FULL_ROOT = "mcp-gateway"


def is_sidecar(name: str) -> bool:
    return name.endswith(SBOM) or name.endswith(BUNDLE)


def binaries(directory: Path) -> list[str]:
    return sorted(
        p.name
        for p in directory.iterdir()
        if p.is_file()
        and p.name.startswith("mcp-gateway-")
        and not is_sidecar(p.name)
    )


def root_for(name: str, client_root: str) -> str:
    return client_root if name.startswith(CLIENT_PREFIX) else FULL_ROOT


def sbom_problems(path: Path, version: str, root: str = FULL_ROOT) -> list[str]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"{path.name}: not readable SPDX JSON ({exc.__class__.__name__})"]
    if not isinstance(doc, dict) or "spdxVersion" not in doc:
        return [f"{path.name}: not an SPDX document (no spdxVersion)"]
    purls = [
        ref.get("referenceLocator", "")
        for package in doc.get("packages") or []
        if isinstance(package, dict)
        for ref in package.get("externalRefs") or []
        if isinstance(ref, dict)
    ]
    cargo = [p for p in purls if p.startswith("pkg:cargo/")]
    problems = []
    if not cargo:
        # No crate list at all: the binary was not built with cargo auditable.
        problems.append(f"{path.name}: lists no pkg:cargo package (binary not built with cargo auditable?)")
    elif f"pkg:cargo/{root}@{version}" not in cargo:
        problems.append(f"{path.name}: does not describe {root} {version}")
    return problems


def sums_listed(path: Path) -> set[str]:
    listed = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2:
            listed.add(parts[1].lstrip("*"))
    return listed


def sums_by_name(path: Path) -> dict[str, str]:
    by_name = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2:
            by_name[parts[1].lstrip("*")] = parts[0]
    return by_name


def page_title(version: str) -> str:
    return f'.TH mcp-gateway 1  "mcp-gateway {version}"'


def doc_problems(directory: Path, version: str, docs: list[str]) -> list[str]:
    """Each document named by --doc: present and non-empty, signed, listed in SHA256SUMS.txt with its real hash; the
    man page's .TH line names mcp-gateway and this release."""
    found = []
    sums = sums_by_name(directory / SUMS) if (directory / SUMS).is_file() else {}
    for name in docs:
        path = directory / name
        if not path.is_file() or path.stat().st_size == 0:
            found.append(f"{name}: missing")
            continue
        if not (directory / (name + BUNDLE)).is_file():
            found.append(f"{name}: no {BUNDLE}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if name not in sums:
            found.append(f"{SUMS}: does not list {name}")
        elif sums[name] != digest:
            found.append(f"{SUMS}: the hash of {name} differs from the file")
        if name == "mcp-gateway.1":
            # clap_mangen opens the page with two quote-macro lines (.ie/.el) before .TH, and ends .TH with a space.
            title = next(
                (l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.startswith(".TH ")),
                "",
            )
            if title.rstrip() != page_title(version):
                found.append(f"{name}: the .TH line is not `{page_title(version)}`")
    return found


def problems(directory: Path, version: str, expected: list[str], client_root: str = FULL_ROOT) -> list[str]:
    found = []
    present = {p.name for p in directory.iterdir() if p.is_file()}
    bins = binaries(directory)
    if not bins:
        return [f"{directory}: no release binaries"]
    for name in expected:
        if name not in bins:
            found.append(f"{name}: expected binary is missing")
    for name in bins:
        if name not in expected:
            found.append(f"{name}: not an expected binary")
    for name in bins:
        for suffix in (SBOM, BUNDLE):
            if name + suffix not in present:
                found.append(f"{name}: no {suffix}")
        if name + SBOM in present:
            if name + SBOM + BUNDLE not in present:
                found.append(f"{name}{SBOM}: no {BUNDLE}")
            found.extend(sbom_problems(directory / (name + SBOM), version, root_for(name, client_root)))
    if SUMS not in present:
        found.append(f"{SUMS}: missing")
    else:
        if SUMS + BUNDLE not in present:
            found.append(f"{SUMS}: no {BUNDLE}")
        listed = sums_listed(directory / SUMS)
        for name in bins:
            for entry in (name, name + SBOM):
                if entry in present and entry not in listed:
                    found.append(f"{SUMS}: does not list {entry}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("expected", nargs="+", help="expected binary asset names")
    parser.add_argument(
        "--sbom-only",
        action="store_true",
        help="check only that each named binary's SBOM describes this crate (per-target build check)",
    )
    parser.add_argument(
        "--client-root",
        choices=[FULL_ROOT, "mcp-gateway-cli"],
        default=FULL_ROOT,
        help="the crate the client binaries' SBOMs must name (recorded per release)",
    )
    parser.add_argument(
        "--doc",
        action="append",
        default=[],
        metavar="NAME",
        help="a document asset to check (signed, listed, hashed); required except with --sbom-only, repeatable",
    )
    args = parser.parse_args(argv)
    if not args.sbom_only and not args.doc:
        parser.error("--doc NAME is required (name every document asset, for example --doc mcp-gateway.1)")
    if args.sbom_only:
        found = []
        for name in args.expected:
            path = args.directory / (name + SBOM)
            found.extend(
                sbom_problems(path, args.version, root_for(name, args.client_root))
                if path.is_file()
                else [f"{name}: no {SBOM}"]
            )
        for line in found:
            print(line)
        if not found:
            print(f"{args.directory}: SBOM of each of {len(args.expected)} binaries lists its crates")
        return 1 if found else 0
    found = problems(args.directory, args.version, args.expected, args.client_root)
    found.extend(doc_problems(args.directory, args.version, args.doc))
    for line in found:
        print(line)
    if found:
        return 1
    print(f"{args.directory}: {len(binaries(args.directory))} binaries signed, each with an SBOM")
    return 0


if __name__ == "__main__":
    sys.exit(main())
