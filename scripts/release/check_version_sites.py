#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fail when a version site disagrees with Cargo.toml, or a stale pre-release literal is left in the tree.

Two checks, one rule: Cargo.toml's version is the only version.

The sites: every machine-read line that carries the version (Cargo.lock's own package, server.json's three
fields, both charts' appVersion, the values image tag, the two helm-golden image lines, npm/package.json).
Each must equal Cargo.toml's version; a site file that is gone, or does not hold all its version lines, fails too, so a
renamed chart cannot drop out quietly. A chart's own `version:` is not a site.

The sweep: every tracked file is searched for `<base>-alpha`, `<base>-beta` or `<base>-rc` (with or without
`.N`), where <base> is the version without its pre-release part. A hit that is Cargo.toml's own version
passes. Any other hit fails unless HISTORY_FILES or QUOTING_FILES names its file, QUOTED_LINES names its exact
line, COUNTED holds its file and token at the right number of lines, or it sits under a fragment folder. On
a final version, PHRASES (bound to that version) fail anywhere outside HISTORY_FILES. A named entry that
matches no hit fails as stale, so the lists cannot outlive the files.

Nothing is rewritten. Exit 0: clean. Exit 1: each finding printed as path:line.
"""

import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tomllib

FRAGMENT_DIRS = ("changelog.d/", "upgrading.d/")
# The three named lists and the counted entries live in a data file beside this script, rebuilt from the sweep
# by build_version_sites_lists.py; quoted lines carry their line number and token for the reader.
LISTS_FILE = pathlib.Path(__file__).with_name("version_sites_lists.json")
# Repo-relative, so the sweep can leave it out: it names the quoted tokens, it does not ship them.
LISTS_PATH = "scripts/release/version_sites_lists.json"


def load_lists(path=LISTS_FILE):
    """(history, quoting, quoted_lines, counted) from the data file."""
    data = json.loads(path.read_text())
    return (
        tuple(data["history"]),
        tuple(data["quoting"]),
        tuple((entry["path"], entry["digest"]) for entry in data["quoted_lines"]),
        tuple((entry["path"], entry["token"], entry["lines"]) for entry in data["counted"]),
    )


def line_versions(text, pattern):
    """(line number, version) for every line where one of `pattern`'s groups holds the version."""
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.search(pattern, line)
        if match:
            out.append((number, next(g for g in match.groups() if g is not None)))
    return out


def lock_versions(text):
    """The version line of the mcp-gateway package in Cargo.lock."""
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if line.strip() == 'name = "mcp-gateway"' and number < len(lines):
            match = re.fullmatch(r'version = "([^"]+)"', lines[number].strip())
            if match:
                return [(number + 1, match.group(1))]
    return []


IMAGE = r'image: "ghcr\.io/mikkoparkkola/mcp-gateway:([^"]+)"'
SITES = {
    "Cargo.lock": lock_versions,
    "server.json": lambda t: line_versions(t, r'"version": "([^"]+)"|"identifier": "[^"]*mcp-gateway:([^"]+)"'),
    "deploy/helm/mcp-gateway/Chart.yaml": lambda t: line_versions(t, r'^appVersion: "?([^"\s]+)"?'),
    "deploy/helm/mcp-gateway-crds/Chart.yaml": lambda t: line_versions(t, r'^appVersion: "?([^"\s]+)"?'),
    "deploy/helm/mcp-gateway/values.yaml": lambda t: line_versions(t, r'^  tag: "([^"]*)"'),
    "tests/fixtures/helm-golden/credential.yaml": lambda t: line_versions(t, IMAGE),
    "tests/fixtures/helm-golden/mesh.yaml": lambda t: line_versions(t, IMAGE),
    "npm/package.json": lambda t: line_versions(t, r'^  "version": "([^"]+)"'),
}
# How many version lines each site file holds; one unless listed. A field the reader no longer finds
# (renamed, moved) then fails instead of leaving the other fields to pass for it.
SITE_LINES = {"server.json": 3}


def site_findings(root, version):
    """Findings for the site table, and {(path, line): the version read there}, which the sweep then passes."""
    findings, judged = [], {}
    for path, read in SITES.items():
        target = root / path
        if not target.is_file():
            findings.append(f"{path}: site file is missing")
            continue
        found = read(target.read_text())
        want = SITE_LINES.get(path, 1)
        if len(found) != want:
            findings.append(f"{path}: {len(found)} version lines found, {want} expected")
        for number, value in found:
            judged[(path, number)] = value
            if value != version:
                findings.append(f"{path}:{number}: {value}, but Cargo.toml says {version}")
    return findings, judged


def prerelease_tokens(base):
    """Whole pre-release tokens of `base`: `1.2.3-rc` never matches inside `1.2.3-rc.1`."""
    return re.compile(rf"(?<![\d.]){re.escape(base)}-(?:alpha|beta|rc)(?:\.\d+)?(?!\w|\.\d)")


def phrases(version):
    """The bump-prose phrases, bound to a final version (`<major.minor> is in beta` for the last)."""
    minor = ".".join(version.split(".")[:2])
    texts = (f"Until {version} is released", f"Still to come before {version}", f"Still open for {version}",
             f"until {version} ships", f"{minor} is in beta")
    return [re.compile(re.escape(t), re.IGNORECASE) for t in texts]


def read_lines(path):
    """The file's lines, or None when it cannot be read. Bytes that are not UTF-8 are replaced, so a file in
    another encoding is still swept: every literal looked for is ASCII."""
    try:
        return path.read_bytes().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None


def tracked_files(root):
    """Every tracked path, read NUL-separated so a name git would quote (non-ASCII, a space) stays whole."""
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def line_digest(line):
    """QUOTED_LINES names a line by the sha256 of its exact text, so a quote of any length stays one entry."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()[:16]


def run(root, files, history=(), quoting=(), quoted_lines=(), counted=()):
    """Exit code and findings for the tree at `root`, sweeping the repo-relative paths in `files`."""
    root = pathlib.Path(root)
    version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
    base = version.split("+", 1)[0].split("-", 1)[0]
    final = version == base
    token = prerelease_tokens(base)
    bound = phrases(version) if final else []
    history, quoting = set(history), set(quoting)
    quoted = set(quoted_lines)
    counts = {(p, lit): want for p, lit, want in counted}
    findings, judged = site_findings(root, version)
    hit_files, hit_lines, seen = set(), set(), {}
    for path in files:
        if path == LISTS_PATH:
            continue
        lines = read_lines(root / path)
        if lines is None:
            findings.append(f"{path}: cannot be read")
            continue
        for number, line in enumerate(lines, 1):
            tokens = set(token.findall(line))
            phrase = any(p.search(line) for p in bound)
            if not (tokens or phrase):
                continue
            named = (path, line_digest(line))
            # Only a pre-release token keeps a list entry alive: on a final version a listed file with nothing but
            # bump prose left has no literal to exempt, so its entry must go stale.
            if tokens:
                hit_files.add(path)
                hit_lines.add(named)
            for lit in tokens:
                seen[(path, lit)] = seen.get((path, lit), 0) + 1
            free = (path in history or path in quoting or path.startswith(FRAGMENT_DIRS) or named in quoted)
            # A site line passes only the version its site reader took from it; that one the site check judged.
            site_value = judged.get((path, number))
            for lit in sorted(tokens):
                if lit != version and lit != site_value and not free and (path, lit) not in counts:
                    findings.append(f"{path}:{number}: stale pre-release literal {lit}")
            if phrase and path not in history:
                findings.append(f"{path}:{number}: pre-release wording on the final version {version}")
    for (path, lit), want in sorted(counts.items()):
        got = seen.get((path, lit), 0)
        if got != want:
            findings.append(f"{path}: {lit} on {got} lines, the entry expects {want}")
    for path in sorted((history | quoting) - hit_files):
        findings.append(f"stale entry, no hit in {path}")
    for path, digest in sorted(quoted - hit_lines):
        findings.append(f"stale entry, no hit for the quoted line {digest} in {path}")
    return (1 if findings else 0), findings


def main():
    root = pathlib.Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                                       check=True).stdout.strip())
    files = tracked_files(root)
    code, findings = run(root, files, *load_lists())
    for finding in findings:
        print(finding)
    return code


if __name__ == "__main__":
    sys.exit(main())
