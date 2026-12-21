# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""List the release lines each draft security advisory needs a fix on.

Reads each draft advisory's affected version ranges (private: needs the
owner's gh token), maps them to release lines with docs/release/release-lines.tsv
plus main (from the version in main's Cargo.toml up), and checks the advisory's
private fork for a merged or open PR into each line.

Prints only `<advisory id>\\t<line>\\tfix|MISSING` rows: never advisory text,
because the advisories are private until published. Local only, never CI.

Exit 0: every affected line has a fix. 1: a line is MISSING (do not publish).
2: a range could not be read or matches no live line (fails closed).

    python3 scripts/release/advisory_lines.py [GHSA-ID ...]
"""

import base64
import json
import pathlib
import re
import subprocess
import sys
import tomllib

REPO = "MikkoParkkola/mcp-gateway"
TABLE = pathlib.Path(__file__).resolve().parents[2] / "docs" / "release" / "release-lines.tsv"
GHSA = re.compile(r"GHSA(-[0-9a-z]{4}){3}")
# SemVer 2.0.0: no leading zeros in numbers, no empty pre-release identifiers.
# Minor and patch may be left out (`>= 3.5` means 3.5.0), as GitHub ranges allow.
_NUM = r"(0|[1-9]\d*)"
_PRE_ID = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
# re.ASCII: `\d` must not match other scripts' digits (`4.0.1٢` is not 4.0.12).
VERSION = re.compile(
    rf"{_NUM}(?:\.{_NUM})?(?:\.{_NUM})?(?:-({_PRE_ID}(?:\.{_PRE_ID})*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)
CONSTRAINT = re.compile(r"\s*(>=|<=|>|<|=)\s*(\S+)\s*", re.ASCII)


def version_key(text):
    """Semver order: a pre-release sorts below its release; numeric ids below alphanumeric ones."""
    m = VERSION.fullmatch(text.strip())
    if not m:
        raise ValueError("not a version")
    major, minor, patch, pre = m.groups()
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split(".")) if pre else ()
    return (int(major), int(minor or 0), int(patch or 0), 0 if pre else 1, ids)


def _successor(key):
    """The smallest version above `key`: X.Y.(Z+1)-0 after a release, `<pre>.0` after a pre-release."""
    major, minor, patch, release, ids = key
    if release:
        return (major, minor, patch + 1, 0, ((0, 0, ""),))
    return (major, minor, patch, 0, (*ids, (0, 0, "")))


def parse_range(text):
    """GitHub's `>= a, < b` grammar to (lower, upper) bounds; each is (key, inclusive) or None."""
    lower = upper = None
    parts = text.split(",")
    for part in parts:
        m = CONSTRAINT.fullmatch(part)
        if not m:
            raise ValueError("not a range")
        op, key = m.group(1), version_key(m.group(2))
        if op in (">=", ">", "="):
            lower = _tighter(lower, (key, op != ">"), max)
        if op in ("<=", "<", "="):
            upper = _tighter(upper, (key, op != "<"), min)
    # Versions are discrete: `> v` starts at v's successor, so a range like
    # `> 4.0.0, < 4.0.1-0`, which holds no version, overlaps nothing.
    if lower and not lower[1]:
        lower = (_successor(lower[0]), True)
    return lower, upper


def _tighter(old, new, pick):
    # At an equal version the exclusive bound is the tighter one.
    if old is None:
        return new
    if old[0] != new[0]:
        return pick(old, new)
    return (old[0], old[1] and new[1])


def _overlaps(a, b):
    lower = max((x for x in (a[0], b[0]) if x), default=None, key=lambda x: (x[0], not x[1]))
    upper = min((x for x in (a[1], b[1]) if x), default=None, key=lambda x: (x[0], x[1]))
    if lower is None or upper is None:
        return True
    return lower[0] < upper[0] or (lower[0] == upper[0] and lower[1] and upper[1])


def load_table(text):
    rows = [line.split("\t") for line in text.splitlines() if line and not line.startswith("#")]
    if not rows or rows[0] != ["line", "from", "to"]:
        raise ValueError("release-lines.tsv header changed")
    if len(rows) < 2:
        raise ValueError("release-lines.tsv lists no lines")
    return [(line, lo, hi) for line, lo, hi in rows[1:]]


def with_main(table, main_version):
    return [*table, ("main", main_version, None)]


def lines_for(ranges, table):
    """The lines `ranges` touch; ValueError when one is unreadable or any one matches no line."""
    spans = [((version_key(lo), True), (version_key(hi), False) if hi else None) for _, lo, hi in table]
    hit = set()
    for text in ranges:
        if not isinstance(text, str):
            raise ValueError("not a range")
        rng = parse_range(text)
        matched = {table[i][0] for i, span in enumerate(spans) if _overlaps(rng, span)}
        # Each entry must map on its own: a mapped entry must not hide an unmapped one.
        if not matched:
            raise ValueError("an affected range matches no live release line")
        hit |= matched
    if not hit:
        raise ValueError("matches no live release line")
    # main's version is the next unreleased one, so a draft range ends below it
    # while main still carries the flaw: main goes with the line holding it.
    main = next((version_key(lo) for line, lo, _ in table if line == "main"), None)
    for (line, _, _), span in zip(table, spans):
        if line in hit and main is not None and _overlaps(((main, True), (main, True)), span):
            hit.add("main")
    return [line for line, _, _ in table if line in hit]


def main_version_from(cargo_text):
    data = tomllib.loads(cargo_text)
    version = data.get("package", {}).get("version")
    if isinstance(version, str):
        return version
    # Only `version.workspace = true` inherits [workspace.package]'s version;
    # `is True` because Python also compares 1 and 1.0 equal to True.
    if isinstance(version, dict) and version.keys() == {"workspace"} and version["workspace"] is True:
        return data["workspace"]["package"]["version"]
    raise ValueError("Cargo.toml has no readable package version")


def gh_api(path):
    try:
        out = subprocess.run(["gh", "api", "--paginate", "--slurp", path], capture_output=True, text=True)
    except OSError:
        raise RuntimeError("gh could not start") from None
    if out.returncode:
        # gh's own error, never the response body.
        raise RuntimeError(f"gh api failed ({out.returncode})")
    try:
        pages = json.loads(out.stdout)
    except ValueError:
        raise RuntimeError("gh returned unreadable output") from None
    return [x for page in pages for x in page] if all(isinstance(p, list) for p in pages) else pages[0]


def fixed_lines(api, advisory):
    fork = (advisory.get("private_fork") or {}).get("full_name")
    if not fork:
        return set()
    pulls = api(f"repos/{fork}/pulls?state=all&per_page=100")
    return {p["base"]["ref"] for p in pulls if p.get("merged_at") or p.get("state") == "open"}


def main(argv=None, api=gh_api):
    ids = sys.argv[1:] if argv is None else argv
    bad = [str(n) for n, i in enumerate(ids, 1) if not GHSA.fullmatch(i)]
    if bad:
        # By position only: the argument text may be private.
        print(f"error: argument {', '.join(bad)} is not an advisory id", file=sys.stderr)
        return 2
    try:
        return _check(ids, api)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # The kind only: a message could quote a response.
        print(f"error: unexpected {type(exc).__name__}", file=sys.stderr)
    return 2


def _check(ids, api):
    cargo = api(f"repos/{REPO}/contents/Cargo.toml?ref=main")
    table = with_main(
        load_table(TABLE.read_text(encoding="utf-8")),
        main_version_from(base64.b64decode(cargo["content"]).decode()),
    )
    if ids:
        advisories = [api(f"repos/{REPO}/security-advisories/{i}") for i in ids]
    else:
        advisories = api(f"repos/{REPO}/security-advisories?state=draft&per_page=100")
    # Fail closed: a response of another shape must never read as "no drafts".
    if not isinstance(advisories, list) or not all(isinstance(a, dict) for a in advisories):
        raise RuntimeError("GitHub returned an unexpected advisory response")
    worst = 0
    for adv in advisories:
        gid = adv.get("ghsa_id", "")
        gid = gid if GHSA.fullmatch(gid) else "<unrecognised id>"
        entries = adv.get("vulnerabilities") or []
        try:
            if not entries:
                raise ValueError("no affected ranges")
            lines = lines_for([e.get("vulnerable_version_range") for e in entries], table)
        except ValueError as exc:
            # The message names the failure kind only; the range text stays private.
            print(f"{gid}\terror: {exc}", file=sys.stderr)
            worst = 2
            continue
        fixed = fixed_lines(api, adv)
        for line in lines:
            print(f"{gid}\t{line}\t{'fix' if line in fixed else 'MISSING'}")
            if line not in fixed:
                worst = max(worst, 1)
    if not advisories:
        print("no draft advisories", file=sys.stderr)
    return worst


if __name__ == "__main__":
    sys.exit(main())
