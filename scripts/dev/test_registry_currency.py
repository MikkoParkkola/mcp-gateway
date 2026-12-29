#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""registry_currency.py against recorded answers: no network."""

import json
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import registry_currency as rc

NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)
OSV = "https://api.osv.dev/v1/querybatch"
AWS_REPO = "https://api.github.com/repos/awslabs/mcp"
MONGO = ("mongodb", "https://github.com/mongodb-js/mongodb-mcp-server", "npm", "mongodb-mcp-server", "3.0.5")
AWS = ("aws", "https://github.com/awslabs/mcp/tree/main/src/aws-api-mcp-server", "pypi", "awslabs.aws-api-mcp-server", "1.5.6")


def npm(latest, times, **more):
    return {"dist-tags": {"latest": latest}, "versions": dict.fromkeys(times, {}), "time": {"created": "2020-01-01T00:00:00.000Z", **times}, **more}


def advisory(ident, package, affected, fixed):
    return {"ghsa_id": ident, "vulnerabilities": [{"package": {"name": package}, "vulnerable_version_range": affected, "patched_versions": fixed}]}


def answers():
    """The shapes the four sources answer with, for one npm and one PyPI pin."""
    return {
        "https://registry.npmjs.org/mongodb-mcp-server": npm(
            "3.6.0", {"3.0.5": "2026-10-01T00:00:00.000Z", "3.1.0": "2026-11-01T00:00:00.000Z", "3.6.0": "2026-12-23T00:00:00.000Z"}
        ),
        "https://pypi.org/pypi/awslabs.aws-api-mcp-server/json": {
            "info": {"version": "1.5.6"},
            "releases": {"1.5.6": [{"upload_time_iso_8601": "2026-12-01T00:00:00.123456Z"}]},
        },
        "https://api.github.com/repos/mongodb-js/mongodb-mcp-server/security-advisories?state=published&per_page=100": [
            advisory("GHSA-8rgp-3933-3hp2", "mongodb-mcp-server", ">= 3.0.0, < 3.6.0", "3.6.0")
        ],
        "https://api.github.com/repos/awslabs/mcp/security-advisories?state=published&per_page=100": [
            advisory("GHSA-4prq-p2x5-w9fh", "awslabs.aws-api-mcp-server", ">=1.3.0 AND <1.6.0", "1.6.0"),
            advisory("GHSA-4wq9-grf3-qg2p", "awslabs.aws-api-mcp-server", ">= 0.2.13 AND < 1.5.1", "1.5.1"),
            advisory("GHSA-ppc7-5jf2-gcfc", "awslabs.ecs-mcp-server", "< 9.0.0", "9.0.0"),
        ],
        "https://api.github.com/repos/mongodb-js/mongodb-mcp-server": {"archived": False},
        AWS_REPO: {"archived": False},
        OSV: {"results": [{}, {}]},
    }


def run(recorded, pins=(MONGO, AWS)):
    def fetch(url, body=None):
        answer = recorded[url]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, tuple) else (200, json.dumps(answer).encode())

    return rc.report(list(pins), fetch, NOW)


# Both hand-found advisories are reported, the fixed and the foreign one are not.
lines, code = run(answers())
assert code == 1, lines
assert "ADVISORY mongodb: mongodb-mcp-server 3.0.5: GHSA-8rgp-3933-3hp2 (fixed in 3.6.0)" in lines, lines
assert "ADVISORY aws: awslabs.aws-api-mcp-server 1.5.6: GHSA-4prq-p2x5-w9fh (fixed in 1.6.0)" in lines, lines
assert not any("4wq9" in line or "ppc7" in line for line in lines), lines
assert "BEHIND mongodb: mongodb-mcp-server 3.0.5, current is 3.6.0, newer releases since 2026-11-01" in lines, lines
assert lines[-1] == "2 pins: 1 behind, 2 with an advisory, 0 archived, 0 sources unread", lines

# All current and clean.
current = answers()
current["https://registry.npmjs.org/mongodb-mcp-server"]["dist-tags"]["latest"] = "3.0.5"
for url in current:
    if "/security-advisories?" in url:
        current[url] = []
assert run(current) == (["2 pins: 0 behind, 0 with an advisory, 0 archived, 0 sources unread"], 0)

# One cause at a time. Packages release all the time, so a pin that is only
# behind is a warning: a run that is always red hides the advisory.
only_behind = {**current, "https://registry.npmjs.org/mongodb-mcp-server": answers()["https://registry.npmjs.org/mongodb-mcp-server"]}
lines, code = run(only_behind)
assert code == 0 and lines[-1] == "2 pins: 1 behind, 0 with an advisory, 0 archived, 0 sources unread", (code, lines)
only_advisory = answers()
only_advisory["https://registry.npmjs.org/mongodb-mcp-server"]["dist-tags"]["latest"] = "3.0.5"
lines, code = run(only_advisory)
assert code == 1 and lines[-1] == "2 pins: 0 behind, 2 with an advisory, 0 archived, 0 sources unread", (code, lines)
lines, code = run({**current, AWS_REPO: {"archived": True}})
assert code == 1 and "ARCHIVED aws: awslabs.aws-api-mcp-server 1.5.6 comes from github.com/awslabs/mcp, which is archived" in lines, (code, lines)
assert lines[-1] == "2 pins: 0 behind, 0 with an advisory, 1 archived, 0 sources unread", lines

# No answer about the archive flag is said, and is neither red nor "not archived".
for bad in (RuntimeError("down"), (403, b""), (404, b""), (200, b"<html>"), (200, b"{}"), (200, b"[]"), {"archived": None}):
    lines, code = run({**current, AWS_REPO: bad})
    assert code == 0 and any(line.startswith("WARN aws: is github.com/awslabs/mcp archived? unknown") for line in lines), (bad, code, lines)

# On GitHub a warning is an annotation, and the run summary holds every line.
# Text from an advisory cannot start a line of its own, where GitHub would read
# `::` as a command.
assert rc.announce(["ADVISORY a: x\r\n::error::y"], {}) == ["ADVISORY a: x ::error::y"]
assert rc.announce(["ADVISORY a: x\n::error::y"], {"GITHUB_ACTIONS": "true"}) == ["ADVISORY a: x ::error::y"]
with tempfile.TemporaryDirectory() as tmp:
    summary = Path(tmp) / "summary"
    said = rc.announce(["BEHIND a: 1%\n::error::x", "WARN b", "NOTE c", "done"], {"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": str(summary)})
    assert said == ["::warning::BEHIND a: 1%25 ::error::x", "::warning::WARN b", "NOTE c", "done"], said
    assert summary.read_text() == "- BEHIND a: 1% ::error::x\n- WARN b\n- NOTE c\n- done\n", summary.read_text()
assert rc.announce(["BEHIND a"], {}) == ["BEHIND a"]

# A source that does not answer is its own result, never "current": every one
# of the four, by an outage, a rate limit or an answer that is not JSON.
for url in (url for url in current if not re.fullmatch(r"https://api\.github\.com/repos/[^/]+/[^/]+", url)):
    for bad in (RuntimeError("down"), (403, b""), (404, b""), (200, b"<html>"), (200, b"{}")):
        lines, code = run({**current, url: bad})
        assert code == 2, (url, bad, lines)
        assert [line for line in lines if line.startswith("UNREAD ")] and lines[-1].endswith("1 sources unread"), (url, bad, lines)
# A finding still outranks an unread source.
assert run({**answers(), OSV: RuntimeError("down")})[1] == 1

# OSV's own finding is reported, and once when the project lists it too.
known = {**current, OSV: {"results": [{"vulns": [{"id": "MAL-2026-1"}]}, {}]}}
assert "ADVISORY mongodb: mongodb-mcp-server 3.0.5: MAL-2026-1" in run(known)[0]
twice = {**answers(), OSV: {"results": [{"vulns": [{"id": "GHSA-8rgp-3933-3hp2"}]}, {}]}}
assert sum("GHSA-8rgp" in line for line in run(twice)[0]) == 1

# A release gets 14 days, counted from the first one after the pin; previews
# and a pin that is newer than `latest` are not "behind".
def behind(latest, times):
    return rc.behind("npm", "1.0.0", npm(latest, times), NOW)


OLD = {"1.0.0": "2026-10-01T00:00:00.000Z"}
assert behind("1.1.0", {**OLD, "1.1.0": "2026-12-20T00:00:00.000Z"}) is None
assert behind("1.1.0", {**OLD, "1.1.0": "2026-12-10T00:00:00.000Z"})
assert behind("1.1.0", {**OLD, "1.1.0-beta.1": "2026-10-02T00:00:00.000Z", "1.1.0": "2026-12-20T00:00:00.000Z"}) is None
assert behind("0.9.0", {**OLD, "0.9.0": "2026-09-01T00:00:00.000Z"}) is None
# A patch on an old branch is newer by date only: it neither hides that the pin
# is outdated, nor restarts or starts the 14 days.
assert behind("2.0.0", {**OLD, "2.0.0": "2026-09-01T00:00:00.000Z"}) == "current is 2.0.0, newer releases since 2026-09-01"
assert behind("2.0.0", {**OLD, "0.9.9": "2026-10-02T00:00:00.000Z", "2.0.0": "2026-12-20T00:00:00.000Z"}) is None
# Build metadata does not make a release a preview, whatever letters it has.
build = {**OLD, "1.1.0+build.1": "2026-10-02T00:00:00.000Z", "1.2.0": "2026-12-20T00:00:00.000Z"}
assert behind("1.2.0", build) == "current is 1.2.0, newer releases since 2026-10-02"
# A project that went from dates to version numbers: the newer one reads lower.
dated = npm("2.6.0", {"2026.8.31": "2026-08-31T00:00:00.000Z", "2.6.0": "2026-11-01T00:00:00.000Z"})
assert rc.behind("npm", "2026.8.31", dated, NOW) == "current is 2.6.0, newer releases since 2026-11-01"
# Its weekly releases do not start the 14 days again; one from before the pin does not count.
weekly = {"2.4.0": "2026-08-01", "2026.8.31": "2026-08-31", "2.5.0-rc.1": "2026-09-20", "2.5.0": "2026-10-10", "2.6.0": "2026-12-20"}
dated = npm("2.6.0", {v: f"{day}T00:00:00.000Z" for v, day in weekly.items()})
assert rc.behind("npm", "2026.8.31", dated, NOW) == "current is 2.6.0, newer releases since 2026-10-10"
# PyPI lists the files of a release in no promised order; the earliest counts.
files = [{"upload_time_iso_8601": f"2026-{day}T00:00:00.000000Z"} for day in ("12-20", "11-02")]
wheels = {"info": {"version": "1.1.0"}, "releases": {"1.0.0": [{"upload_time_iso_8601": "2026-10-01T00:00:00.000000Z"}], "1.1.0": files}}
assert rc.behind("pypi", "1.0.0", wheels, NOW) == "current is 1.1.0, newer releases since 2026-11-02"
# A release withdrawn as a whole starts no 14 days; a withdrawn pin still counts.
wheels["releases"]["1.0.1"] = [{"upload_time_iso_8601": "2026-10-05T00:00:00.000000Z", "yanked": True}]
assert rc.behind("pypi", "1.0.0", wheels, NOW) == "current is 1.1.0, newer releases since 2026-11-02"
assert rc.behind("pypi", "1.0.1", wheels, NOW) == "current is 1.1.0, newer releases since 2026-11-02"

# Ranges as projects write them; one that cannot be read counts as a hit.
for version, affected, hit in (
    ("2.0.0", ">= 1.0.0, < 2.0.1", True),
    ("2.6.0", ">= 2025.1.14, <= 2026.8.31", False),
    ("2026.8.18", "<= 2026.12.18", True),
    ("2026.12.25", "2026.11.27", False),
    ("2026.11.27", "2026.11.27", True),
    ("1.10.1", "<= 1.6.0", False),
    ("1.6", "< 1.6.0", False),
    ("1.0.0", "all versions", True),
    ("1.0.0", None, True),
    ("1.6.2", ">=1.3.0 AND <1.6.0", False),
    ("1.4.0", ">=1.3.0 AND <1.6.0", True),
    ("2.1.0", ">=1.0 <1.2", False),
    ("2.1.0", ">=1.0 <1.2 || >=2.0 <2.2", True),
    ("2.1.0", "< 1.2 or >= 2.0", True),
    ("1.1.0", "1.0.0, 1.1.0", True),
    ("2.0.0", "< 2.0.0-beta.1", True),
    ("3.0.0", "2.x", True),
):
    assert rc.affects(affected, version) is hit, (version, affected)

# A PyPI epoch (`1!1.0` is newer than 2.0) is not read as a small number.
epoch = {"info": {"version": "10!1.0"}, "releases": {v: [{"upload_time_iso_8601": "2026-10-01T00:00:00Z"}] for v in ("1.5.6", "10!1.0")}}
lines, code = run({**current, "https://pypi.org/pypi/awslabs.aws-api-mcp-server/json": epoch})
assert code == 2 and any(line.startswith("UNREAD aws: releases") for line in lines), lines

# PyPI reads `.`, `-`, `_` and case as one name; npm does not.
spelled = {**current, "https://api.github.com/repos/awslabs/mcp/security-advisories?state=published&per_page=100": [advisory("GHSA-y", "AWSLabs.aws_api-mcp-server", "< 9", "9")]}
assert "ADVISORY aws: awslabs.aws-api-mcp-server 1.5.6: GHSA-y (fixed in 9)" in run(spelled)[0]
other = {**current, "https://api.github.com/repos/mongodb-js/mongodb-mcp-server/security-advisories?state=published&per_page=100": [advisory("GHSA-z", "mongodb_mcp-server", "< 9", "9")]}
assert run(other)[1] == 0

# An advisory that names no package cannot be matched: somebody has to read it.
# One that was read, and does not apply, passes for its own project only.
AWS_PAGE = "https://api.github.com/repos/awslabs/mcp/security-advisories?state=published&per_page=100"
MONGO_PAGE = "https://api.github.com/repos/mongodb-js/mongodb-mcp-server/security-advisories?state=published&per_page=100"
READ = "GHSA-2f9r-g4f3-wc2j"
assert run({**current, AWS_PAGE: [{"ghsa_id": "GHSA-x", "vulnerabilities": []}]})[1] == 2
for page, name, ident, expected in ((AWS_PAGE, "aws", READ, 0), (AWS_PAGE, "aws", "GHSA-x", 2), (MONGO_PAGE, "mongodb", READ, 2)):
    lines, code = run({**current, page: [advisory(ident, "", "< 9", "9")]})
    assert code == expected, (page, ident, lines)
    start = f"{'UNREAD' if expected else 'NOTE'} {name}: {ident} names no package"
    assert any(line.startswith(start) for line in lines), (page, ident, lines)
# A full page may hide more.
full = {**current, "https://api.github.com/repos/awslabs/mcp/security-advisories?state=published&per_page=100": [advisory("GHSA-x", "other", "< 9", "9")] * 100}
assert run(full)[1] == 2

# A project that is not on GitHub is named as half covered, every day the same,
# so it does not fail the run; without its package record that is not known.
closed = (MONGO[0], "https://vendor.example/mcp", *MONGO[2:])
lines, code = run(current, (closed, AWS))
assert code == 0 and "NOTE mongodb: mongodb-mcp-server names no GitHub project; only osv.dev is asked about it" in lines, lines
assert run({**current, "https://registry.npmjs.org/mongodb-mcp-server": RuntimeError("down")}, (closed, AWS))[1] == 2

# The homepage and the package record can name different projects: both count.
assert rc.repositories("https://github.com/o/r/tree/main/x", {}) == ["o/r"]
assert rc.repositories("https://supabase.com/docs", {"repository": {"url": "git+https://github.com/supabase/mcp.git"}}) == ["supabase/mcp"]
for text in ("https://github.com/o/r", "github:o/r"):
    assert rc.repositories("https://x.y", {"repository": text}) == ["o/r"], text
links = {"Funding": "https://github.com/sponsors/o", "Source": "https://github.com/o/r.js"}
assert rc.repositories("https://x.y", {"info": {"project_urls": links}}) == ["o/r.js"]
links = {"Documentation": "https://github.com/o/docs", "Issues": "https://github.com/o/r/issues", "Source": "https://github.com/o/r"}
assert rc.repositories("https://x.y", {"info": {"project_urls": links}}) == ["o/docs", "o/r"]
record = {"homepage": "https://github.com/o/home#readme", "repository": None, "bugs": {"url": "https://github.com/o/bugs/issues"}}
assert rc.repositories("https://x.y", record) == ["o/home", "o/bugs"]
assert rc.repositories("https://github.com/O/r", {"repository": {"url": "https://github.com/o/R"}}) == ["O/r"]
assert rc.repositories("https://github.com/a/b", {"repository": {"url": "https://github.com/c/d"}}) == ["a/b", "c/d"]
assert rc.repositories("https://x.y", {}) == []
# Each is asked, and one that does not answer does not silence the other.
moved = (MONGO[0], "https://github.com/old/home", *MONGO[2:])
both = answers()
both["https://registry.npmjs.org/mongodb-mcp-server"]["repository"] = {"url": "git+https://github.com/mongodb-js/mongodb-mcp-server.git"}
for old in ([], RuntimeError("down")):
    both["https://api.github.com/repos/old/home/security-advisories?state=published&per_page=100"] = old
    lines, _ = run(both, (moved, AWS))
    assert any("GHSA-8rgp" in line for line in lines) and any(line.startswith("UNREAD mongodb") for line in lines) is bool(old), lines
print("registry_currency self-test: ok")
