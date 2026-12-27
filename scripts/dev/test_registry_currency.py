#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""registry_currency.py against recorded answers: no network."""

import json
from datetime import datetime, timezone

import registry_currency as rc

NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)
OSV = "https://api.osv.dev/v1/querybatch"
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
assert lines[-1] == "2 pins: 1 behind, 2 with an advisory, 0 sources unread", lines

# All current and clean is the only way to exit 0.
current = answers()
current["https://registry.npmjs.org/mongodb-mcp-server"]["dist-tags"]["latest"] = "3.0.5"
for url in current:
    if url.startswith("https://api.github.com/"):
        current[url] = []
assert run(current) == (["2 pins: 0 behind, 0 with an advisory, 0 sources unread"], 0)

# A source that does not answer is its own result, never "current": every one
# of the four, by an outage, a rate limit or an answer that is not JSON.
for url in current:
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
):
    assert rc.affects(affected, version) is hit, (version, affected)

# An advisory that names no package cannot be matched: say so, do not pass it.
unnamed = {**current, "https://api.github.com/repos/awslabs/mcp/security-advisories?state=published&per_page=100": [advisory("GHSA-x", "", "< 9", "9")]}
assert any(line.startswith("NOTE aws: GHSA-x names no package") for line in run(unnamed)[0])
# A full page may hide more.
full = {**current, "https://api.github.com/repos/awslabs/mcp/security-advisories?state=published&per_page=100": [advisory("GHSA-x", "other", "< 9", "9")] * 100}
assert run(full)[1] == 2

# A project that is not on GitHub is named as half covered, every day the same,
# so it does not fail the run; without its package record that is not known.
closed = (MONGO[0], "https://vendor.example/mcp", *MONGO[2:])
lines, code = run(current, (closed, AWS))
assert code == 0 and "NOTE mongodb: mongodb-mcp-server names no GitHub project; only osv.dev is asked about it" in lines, lines
assert run({**current, "https://registry.npmjs.org/mongodb-mcp-server": RuntimeError("down")}, (closed, AWS))[1] == 2

# The repository comes from the package record when the homepage is elsewhere.
assert rc.repository("https://github.com/o/r/tree/main/x", {}) == "o/r"
assert rc.repository("https://supabase.com/docs", {"repository": {"url": "git+https://github.com/supabase/mcp.git"}}) == "supabase/mcp"
assert rc.repository("https://x.y", {"info": {"project_urls": {"Source": "https://github.com/o/r.js"}}}) == "o/r.js"
assert rc.repository("https://x.y", {}) is None
print("registry_currency self-test: ok")
