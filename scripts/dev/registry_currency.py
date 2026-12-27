# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""`check-registry-packages.py --behind`: is a pin outdated or known vulnerable?

Advisories come from two places, because neither is complete: OSV.dev knows the
reviewed and malware reports, and a project's own GitHub page often lists an
advisory that never reaches OSV. An advisory written only into release notes is
found by neither. A source that does not answer is reported as UNREAD, never as
"current".
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta

GRACE = timedelta(days=14)
OSV = "https://api.osv.dev/v1/querybatch"
OSV_NAME = {"npm": "npm", "pypi": "PyPI"}
PACKAGE_URL = {"npm": "https://registry.npmjs.org/{}", "pypi": "https://pypi.org/pypi/{}/json"}
PREVIEW_RE = re.compile(r"-|a|b|rc|dev")
COMPARISON_RE = re.compile(r"(>=|<=|<|>|=)?\s*v?(\d+(?:\.\d+)*)")
# What a source that changed its answer's shape raises when it is read.
UNREADABLE = (RuntimeError, ValueError, KeyError, IndexError, TypeError, AttributeError)


def read(fetch, url: str, body: bytes | None = None):
    status, data = fetch(url, body)
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    return json.loads(data)


def moment(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def behind(kind: str, version: str, doc: dict, now: datetime) -> str | None:
    """Why the pin is outdated. The grace period starts at the first release
    after the pin, so a package that releases weekly cannot stay excused."""
    if kind == "npm":
        latest = doc["dist-tags"]["latest"]
        published = {v: moment(doc["time"][v]) for v in doc["versions"]}
    else:
        latest = doc["info"]["version"]
        published = {v: moment(files[0]["upload_time_iso_8601"]) for v, files in doc["releases"].items() if files}
    if latest == version or published[latest] <= published[version]:
        return None
    first = min(t for v, t in published.items() if t > published[version] and (v == latest or not PREVIEW_RE.search(v)))
    if now - first <= GRACE:
        return None
    return f"current is {latest}, newer releases since {first.date()}"


def affects(affected: str | None, version: str) -> bool:
    """Whether every comparison in a hand-written range holds; an unreadable
    range counts as a hit, so that somebody reads it."""

    def key(text: str) -> tuple[int, ...]:
        parts = [int(n) for n in re.match(r"\d+(?:\.\d+)*", text).group().split(".")]
        while parts and parts[-1] == 0:
            parts.pop()
        return tuple(parts)

    ours = key(version)
    holds = {
        "<": lambda v: ours < v,
        "<=": lambda v: ours <= v,
        ">": lambda v: ours > v,
        ">=": lambda v: ours >= v,
        "=": lambda v: ours == v,
    }
    return all(holds[op or "="](key(v)) for op, v in COMPARISON_RE.findall(affected or ""))


def repository(homepage: str, doc: dict) -> str | None:
    """`owner/name` on GitHub, from the homepage or else the package record."""
    urls = (doc.get("info") or {}).get("project_urls") or {}
    for url in (homepage, (doc.get("repository") or {}).get("url", ""), *urls.values()):
        found = re.search(r"github\.com[/:]([\w.-]+)/([\w.-]+)", url)
        if found:
            return f"{found[1]}/{found[2].removesuffix('.git')}"
    return None


def project_advisories(fetch, repo: str) -> list[dict]:
    found = read(fetch, f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100")
    if not isinstance(found, list):
        raise RuntimeError("not a list")
    if len(found) == 100:
        raise RuntimeError("100 or more advisories; the next page is not read")
    return found


def osv_ids(pins: list[tuple], fetch) -> list[set[str]]:
    queries = [{"package": {"ecosystem": OSV_NAME[kind], "name": pkg}, "version": version} for _, _, kind, pkg, version in pins]
    results = read(fetch, OSV, json.dumps({"queries": queries}).encode())["results"]
    if len(results) != len(pins):
        raise RuntimeError(f"{len(results)} answers to {len(pins)} questions")
    return [{v["id"] for v in result.get("vulns", [])} for result in results]


def report(pins: list[tuple], fetch, now: datetime) -> tuple[list[str], int]:
    """Lines to print and the exit code: 1 for a finding, 2 when the only
    trouble is a source that could not be read. A pin is (entry name, homepage,
    "npm" or "pypi", package, version)."""
    lines, unread, outdated, vulnerable = [], 0, 0, 0
    try:
        known = osv_ids(pins, fetch)
    except UNREADABLE as e:
        known, unread = [set() for _ in pins], 1
        lines.append(f"UNREAD osv.dev, for every pin: {e!r}")
    projects: dict[str, list[dict]] = {}
    for (name, homepage, kind, pkg, version), ids in zip(pins, known):
        doc: dict = {}
        try:
            doc = read(fetch, PACKAGE_URL[kind].format(pkg))
            reason = behind(kind, version, doc, now)
            if reason:
                outdated += 1
                lines.append(f"BEHIND {name}: {pkg} {version}, {reason}")
        except UNREADABLE as e:
            unread += 1
            lines.append(f"UNREAD {name}: releases of {pkg}: {e!r}")
        fixes = dict.fromkeys(sorted(ids), "")
        try:
            repo = repository(homepage, doc)
            if repo is None and doc:
                lines.append(f"NOTE {name}: {pkg} names no GitHub project; only osv.dev is asked about it")
            elif repo is None:
                raise RuntimeError("no GitHub project known without the package record")
            elif repo not in projects:
                projects[repo] = project_advisories(fetch, repo)
            for advisory in projects.get(repo, []):
                for part in advisory["vulnerabilities"]:
                    package = ((part.get("package") or {}).get("name") or "").strip()
                    if not package:
                        lines.append(f"NOTE {name}: {advisory['ghsa_id']} names no package; read it by hand")
                    elif package == pkg and affects(part.get("vulnerable_version_range"), version):
                        fixes[advisory["ghsa_id"]] = f" (fixed in {part.get('patched_versions') or 'no release'})"
        except UNREADABLE as e:
            unread += 1
            lines.append(f"UNREAD {name}: advisories of its project: {e!r}")
        vulnerable += bool(fixes)
        lines += [f"ADVISORY {name}: {pkg} {version}: {ident}{fix}" for ident, fix in fixes.items()]
    lines.append(f"{len(pins)} pins: {outdated} behind, {vulnerable} with an advisory, {unread} sources unread")
    return lines, 1 if outdated or vulnerable else 2 if unread else 0
