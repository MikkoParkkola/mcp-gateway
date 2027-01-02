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
RANGE_RE = re.compile(rf"\s*{COMPARISON_RE.pattern}(?:(?:\s*,\s*|\s+AND\s+|\s+){COMPARISON_RE.pattern})*\s*")
GITHUB_RE = re.compile(r"github(?:\.com[/:]|:)(?!sponsors/|orgs/)([\w.-]+)/([\w.-]+)")
# Advisories that name no package, read by hand: (project in lower case, id).
DOES_NOT_APPLY = {
    ("awslabs/mcp", "GHSA-2f9r-g4f3-wc2j"): "Timestream for InfluxDB server in the same repository, not aws-api",
}
# What a source that changed its answer's shape raises when it is read.
UNREADABLE = (RuntimeError, ValueError, KeyError, IndexError, TypeError, AttributeError)


def read(fetch, url: str, body: bytes | None = None):
    status, data = fetch(url, body)
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    return json.loads(data)


def moment(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def key(version: str) -> tuple[int, ...]:
    """The numbers of a version, to compare by: 1.6 and 1.6.0 are equal. One
    with a PyPI epoch (`1!1.0`) raises, so that it is reported as unread."""
    parts = [int(n) for n in re.match(r"\d+(?:\.\d+)*(?![\d.]*!)", version).group().split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def behind(kind: str, version: str, doc: dict, now: datetime) -> str | None:
    """Why the pin is outdated. The grace period starts at the first release
    of a higher version, so a package that releases weekly cannot stay excused.
    A current release with a lower number counts when it is younger: some
    projects went from dates to version numbers."""
    if kind == "npm":
        latest = doc["dist-tags"]["latest"]
        published = {v: moment(doc["time"][v]) for v in doc["versions"]}
    else:
        latest = doc["info"]["version"]
        published = {
            v: min(moment(f["upload_time_iso_8601"]) for f in files)
            for v, files in doc["releases"].items()
            if files and (v in (version, latest) or not all(f.get("yanked") for f in files))
        }
    # A known limit, which can only delay this notice; advisories are checked
    # apart from it. A PyPI post-release (1.0.post1) counts as its base version.
    ours, current, since = key(version), key(latest), published[version]
    if latest == version or (current <= ours and published[latest] <= since):
        return None
    final = [(key(v), t) for v, t in published.items() if not PREVIEW_RE.search(v.split("+")[0])]
    newer = [t for k, t in final if k <= current and (k > ours or (current < ours and t > since))]
    first = min([published[latest], *newer])
    if now - first <= GRACE:
        return None
    return f"current is {latest}, newer releases since {first.date()}"


def same_package(kind: str, ours: str, theirs: str) -> bool:
    """PyPI ignores case and reads `.`, `-` and `_` as one; npm is exact."""
    if kind == "npm":
        return ours == theirs
    return re.sub(r"[-_.]+", "-", ours).lower() == re.sub(r"[-_.]+", "-", theirs).lower()


def affects(affected: str | None, version: str) -> bool:
    """Whether every comparison in a hand-written range holds. Anything but
    comparisons joined by commas, spaces or AND counts as a hit, and so does a
    list of single versions, so that somebody reads it."""
    comparisons = COMPARISON_RE.findall(affected or "")
    if not RANGE_RE.fullmatch(affected or "") or (len(comparisons) > 1 and any(op in ("", "=") for op, _ in comparisons)):
        return True
    ours = key(version)
    holds = {
        "<": lambda v: ours < v,
        "<=": lambda v: ours <= v,
        ">": lambda v: ours > v,
        ">=": lambda v: ours >= v,
        "=": lambda v: ours == v,
    }
    return all(holds[op or "="](key(v)) for op, v in comparisons)


def repositories(homepage: str, doc: dict) -> list[str]:
    """Every `owner/name` on GitHub that the homepage or a link in the package
    record names, each once."""
    urls = (doc.get("info") or {}).get("project_urls") or {}
    links = json.dumps([homepage, doc.get("homepage"), doc.get("repository"), doc.get("bugs"), urls])
    names: dict[str, str] = {}
    for owner, name in GITHUB_RE.findall(links):
        name = name.removesuffix(".git")
        names.setdefault(f"{owner}/{name}".lower(), f"{owner}/{name}")
    return list(names.values())


def project_advisories(fetch, repo: str) -> list[dict]:
    found = read(fetch, f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100")
    if not isinstance(found, list):
        raise RuntimeError("not a list")
    if len(found) == 100:
        raise RuntimeError("100 or more advisories; the next page is not read")
    return found


def is_archived(fetch, repo: str) -> bool | str:
    """GitHub's own flag, or why it is not known. Not knowing never fails the
    run, and is never taken for "not archived"."""
    try:
        flag = read(fetch, f"https://api.github.com/repos/{repo}")["archived"]
    except UNREADABLE as e:
        return repr(e)
    return flag if isinstance(flag, bool) else f"the answer was {flag!r}"


def osv_ids(pins: list[tuple], fetch) -> list[set[str]]:
    queries = [{"package": {"ecosystem": OSV_NAME[kind], "name": pkg}, "version": version} for _, _, kind, pkg, version in pins]
    results = read(fetch, OSV, json.dumps({"queries": queries}).encode())["results"]
    if len(results) != len(pins):
        raise RuntimeError(f"{len(results)} answers to {len(pins)} questions")
    return [{v["id"] for v in result.get("vulns", [])} for result in results]


def report(pins: list[tuple], fetch, now: datetime) -> tuple[list[str], int]:
    """Lines to print and the exit code: 1 for an advisory or an archived
    project, 2 when the only trouble is a source that could not be read or an
    advisory that somebody has to read because it names no package. A pin that
    is only behind is a line and exit 0: packages release all the time, and a
    run that is always red hides the advisory. A pin is (entry name, homepage,
    "npm" or "pypi", package, version)."""
    lines, unread, outdated, vulnerable, archived = [], 0, 0, 0, 0
    flags: dict[str, bool | str] = {}
    try:
        known = osv_ids(pins, fetch)
    except UNREADABLE as e:
        known, unread = [set() for _ in pins], 1
        lines.append(f"UNREAD osv.dev, for every pin: {e!r}")
    projects: dict[str, list[dict]] = {}
    for (name, homepage, kind, pkg, version), ids in zip(pins, known):
        doc: dict = {}
        repos = repositories(homepage, doc)
        try:
            doc = read(fetch, PACKAGE_URL[kind].format(pkg))
            repos = repositories(homepage, doc)
            reason = behind(kind, version, doc, now)
            if reason:
                outdated += 1
                lines.append(f"BEHIND {name}: {pkg} {version}, {reason}")
        except UNREADABLE as e:
            unread += 1
            lines.append(f"UNREAD {name}: releases of {pkg}: {e!r}")
        fixes = dict.fromkeys(sorted(ids), "")
        if not repos and doc:
            lines.append(f"NOTE {name}: {pkg} names no GitHub project; only osv.dev is asked about it")
        elif not repos:
            unread += 1
            lines.append(f"UNREAD {name}: no GitHub project known without the package record")
        for repo in repos:
            try:
                if repo not in projects:
                    projects[repo] = project_advisories(fetch, repo)
                for advisory in projects[repo]:
                    for part in advisory["vulnerabilities"] or [{}]:
                        package = ((part.get("package") or {}).get("name") or "").strip()
                        if not package:
                            reason = DOES_NOT_APPLY.get((repo.lower(), advisory["ghsa_id"]))
                            unread += not reason
                            lines.append(
                                f"{'NOTE' if reason else 'UNREAD'} {name}: {advisory['ghsa_id']} names no package; "
                                + (reason or "read it, and if it does not apply add it to DOES_NOT_APPLY")
                            )
                        elif same_package(kind, pkg, package) and affects(part.get("vulnerable_version_range"), version):
                            fixes[advisory["ghsa_id"]] = f" (fixed in {part.get('patched_versions') or 'no release'})"
            except UNREADABLE as e:
                unread += 1
                lines.append(f"UNREAD {name}: advisories of {repo}: {e!r}")
            if repo not in flags:
                flags[repo] = is_archived(fetch, repo)
            if isinstance(flags[repo], str):
                lines.append(f"WARN {name}: is github.com/{repo} archived? unknown: {flags[repo]}")
        gone = [repo for repo in repos if flags[repo] is True]
        archived += bool(gone)
        lines += [f"ARCHIVED {name}: {pkg} {version} comes from github.com/{repo}, which is archived" for repo in gone]
        vulnerable += bool(fixes)
        lines += [f"ADVISORY {name}: {pkg} {version}: {ident}{fix}" for ident, fix in fixes.items()]
    lines.append(
        f"{len(pins)} pins: {outdated} behind, {vulnerable} with an advisory, {archived} archived, {unread} sources unread"
    )
    return lines, 1 if vulnerable or archived else 2 if unread else 0


def announce(lines: list[str], environ) -> list[str]:
    """The lines as the job prints them: on GitHub, a warning is an annotation,
    and the run summary gets every line. Each stays one line: a break in an
    advisory's text would let the rest of it start a workflow command."""
    lines = [" ".join(line.split()) for line in lines]
    if environ.get("GITHUB_STEP_SUMMARY"):
        with open(environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.writelines(f"- {line}\n" for line in lines)
    if environ.get("GITHUB_ACTIONS") != "true":
        return lines
    return ["::warning::" + line.replace("%", "%25") if line.startswith(("BEHIND ", "WARN ")) else line for line in lines]
