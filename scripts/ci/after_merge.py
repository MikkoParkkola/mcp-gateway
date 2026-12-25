#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""After a merge: what to do about a full run, and whether a commit may be released (after-merge.yml, release.yml).

    after_merge.py decide            read GitHub (GET only) and print the plan as JSON
    after_merge.py rerun|undo|tell   carry out that part of the plan in $PLAN
    after_merge.py release SHA       exit 0 only if the full run on exactly SHA is green

The full run is ci.yml plus feature-combos.yml. For each branch and each of the two, `decide` looks at the oldest red
run since the last green one, and only at that one:

    red once                      run its failed jobs again, once
    red twice, a real failure     undo every change since the last green run, in one pull request
    anything else                 open an issue, and leave the branch alone

"Anything else" is long on purpose. Nothing is undone when the failure is the machine's, the network's or the outside
world's; when no green full run is known, so the branch may have been red before; when one of the changes is itself a
revert, or is a merge commit; when there are more than MAX_BATCH of them; or when a revert does not apply cleanly. A
red run after the first is not acted on: the branch was red before it. Every action leaves a mark (the undo branch's
name, the issue's key) that the next pass reads, so nothing is done twice and nothing can loop.

Why the whole batch and not a search inside it: replayed over the merges of 10-24 December, a batch holds one change
at the median and four at the 90th percentile. A search would run the full set again for each step, about three hours
a time, while the branch stays red. Undoing all of it takes one packed lane, and it is right even when two changes
fail only together. The changes that were not at fault go back in with a cherry-pick.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from after_merge_faults import Fault, fault_of  # noqa: E402

BRANCHES = ("main", "docs/ranking-1-release-line")
WORKFLOWS = ("ci.yml", "feature-combos.yml")
# A green ci.yml run counts as a full one only with these. With the off switch a push skips most of them.
FULL = {"ci.yml": ("Merge gate", "Tests", "Windows check", "macOS check", "Clippy (pedantic)"), "feature-combos.yml": ()}
MAX_BATCH = 8  # the largest batch in the replay above
SAYS = ("success", "failure", "timed_out", "startup_failure")  # a cancelled run says nothing
LOOK_BACK = 10  # green runs looked at for a full one; only short ones from the time of the off switch are passed over
STUCK_HOURS = 3  # an undo pull request open this long needs a person
LABEL = "after-merge"
PREFIX = "undo/"
# Names whose verdict is the packed lane's before a merge (merge_gate.py). One must be required to merge by itself.
GATES = {"Merge gate", "Tests"}


@dataclass(frozen=True)
class Commit:
    sha: str
    message: str
    parents: int = 1

    @property
    def undoes(self) -> set[str]:
        return set(re.findall(r"This reverts commit ([0-9a-f]{40})", self.message))

    @property
    def is_revert(self) -> bool:
        # The subject alone is enough: a person who squashes an undo by hand may leave its body out.
        return bool(self.undoes) or re.match(r"revert\b|undo (#|[0-9a-f]{12}:|\d+ changes:)", self.message, re.I) is not None


@dataclass(frozen=True)
class Run:
    id: int
    sha: str
    status: str
    conclusion: str
    attempt: int = 1


@dataclass
class Seen:
    """What earlier passes left behind: undo pull requests by branch name, and the keys of issues."""
    undos: dict[str, dict] = field(default_factory=dict)  # name -> {"state": open|merged|closed, "hours": float}
    issues: set[str] = field(default_factory=set)


def undo_name(branch: str, sha: str) -> str:
    return f"{PREFIX}{branch.rsplit('/', 1)[-1]}-{sha[:12]}"


def tell(key: str, title: str, *lines: str) -> dict:
    return {"do": "tell", "key": key, "title": title, "body": "\n".join(lines)}


def decide(branch: str, commits: list[Commit], runs: list[Run], seen: Seen, is_full: Callable[[Run], bool],
           fault: Callable[[Run], Fault]) -> list[dict]:
    """The actions for one branch and one workflow. `commits` is the branch's first-parent line, newest first."""
    at = {c.sha: n for n, c in enumerate(commits)}
    runs = sorted((r for r in runs if r.sha in at), key=lambda r: (at[r.sha], -r.id))  # newest commit first
    good = {r.sha for r in runs if r.conclusion == "success"}
    # is_full costs requests, so it is asked from the newest green run back, stops at the first full one, and gives up
    # after a few: then no green run is known, and nothing is undone.
    greens = [r for r in runs if r.conclusion == "success"][:LOOK_BACK]
    green = next((at[r.sha] for r in greens if is_full(r)), None)
    if green is None:
        # Nothing can be undone yet, so old runs are left alone. Only the newest one that says something counts, and
        # its rerun may give the first green one.
        newest = next((r for r in runs if r.status != "completed" or r.conclusion in SAYS), None)
        later = [newest] if newest and newest.conclusion != "success" else []
    else:
        later = [r for r in reversed(runs) if r.sha not in good and at[r.sha] < green]
    out: list[dict] = []
    for run in later:
        short, where = run.sha[:12], f"run {run.id} on `{branch}` at {run.sha}"
        key = f"{branch}@{short}"
        if run.status != "completed":
            return out  # the oldest open question answers itself first
        if run.conclusion == "startup_failure":
            return [*out, tell(key, f"The full run on {branch} did not start", f"{where}: GitHub could not start it.",
                               "The workflow file is the likely cause. Nothing was undone.")]
        if run.conclusion not in ("failure", "timed_out"):
            continue  # cancelled: a newer push replaced it in the line, and that push's run covers it
        if run.attempt == 1:
            return [*out, {"do": "rerun", "run": run.id}]
        why = fault(run)
        if why.kind != "test":
            out.append(tell(key, f"Red full run on {branch}, and no change is to blame", f"{where} failed twice.",
                            f"Kind: {why.kind}. {why.text}", "Nothing was undone."))
            continue  # it says nothing about the code, so the next run is judged against the same green one
        return [*out, *confirmed(branch, commits, at[run.sha], green, run, why, seen, runs)]
    return out


def confirmed(branch: str, commits: list[Commit], here: int, green: int | None, run: Run, why: Fault, seen: Seen,
              runs: list[Run]) -> list[dict]:
    """The oldest confirmed red run since the last green one: undo, or say why not."""
    key = f"{branch}@{run.sha[:12]}"
    where = f"run {run.id} on `{branch}` at {run.sha}"

    def stop(reason: str) -> list[dict]:
        return [tell(key, f"Red full run on {branch}: a person has to decide", f"{where} failed twice.", why.text, reason,
                     "Nothing was undone.")]
    if (undo := seen.undos.get(undo_name(branch, run.sha))) is not None:
        return after_undo(branch, commits, run, undo, runs, seen)
    if any(u["state"] == "open" and u["base"] == branch for u in seen.undos.values()):
        return []  # one undo at a time; the run after it says whether this is still red
    if green is None:
        # One issue for the branch and not one for every push, until a green run is there to go back to.
        return [{**a, "key": f"{branch}@no-green-run"} for a in
                stop("No green full run is known before it, so the branch may have been red already.")]
    batch = commits[here:green]
    names = ", ".join(c.sha[:12] for c in batch)
    if any(c.undoes & {b.sha for b in batch} for c in commits[:here]):
        # A person undid one of them since, so the run on that revert decides.
        return still_red(branch, commits, {b.sha for b in batch}, run, runs)
    if any(c.is_revert for c in batch):
        return stop(f"One of the changes since the last green run is itself a revert, and a revert is never undone: {names}.")
    if any(c.parents != 1 for c in batch):
        return stop(f"One of the changes since the last green run is a merge commit: {names}. Undoing it would keep "
                    "the same commits from being merged again.")
    if len(batch) > MAX_BATCH:
        return stop(f"{len(batch)} changes came in since the last green run, more than the {MAX_BATCH} undone together: {names}.")
    return [{"do": "undo", "key": key, "branch": branch, "name": undo_name(branch, run.sha), "run": run.id, "red": run.sha,
             "green": commits[green].sha, "why": why.text,
             "changes": [{"sha": c.sha, "pull": pull_of(c.message)} for c in batch]}]


def after_undo(branch: str, commits: list[Commit], run: Run, undo: dict, runs: list[Run], seen: Seen) -> list[dict]:
    """The change was undone once. Never a second time: a branch still red afterwards is a person's."""
    key = f"{branch}@{run.sha[:12]}"
    if undo["state"] == "open" and undo["hours"] >= STUCK_HOURS and key not in seen.issues:
        return [tell(f"{key}-stuck", f"An undo for {branch} waits for a person",
                     f"{undo['url']} has been open for {undo['hours']:.0f} hours, and `{branch}` is red until it is merged.",
                     "Its checks may be waiting for approval, or one of them is red.")]
    # Otherwise open, and going through its checks, or closed by a person who decided against it.
    return still_red(branch, commits, {run.sha}, run, runs, undo.get("landed", "")) if undo["state"] == "merged" else []


def still_red(branch: str, commits: list[Commit], undone: set[str], run: Run, runs: list[Run], known: str = "") -> list[dict]:
    """Whether the first full run that holds the revert of `undone` (commit `known`) is red too: rerun once, then tell."""
    landed = next((n for n, c in enumerate(commits) if c.sha == known or c.undoes & undone), None)
    if landed is None:
        return []
    at = {c.sha: n for n, c in enumerate(commits)}
    for r in reversed(runs):
        if at[r.sha] > landed or r.conclusion not in ("failure", "timed_out"):
            continue
        if r.attempt == 1:
            return [{"do": "rerun", "run": r.id}]
        return [tell(f"{branch}@{run.sha[:12]}-still-red", f"{branch} is still red after an undo",
                     f"Run {r.id} at {r.sha} failed twice, and it holds the revert that landed at {commits[landed].sha}.",
                     "Nothing more is undone. A person has to look.")]
    return []


def pull_of(message: str) -> int | None:
    m = re.search(r"\(#(\d+)\)$", message.splitlines()[0]) if message else None
    return int(m[1]) if m else None


def plan_of(actions: list[dict], seen: Seen) -> dict[str, list[dict]]:
    """One plan from every branch and workflow: no issue twice, no run twice, one undo per branch."""
    plan: dict[str, list[dict]] = {"rerun": [], "undo": [], "tell": []}
    for a in actions:
        mine = plan[a["do"]]
        if a["do"] == "tell" and (a["key"] in seen.issues or a["key"] in {b["key"] for b in mine}):
            continue
        if a["do"] == "undo" and (a["key"] in seen.issues or a["branch"] in {b["branch"] for b in mine}):
            continue
        if a not in mine:
            mine.append(a)
    return plan


# ---- GitHub and git. Everything above is a function of its arguments. ----

class Hub:
    """The API through `gh`, which reads the token from GH_TOKEN."""

    def __init__(self, repo: str) -> None:
        self.repo = repo

    def call(self, path: str, token: str = "", **data: object) -> object:
        cmd = ["gh", "api", "-X", "POST" if data else "GET", f"repos/{self.repo}/{path}"]
        env = {**os.environ, **({"GH_TOKEN": token} if token else {})}
        body = json.dumps(data) if data else None
        out = subprocess.run([*cmd, "--input", "-"] if data else cmd, input=body, env=env, capture_output=True, text=True, check=True)
        return json.loads(out.stdout) if out.stdout.strip() else {}

    def post(self, path: str, token: str = "") -> None:
        env = {**os.environ, **({"GH_TOKEN": token} if token else {})}
        subprocess.run(["gh", "api", "-X", "POST", f"repos/{self.repo}/{path}"], env=env, capture_output=True, text=True, check=True)

    def text(self, path: str) -> str:
        return subprocess.run(["gh", "api", f"repos/{self.repo}/{path}"], capture_output=True, text=True, check=True,
                              errors="replace").stdout

    def pages(self, path: str, key: str = "", limit: int = 5) -> list[dict]:
        out: list[dict] = []
        for page in range(1, limit + 1):
            got = self.call(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
            rows = got[key] if key else got
            out += rows
            if len(rows) < 100:
                break
        return out

    def runs(self, workflow: str, query: str) -> list[dict]:
        return self.call(f"actions/workflows/{workflow}/runs?per_page=100&{query}")["workflow_runs"]

    def jobs(self, run: int, which: str = "latest") -> list[dict]:
        return self.pages(f"actions/runs/{run}/jobs?filter={which}", "jobs")


def git(*args: str, cwd: Path | None = None) -> str:
    # No hook, signing key or merge driver of the machine takes part.
    safe = ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]
    return subprocess.run(["git", *safe, *args], cwd=cwd, capture_output=True, text=True, check=True).stdout


def line_of(branch: str, count: int = 300) -> list[Commit]:
    out = git("log", "--first-parent", f"-{count}", "-z", "--format=%H%n%P%n%B", f"origin/{branch}")
    rows = [r.split("\n", 2) for r in out.split("\0") if r.strip()]
    return [Commit(r[0], r[2].strip(), len(r[1].split())) for r in rows]


def full_green(hub: Hub, workflow: str, run: int) -> bool:
    """Whether a green run ran everything: with the off switch a green push did not."""
    if not FULL[workflow]:
        return True
    results = {j["name"]: j["conclusion"] for j in hub.jobs(run)}
    return all(results.get(n) == "success" for n in FULL[workflow])


def read_seen(hub: Hub, now: datetime) -> Seen:
    seen = Seen()
    for branch in BRANCHES:
        for p in hub.pages(f"pulls?state=all&base={branch}&sort=created&direction=desc", limit=3):
            head = p["head"]
            # A fork can name a branch anything; only this repository's own count.
            if head["ref"].startswith(PREFIX) and (head["repo"] or {}).get("full_name", "").lower() == hub.repo.lower():
                made = datetime.fromisoformat(p["created_at"].replace("Z", "+00:00"))
                state = "merged" if p["merged_at"] else p["state"]
                seen.undos.setdefault(head["ref"], {"state": state, "base": branch, "url": p["html_url"], "landed": p["merge_commit_sha"],
                                                    "hours": (now - made).total_seconds() / 3600})
    for issue in hub.pages(f"issues?state=all&labels={LABEL}", limit=3):
        seen.issues |= set(re.findall(r"<!-- after-merge: (\S+) -->", issue.get("body") or ""))
    return seen


def look(hub: Hub, now: datetime) -> dict[str, list[dict]]:
    seen, actions = read_seen(hub, now), []
    for branch in BRANCHES:
        commits = line_of(branch)
        for workflow in WORKFLOWS:
            # A push run counts either way. A dispatched one counts only when green: it may carry a rehearsal of its own.
            rows = hub.runs(workflow, f"event=push&branch={branch}")
            rows += [r for r in hub.runs(workflow, f"event=workflow_dispatch&branch={branch}") if r["conclusion"] == "success"]
            runs = [Run(r["id"], r["head_sha"], r["status"], r["conclusion"] or "", r["run_attempt"]) for r in rows]
            def fault(run: Run, at: str = f"origin/{branch}:.github/workflows/{workflow}") -> Fault:
                return fault_of(hub.jobs(run.id, "all"), git("show", at), lambda j: hub.text(f"actions/jobs/{j}/logs"))
            actions += decide(branch, commits, runs, seen, lambda r, w=workflow: full_green(hub, w, r.id),
                              fault)
    return plan_of(actions, seen)


class Stop(Exception):
    """The undo cannot go on by itself. The text goes into the issue."""


def make_undo(undo: dict, cwd: Path | None = None) -> None:
    """Commit the reverts on a new local branch at the branch's tip, newest change first."""
    tip = f"origin/{undo['branch']}"
    git("switch", "--quiet", "-C", undo["name"], tip, cwd=cwd)
    for change in undo["changes"]:
        sha = change["sha"]
        try:
            git("revert", "--no-commit", sha, cwd=cwd)
        except subprocess.CalledProcessError as error:
            raise Stop(f"Undoing {sha} does not apply cleanly on `{undo['branch']}`, because later changes touch the same "
                       "lines.") from error
        if not git("diff", "--cached", "--name-only", cwd=cwd).strip():
            raise Stop(f"Undoing {sha} changes nothing on `{undo['branch']}`: it seems to be undone already.")
        # The original subject stays out: old ones can hold words the message check refuses today.
        git("commit", "--quiet", "-m", f"Undo {label(change)}: the full run was red", "-m", f"This reverts commit {sha}.", cwd=cwd)
    if git("rev-parse", tip, cwd=cwd).strip() == undo["red"] and git("diff", "--name-only", undo["green"], "HEAD", cwd=cwd).strip():
        raise Stop("The result is not the last green state of the branch, though nothing else was merged.")


def label(change: dict) -> str:
    return f"#{change['pull']}" if change["pull"] else change["sha"][:12]


def undo_text(undo: dict) -> tuple[str, str]:
    names = [label(c) for c in undo["changes"]]
    title = f"Undo {names[0]}: the full run was red" if len(names) == 1 else f"Undo {len(names)} changes: the full run was red"
    many = [] if len(names) == 1 else [
        "", "These came in together, and only one of them may be at fault. The rest can go back in with a new pull request:",
        "`git cherry-pick <commit>` on a fresh branch."]
    return title, "\n".join([
        f"The full run after the merge failed twice on `{undo['branch']}`: run {undo['run']} at {undo['red']}.", "", undo["why"], "",
        f"The last green full run was at {undo['green']}. This takes back everything merged between the two:", "",
        *(f"- {label(c)}\n  This reverts commit {c['sha']}." for c in undo["changes"]), *many])


def gate_required(hub: Hub, branch: str) -> bool:
    """Whether GitHub itself holds a merge until the packed lane is green. Without that, nothing merges by itself."""
    names = {c["context"] for r in hub.call(f"rules/branches/{branch.replace('/', '%2F')}")
             if r["type"] == "required_status_checks" for c in r["parameters"]["required_status_checks"]}
    old = hub.call(f"branches/{branch.replace('/', '%2F')}").get("protection", {}).get("required_status_checks", {})
    return bool(GATES & (names | set(old.get("contexts", []))))


def undo(hub: Hub, wanted: dict, own_token: str) -> None:
    """Push the reverts to a branch of their own and open a pull request, which merges the way every other does."""
    title, body = undo_text(wanted)
    step = "GitHub refused to make a label"
    try:
        ensure_label(hub)
        make_undo(wanted)
        step = "GitHub refused the push of the undo branch. A change to a workflow file needs a token with that right"
        git("push", "origin", f"HEAD:refs/heads/{wanted['name']}")
        step = "GitHub refused to open the pull request. Settings, Actions, General has to allow it"
        pull = hub.call("pulls", own_token, title=title, body=body, head=wanted["name"], base=wanted["branch"])
        hub.call(f"issues/{pull['number']}/labels", own_token, labels=[LABEL, "no-changelog"])
        if not own_token:
            raise Stop(f"{pull['html_url']} takes the changes back. Its checks wait for approval, because the workflow's own "
                       "token opened it: choose `Approve workflows to run` there, and merge it when `Merge gate` is green.")
        if not gate_required(hub, wanted["branch"]):
            raise Stop(f"{pull['html_url']} takes the changes back. It does not merge by itself, because `{wanted['branch']}` "
                       "does not require `Merge gate`. Merge it when that check is green.")
        step = f"{pull['html_url']} takes the changes back, and GitHub refused to merge it when its checks pass"
        subprocess.run(["gh", "pr", "merge", str(pull["number"]), "-R", hub.repo, "--auto", "--squash", "--subject", title, "--body", body],
                       env={**os.environ, "GH_TOKEN": own_token}, capture_output=True, text=True, check=True)
        print(f"opened {pull['html_url']}; it merges when its checks are green")
    except Stop as reason:
        open_issue(hub, tell(wanted["key"], f"Red full run on {wanted['branch']}: a person has to act", body, "", str(reason)))
    except subprocess.CalledProcessError as error:
        print(error.stderr, file=sys.stderr)
        open_issue(hub, tell(wanted["key"], f"Red full run on {wanted['branch']}: a person has to act", body, "", f"{step}."))


def ensure_label(hub: Hub) -> None:
    """The next pass finds an issue by this label, so without it the same issue would be opened every time."""
    try:
        hub.call("labels", name=LABEL, color="b60205", description="A red full run after a merge")
    except subprocess.CalledProcessError as error:
        if "already_exists" not in (error.stdout or "") + (error.stderr or ""):
            raise


def open_issue(hub: Hub, item: dict) -> None:
    ensure_label(hub)
    made = hub.call("issues", title=item["title"], body=f"{item['body']}\n\n<!-- after-merge: {item['key']} -->", labels=[LABEL])
    print(f"opened {made['html_url']}")


def release_problems(sha: str, runs: dict[str, list[dict]], is_full: Callable[[str, int], bool]) -> list[str]:
    """Why `sha` may not be released: each part of the full run must be green on exactly this commit."""
    out = []
    for workflow, rows in runs.items():
        mine = [r for r in rows if r["head_sha"] == sha and r["event"] in ("push", "workflow_dispatch")]
        if not any(r["conclusion"] == "success" and is_full(workflow, r["id"]) for r in mine):
            seen = ", ".join(f"run {r['id']} {r['conclusion'] or r['status']}" for r in mine) or "no run"
            out.append(f"{workflow}: no green full run on {sha} ({seen}). Start one with `gh workflow run {workflow} --ref "
                       "<branch>` while that branch is at this commit, then run the failed jobs here again")
    return out


def main(argv: list[str]) -> int:
    command, rest = (argv[1] if len(argv) > 1 else ""), argv[2:]
    if command not in ("decide", "rerun", "undo", "tell", "release") or bool(rest) != (command == "release"):
        print(__doc__, file=sys.stderr)
        return 2
    hub = Hub(os.environ["GITHUB_REPOSITORY"])
    if command == "decide":
        plan = look(hub, datetime.now(timezone.utc))
        print(json.dumps(plan, indent=2), file=sys.stderr)
        print(f"plan={json.dumps(plan)}")
        print("\n".join(f"{k}={str(bool(v)).lower()}" for k, v in plan.items()))
    elif command == "release":
        found = release_problems(rest[0], {w: hub.runs(w, f"head_sha={rest[0]}") for w in WORKFLOWS},
                                 lambda w, r: full_green(hub, w, r))
        print("\n".join(f"::error::{p}" for p in found) or f"the full run is green on {rest[0]}")
        return 1 if found else 0
    else:
        for item in json.loads(os.environ["PLAN"])[command]:
            if command == "rerun":
                hub.post(f"actions/runs/{item['run']}/rerun-failed-jobs")
                print(f"run {item['run']}: its failed jobs run once more")
            elif command == "undo":
                undo(hub, item, os.environ.get("UNDO_TOKEN", ""))
            else:
                open_issue(hub, item)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
