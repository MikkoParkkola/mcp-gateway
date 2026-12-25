#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Docs-only gating check for ci.yml.

Evaluates every job's `if:` against the `scope` job's possible outcomes and
asserts, for a pull request into the release line:
  * docs_only=true (scope succeeded): exactly the SKIPPED set is skipped and
    every other job runs, including every job that reads documentation;
  * scope failed, was cancelled, or produced no output: nothing is skipped
    (fail-open: a broken decision never turns into a skipped required check);
  * docs_only=false, and any push: nothing is skipped.
Job sets are named here on purpose: adding a job to ci.yml makes this fail
until someone decides which side of the line it belongs on.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_throwaway_routing import REPO, RELEASE_LINE, ROOT, evaluate  # noqa: E402,F401
import cache_writers  # noqa: E402
from gating_ctx import (  # noqa: E402,F401
    AGGREGATES, BINARY_STEPS, HEAVY_GATE, HEAVY_JUDGED, INLINE, INLINE_DECISION, KEPT, LANE_LABEL,
    MACOS_TRAIN, MERGE_GATE_JOBS, NOT_ON_PRS, POST_MERGE_PUSH, POST_MERGE_SKIPPED, PUSH_ONLY_WORKFLOWS, RELEASE_PRS,
    SAVE_FLAGS, SAVING_PUSHES, SKIPPED, as_train, ctx, runs, simulate, step_runs, with_needs,
)


def expression_value(text, github: dict, switch: str = ""):
    """A concurrency value: each `${{ }}` in `text` evaluated with GitHub's `&&`/`||` returning
    operands (Python's `and`/`or` do the same), over the subset ci.yml's concurrency block uses. `switch` is the
    repository variable PACKED_LANE.
    A value that is one expression keeps its type; one mixed with literal text is a string."""
    text = str(text).strip()

    def one(expr: str):
        expr = re.sub(r"format\('pr-\{0\}',\s*github\.event\.pull_request\.number\)",
                      f"'pr-{github.get('event', {}).get('pull_request', {}).get('number', '')}'", expr)

        def name(m):
            value = github
            for part in m.group(0).split(".")[1:]:
                value = value.get(part, "") if isinstance(value, dict) else ""
            return repr(value)
        expr = re.sub(r"\bgithub(?:\.[\w-]+)+", name, expr).replace("vars.PACKED_LANE", repr(switch))
        expr = re.sub(r"!(?!=)", " not ", expr).replace("&&", " and ").replace("||", " or ")
        return eval(expr, {"__builtins__": {}}, {})  # noqa: S307 - literals only after substitution

    whole = re.fullmatch(r"\$\{\{(.*)\}\}", text, re.S)
    if whole and "${{" not in whole.group(1):
        return one(whole.group(1))
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: str(one(m.group(1))), text)


def concurrency_errors(block: dict, switch: str = "") -> list[str]:
    """A new commit on a pull request cancels the older run; the same commit never does, so a required check is not
    left cancelled on the commit it judges. Pushes to main and the release line share a group per branch and never
    cancel: one full run at a time, the newest push next. A rerun leaves that group. All else has a group of its own.
    With the off switch: release-line pushes cancel older ones, main's keep their own, a pull request always cancels."""
    out, off = [], switch == "off"
    line, main = ({"event_name": "push", "ref": f"refs/heads/{b}", "run_id": "101", "run_attempt": "1"}
                  for b in (RELEASE_LINE, "main"))
    pr = {"event_name": "pull_request", "ref": "refs/pull/7/merge", "run_id": "107", "run_attempt": "1",
          "event": {"action": "synchronize", "pull_request": {"number": 7}}}
    cases = {
        "release-line push": (line, "line", off),
        "next release-line push": ({**line, "run_id": "102"}, "line", off),
        "rerun of a release-line push": ({**line, "run_id": "102", "run_attempt": "2"}, "line" if off else "own", off),
        "tag push": ({"event_name": "push", "ref": "refs/tags/v4.0.0", "run_id": "103"}, "own", False),
        "main push": (main, "own" if off else "main", False),
        "next main push": ({**main, "run_id": "104"}, "own" if off else "main", False),
        "rerun of a main push": ({**main, "run_id": "104", "run_attempt": "2"}, "own", False),
        "other branch push": ({"event_name": "push", "ref": "refs/heads/x", "run_id": "105"}, "own", False),
        "dispatch on the line": ({"event_name": "workflow_dispatch", "ref": f"refs/heads/{RELEASE_LINE}",
                                  "run_id": "106"}, "own", False),
        "pull request with a new commit": (pr, "pr", True),
        "pull request marked ready": ({**pr, "event": {**pr["event"], "action": "ready_for_review"}}, "pr", off),
        "pull request reopened": ({**pr, "event": {**pr["event"], "action": "reopened"}}, "pr", off),
    }
    ends = {"line": "-release-line-push", "main": "-main-push", "pr": "-pr-7"}
    for label, (github, kind, cancels) in cases.items():
        github = {"workflow": "CI", **github}
        group = str(expression_value(block.get("group", ""), github, switch))
        cancel = expression_value(block.get("cancel-in-progress", False), github, switch)
        if bool(cancel) is not cancels:
            out.append(f"concurrency: a {label} {'does not cancel' if cancels else 'cancels'} an older run")
        if not group.endswith(ends.get(kind, "-" + github["run_id"])):
            out.append(f"concurrency: a {label} has the group {group}, not its own kind's")
    return out


def ui_tests_apt_errors() -> list[str]:
    """The UI tests job must not fail because an Ubuntu mirror is down.

    On 2026-11-11 security.ubuntu.com was unreachable and `playwright install --with-deps`, which runs
    `apt-get update` first, exited 100 on every run, so the job failed at setup on the line and on every
    train. The browser comes from Playwright's own CDN and is cached; the system libraries come from apt
    and are mostly on the hosted image already. So: no `--with-deps` anywhere, and the step that installs
    the libraries retries apt and carries on with a warning when it still fails (the test step then fails
    loudly if a library is really missing)."""
    doc = yaml.safe_load((ROOT / ".github/workflows/ui-tests.yml").read_text())
    runs = [str(step.get("run", "")) for step in doc["jobs"]["playwright"]["steps"]]
    out = []
    if any("--with-deps" in run for run in runs):
        out.append("ui-tests: `playwright install --with-deps` runs apt-get update and exits 100 when the "
                   "mirror is down; install the browser and the system libraries in separate steps")
    deps = [run for run in runs if "install-deps" in run]
    if not deps:
        out.append("ui-tests: no step installs Chromium's system libraries")
    for run in deps:
        if "Acquire::Retries" not in run:
            out.append("ui-tests: the system-library step does not retry apt (-o Acquire::Retries=5)")
        if "||" not in run:
            out.append("ui-tests: the system-library step fails the job when apt is down; it must warn and go on")
        # Observed on this change's own run during the outage: apt's retries multiplied against a dead DNS
        # held the step for the job's whole 15 minutes until the timeout cancelled the job. Every apt and
        # install-deps command in the step must be bounded by `timeout`.
        for line in run.splitlines():
            code = line.strip()
            if ("apt-get " in code or "install-deps" in code) and not code.startswith(("#", "printf")):
                if "timeout " not in code:
                    out.append(f"ui-tests: an unbounded command in the system-library step: {code[:60]}")
    return out


def main() -> int:
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    errors = []
    unclassified = set(jobs) - SKIPPED - KEPT - INLINE - NOT_ON_PRS - RELEASE_PRS - MACOS_TRAIN - LANE_LABEL - MERGE_GATE_JOBS - {HEAVY_GATE}
    if unclassified:
        errors.append(f"jobs not classified for docs-only gating: {sorted(unclassified)}")
    for wf in PUSH_ONLY_WORKFLOWS:
        doc = yaml.safe_load((ROOT / ".github/workflows" / wf).read_text())
        on = doc.get(True) or doc.get("on") or {}  # PyYAML reads `on` as True
        events = {on} if isinstance(on, str) else set(on)
        if any(e.startswith("pull_request") for e in events):
            errors.append(f"{wf} gained a pull_request trigger: gate it on ci.yml's scope job")
    cases = {
        "docs-only PR": ctx("pull_request", "success", "true"),
        "code PR": ctx("pull_request", "success", "false"),
        "scope failed": ctx("pull_request", "failure", None),
        "scope failed after emitting true": ctx("pull_request", "failure", "true"),
        "scope cancelled after emitting true": ctx("pull_request", "cancelled", "true"),
        "scope cancelled": ctx("pull_request", "cancelled", None),
        "scope gave no output": ctx("pull_request", "success", None),
        "push": ctx("push", "success", "false"),
    }
    for must in ("test", "windows-check", "macos-check"):
        if must in SKIPPED:
            errors.append(f"test job {must} is in the skipped set")
    # The Windows check runs alongside the Tests job, not after it, so the
    # required path is the longer job and not their sum. It must stay
    # independent of `test` (a `needs: test` would serialise them again).
    needs_of_windows = jobs["windows-check"].get("needs") or []
    needs_of_windows = [needs_of_windows] if isinstance(needs_of_windows, str) else needs_of_windows
    if "test" in needs_of_windows:
        errors.append("windows-check needs the Tests job: it must start in parallel with it")
    # The same for the shards behind both (MIK-8482).
    shard_needs = jobs["windows-shards"].get("needs") or []
    shard_needs = [shard_needs] if isinstance(shard_needs, str) else shard_needs
    if {"test", "test-shards"} & set(shard_needs):
        errors.append("windows-shards needs the Linux suite: it must start in parallel with it")
    for name, c in cases.items():
        # A lane pull request runs every heavy job by the same docs-only rule (none is train-only).
        left_out = NOT_ON_PRS | RELEASE_PRS | MACOS_TRAIN | LANE_LABEL | MERGE_GATE_JOBS | {HEAVY_GATE}
        ran = {k for k, j in jobs.items() if k not in left_out and runs(j, c)}
        # INLINE jobs run at job level on every outcome; inline_errors checks their steps.
        want = (SKIPPED | KEPT | INLINE) - (SKIPPED if name == "docs-only PR" else set())
        if ran != want:
            errors.append(f"{name}: unexpected runs {sorted(ran - want)}, unexpected skips {sorted(want - ran)}")
        steps = {st.get("name"): st for st in jobs["capability-pins"]["steps"]}
        for step in BINARY_STEPS:
            cond = steps[step].get("if")
            active = cond is None or evaluate(str(cond), c)
            if active == (name == "docs-only PR"):
                errors.append(f"{name}: capability-pins step '{step}' {'runs' if active else 'skips'}")
    errors += cache_writers.errors() + cache_writers.self_test()
    errors += ui_tests_apt_errors()
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    on = workflow.get(True) or workflow.get("on") or {}
    if RELEASE_LINE not in (on.get("push") or {}).get("branches", []):
        errors.append(f"ci.yml does not run on a push to {RELEASE_LINE}")
    errors += pr_trigger_errors(on)
    for label, types in (("no types list", None), ("ready_for_review dropped", ["opened", "synchronize", "reopened"]),
                         ("an extra type", ["opened", "synchronize", "reopened", "ready_for_review", "edited"])):
        if not pr_trigger_errors({"pull_request": {} if types is None else {"types": types}}):
            errors.append(f"pull_request trigger self-test: '{label}' was not caught")
    errors += concurrency_errors(workflow.get("concurrency") or {}) + concurrency_errors(workflow["concurrency"], "off")
    for e in errors:
        print(f"docs-gating: {e}", file=sys.stderr)
    if not errors:
        print(f"docs-gating: {len(cases)} scope outcomes route {len(SKIPPED)} skippable and {len(KEPT)} kept jobs as expected")
    return 1 if errors else 0


def pr_trigger_errors(on: dict) -> list[str]:
    """Marking a draft ready for review must start a CI run at the same head: without the type, undrafting a PR
    starts nothing and the full set waits for the next push. The list stays exactly GitHub's three default types plus
    this one, so no other activity (an edited title, a label) starts a run."""
    want = ["opened", "synchronize", "reopened", "ready_for_review"]
    got = (on.get("pull_request") or {}).get("types")
    return [] if got == want else [f"ci.yml pull_request types are {got!r}, expected {want!r}"]


if __name__ == "__main__":
    sys.exit(main())
