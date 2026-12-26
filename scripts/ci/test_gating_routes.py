#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Per-family routing checks for ci.yml, each with the mutants that prove it can fail: the release
pull-request jobs, the macOS train jobs, the inline decision, the aggregates' cancel rows, the lane
label jobs, scope's Windows shard decision, the post-merge push and dead cache saves. The job sets and the simulation live in
gating_ctx.py; the docs-only classification itself stays in test_docs_only_gating.py."""
from __future__ import annotations

import copy
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_throwaway_routing import REPO, RELEASE_LINE, ROOT, evaluate  # noqa: E402,F401
import cache_writers  # noqa: E402
from gating_ctx import (  # noqa: E402,F401
    AGGREGATES, BINARY_STEPS, HEAVY_GATE, HEAVY_JUDGED, INLINE, INLINE_DECISION, KEPT, LANE_LABEL,
    MACOS_TRAIN, NOT_ON_PRS, POST_MERGE_PUSH, POST_MERGE_SKIPPED, PUSH_ONLY_WORKFLOWS, RELEASE_PRS,
    LANE, SAVE_FLAGS, SAVING_PUSHES, SHARDS_UNNEEDED, SKIPPED, WINDOWS_SHARD_JOBS, as_train, ctx, runs, simulate, step_runs, with_needs,
    with_scope,
)
from test_heavy_train_gating import SHARD_SKIP_LANES, contexts as routes  # noqa: E402
import test_os_shards  # noqa: E402


def release_pr_errors(jobs: dict) -> list[str]:
    """Each RELEASE_PRS job runs on a code pull request into the release line, lane
    or train, and on nothing else."""
    cases = {
        "code train": (as_train(ctx("pull_request", "success", "false")), True),
        "scope failed on a train": (as_train(ctx("pull_request", "failure", None)), True),
        "scope failed after emitting docs-only": (as_train(ctx("pull_request", "failure", "true")), True),
        "scope gave no output on a train": (as_train(ctx("pull_request", "success", None)), True),
        "docs-only train": (as_train(ctx("pull_request", "success", "true")), False),
        "code PR": (ctx("pull_request", "success", "false"), True),
        "scope failed on a PR": (ctx("pull_request", "failure", None), True),
        "docs-only PR": (ctx("pull_request", "success", "true"), False),
        "train branch from a fork": (as_train(ctx("pull_request", "success", "false"), repo="fork/x"), True),
        "a branch merely containing train/": (as_train(ctx("pull_request", "success", "false"), head="x/train/y"), True),
        "same-repo throwaway PR": (as_train(ctx("pull_request", "success", "false"), head="throwaway/x"), False),
        "release-line push": (dict(ctx("push", "success", "false")), False),
        "a train into another base": (as_train(ctx("pull_request", "success", "false")), False),
        "a code PR into another base": (ctx("pull_request", "success", "false"), False),
    }
    cases["a train into another base"][0]["github"]["base_ref"] = "main"
    cases["a code PR into another base"][0]["github"]["base_ref"] = "main"
    cases["release-line push"][0]["github"].update(POST_MERGE_PUSH)
    errors = [f"RELEASE_PRS names a job ci.yml lacks: {j}" for j in sorted(RELEASE_PRS - set(jobs))]
    for job in sorted(RELEASE_PRS & set(jobs)):
        # The routing below is evaluated on an injected scope result, so the
        # dependency and the status function it relies on are asserted here.
        needs = jobs[job].get("needs") or []
        if "scope" not in ([needs] if isinstance(needs, str) else needs):
            errors.append(f"{job}: does not need scope")
        if not re.search(r"\b(cancelled|always)\s*\(", str(jobs[job].get("if", ""))):
            errors.append(f"{job}: its if has no status function, so a skipped scope skips it")
        target = str(jobs[job].get("uses", ""))
        called = ROOT / target.removeprefix("./")
        doc = yaml.safe_load(called.read_text()) if target.startswith("./") and called.is_file() else {}
        on = doc.get(True) or doc.get("on") or {}
        if "workflow_call" not in ({on} if isinstance(on, str) else set(on)):
            errors.append(f"{job}: calls {target!r}, which declares no workflow_call")
        for label, (c, want) in cases.items():
            if runs(jobs[job], c) != want:
                errors.append(f"{job}: {label} {'skips' if want else 'runs'}")
    return errors


def macos_train_errors(jobs: dict) -> list[str]:
    """Each MACOS_TRAIN job runs on a train pull request and on non-PR events,
    and on no other pull request; its aggregate follows its shards. None needs
    scope: the docs-only and scope-failed rows below pin that a scope result never
    changes where macOS runs."""
    def event(name: str, ref: str) -> dict:
        c = ctx(name, "success", "false")
        c["github"]["ref"] = ref
        return c

    def line_push(result: str, docs_only: str | None) -> dict:
        c = event("push", f"refs/heads/{RELEASE_LINE}")
        # Both outputs scope has ever offered for a push: neither may skip macOS.
        out = {} if docs_only is None else {"docs_only": docs_only, "line_push_docs_only": docs_only}
        c["needs"]["scope"] = {"result": result, "outputs": out}
        return c
    cases = {
        "code PR": (ctx("pull_request", "success", "false"), False),
        "docs-only PR": (ctx("pull_request", "success", "true"), False),
        "scope failed on a PR": (ctx("pull_request", "failure", None), False),
        "code train": (as_train(ctx("pull_request", "success", "false")), True),
        "docs-only train": (as_train(ctx("pull_request", "success", "true")), True),
        "scope failed on a train": (as_train(ctx("pull_request", "failure", None)), True),
        "train branch from a fork": (as_train(ctx("pull_request", "success", "false"), repo="fork/x"), False),
        "a branch merely containing train/": (as_train(ctx("pull_request", "success", "false"), head="x/train/y"), False),
        "a train into main": (as_train(ctx("pull_request", "success", "false")), True),
        "push to main": (event("push", "refs/heads/main"), True),
        "release tag": (event("push", "refs/tags/v4.0.0"), True),
        "workflow dispatch": (event("workflow_dispatch", "refs/heads/main"), True),
        "release-line push": (line_push("success", "false"), True),
        "docs-only release-line push": (line_push("success", "true"), True),
        "scope failed on a release-line push": (line_push("failure", None), True),
    }
    cases["a train into main"][0]["github"]["base_ref"] = "main"
    errors = [f"MACOS_TRAIN names a job ci.yml lacks: {j}" for j in sorted(MACOS_TRAIN - set(jobs))]
    if errors:
        return errors
    # Exact: the shards need nothing, so they are created at the run's start; each aggregate waits only for them.
    for job, want_needs in (("macos-shards", []), ("macos-lib-union", ["macos-shards"]),
                            ("macos-check", ["macos-shards", "macos-lib-union"])):
        needs = jobs[job].get("needs") or []
        if sorted([needs] if isinstance(needs, str) else needs) != sorted(want_needs):
            errors.append(f"{job}: needs {needs}, not {want_needs}")
    shards, check, union = jobs["macos-shards"], jobs["macos-check"], jobs["macos-lib-union"]
    # On a same-repo train into the release line the aggregate skips: merge-train judges its shards itself
    # from the base rules (rollups_ok). Its shards still run there.
    judged_by_merge_train = {"code train", "docs-only train", "scope failed on a train"}
    for label, (c, want) in cases.items():
        shards_ran = runs(shards, c)
        after = dict(c, needs=dict(c["needs"], **{"macos-shards": {
            "result": "success" if shards_ran else "skipped", "outputs": {}}}))
        check_want = want and label not in judged_by_merge_train
        # The lib union runs wherever its shards do, a merge train included: it has no train skip.
        for job, ran, w in (("macos-shards", shards_ran, want), ("macos-check", runs(check, after), check_want),
                            ("macos-lib-union", runs(union, after), want)):
            if ran != w:
                errors.append(f"{job}: {label} {'skips' if w else 'runs'}")
    # Where the aggregate runs (a train into main stands in for every non-release-line train), it runs
    # whatever its shards did, so a failed or cancelled shard turns it red rather than leaving it skipped.
    for result in ("failure", "cancelled"):
        c = as_train(ctx("pull_request", "success", "false"))
        c["github"]["base_ref"] = "main"
        c = dict(c, needs=dict(c["needs"], **{"macos-shards": {"result": result, "outputs": {}}}))
        if not runs(check, c):
            errors.append(f"macos-check: a train with a {result} shard skips")
        if not runs(union, c):
            errors.append(f"macos-lib-union: a train with a {result} shard skips")
    return errors


def inline_errors(jobs: dict) -> list[str]:
    """Each INLINE job is created at the run's start (no `needs: scope`) on every pull request but a throwaway.
    Right after checkout its `docs` step runs the PR classifier, continue-on-error; every later step skips only
    when that step SUCCEEDED and said docs_only=true (fail-open, as scope's own rule)."""
    errors = [f"INLINE names a job ci.yml lacks: {j}" for j in sorted(INLINE - set(jobs))]
    pr = ctx("pull_request", "success", "false")
    # (decision outcome, its docs_only output, whether every later step runs)
    rows = [("success", "true", False), ("success", "false", True), ("success", None, True),
            ("failure", "true", True), ("failure", None, True), ("cancelled", "true", True), ("skipped", None, True)]
    for job in sorted(INLINE & set(jobs)):
        j = jobs[job]
        if j.get("needs"):
            errors.append(f"{job}: needs {j['needs']}, so it is created only after that job has had a runner")
        if not runs(j, ctx("pull_request", "success", "true")):
            errors.append(f"{job}: a docs-only PR skips the job itself; its steps must decide")
        if runs(j, as_train(ctx("pull_request", "success", "false"), head="throwaway/x")):
            errors.append(f"{job}: a same-repo throwaway PR runs it")
        steps = j.get("steps") or []
        ids = [st.get("id") for st in steps]
        if "docs" not in ids:
            errors.append(f"{job}: no `docs` decision step")
            continue
        i = ids.index("docs")
        decision = steps[i]
        if any(not str(st.get("uses", "")).startswith("actions/checkout@") for st in steps[:i]):
            errors.append(f"{job}: a step other than checkout runs before the docs decision")
        if decision.get("continue-on-error") is not True:
            errors.append(f"{job}: the docs decision is not continue-on-error, so a failed decision fails the job")
        run = str(decision.get("run", ""))
        if INLINE_DECISION not in run:
            errors.append(f"{job}: the docs decision does not run {INLINE_DECISION}")
        elif "changed-scope.sh --self-test" not in run.split(INLINE_DECISION)[0]:
            errors.append(f"{job}: the docs decision does not self-test the classifier first")
        # `||` or `set +e` could mask a failed self-test or classifier into a docs-only answer; errexit must hold
        # from the first line, and the output must be published.
        if ("||" in run or "set +" in run or not run.lstrip().startswith("set -euo pipefail\n")
                or 'tee -a "$GITHUB_OUTPUT"' not in run):
            errors.append(f"{job}: the docs decision masks a failure (||, set +e, no errexit) or publishes no output")
        scope_env = next((st.get("env") or {} for st in jobs.get("scope", {}).get("steps") or [] if st.get("id") == "decide"), {})
        for var in ("MERGE_SHA", "HEAD_SHA", "PR_NUMBER", "REPO_URL"):
            mine = (decision.get("env") or {}).get(var)
            if not mine or mine != scope_env.get(var):
                errors.append(f"{job}: the docs decision's {var} is missing or differs from scope's")
        line_push = dict(ctx("push", "success", "false"))
        line_push["github"] = dict(line_push["github"], **POST_MERGE_PUSH)
        if step_runs(decision, line_push):
            errors.append(f"{job}: the docs decision runs on a release-line push")
        for st in steps[i + 1:]:
            if not step_runs(st, dict(line_push, steps={})):
                errors.append(f"{job}: a release-line push skips '{st.get('name') or st.get('uses') or st.get('run')}'")
        if not step_runs(decision, pr):
            errors.append(f"{job}: the docs decision does not run on a pull request")
        for outcome, docs_only, want in rows:
            out = {} if docs_only is None else {"docs_only": docs_only}
            c = dict(pr, steps={"docs": {"outcome": outcome, "outputs": out}})
            for st in steps[i + 1:]:
                if step_runs(st, c) != want:
                    errors.append(f"{job}: decision {outcome}+{docs_only} {'skips' if want else 'runs'} "
                                  f"'{st.get('name') or st.get('uses') or st.get('run')}'")
    return errors


def aggregate_cancel_errors(jobs: dict) -> list[str]:
    """On an os-sensitive lane PR (where all four run; on a train merge-train judges them instead) each
    aggregate runs after a failed, skipped or green shard, but a cancelled run creates no aggregate:
    always() created them after the cancel and left the run queued for a runner,
    holding the newer run in the concurrency group behind it."""
    errors = []
    for job in AGGREGATES:
        needs = jobs[job].get("needs") or []
        needs = [needs] if isinstance(needs, str) else needs
        for result in ("success", "failure", "skipped"):
            for cancelled in (False, True):
                c = ctx("pull_request", "success", "false")
                c["github"]["event"]["pull_request"]["labels"] = [{"name": "os-sensitive"}]
                c["needs"] = {n: {"result": result, "outputs": {}} for n in needs}
                c["_status"] = dict(c["_status"], cancelled=cancelled)
                if runs(jobs[job], c) == cancelled:
                    run = "cancelled run" if cancelled else "run"
                    errors.append(f"{job}: a {run} with {result} shards {'runs' if cancelled else 'skips'} it")
    return errors


def lane_label_errors(jobs: dict) -> list[str]:
    """The os-int check runs on every same-repo lane pull request into the release line, docs-only or not; the macOS
    int shard runs there only with the os-int label. Neither runs on a train, a throwaway, a fork, another base or a push."""
    def lane(*labels: str, **kw) -> dict:
        c = as_train(ctx("pull_request", "success", kw.pop("docs_only", "false")), head=kw.pop("head", "feature/x"),
                     repo=kw.pop("repo", REPO))
        c["github"]["event"]["pull_request"]["labels"] = [{"name": x} for x in labels]
        if "base" in kw:
            c["github"]["base_ref"] = kw["base"]
        return c

    push = dict(ctx("push", "success", "false"))
    push["github"].update(POST_MERGE_PUSH)
    # (case, context, os-int-label runs, macos-int-lane runs)
    cases = [
        ("lane PR without the label", lane(), True, False),
        ("lane PR with the label", lane("os-int"), True, True),
        ("docs-only lane PR with the label", lane("os-int", docs_only="true"), True, True),
        ("the os-sensitive label alone", lane("os-sensitive"), True, False),
        ("both labels", lane("os-int", "os-sensitive"), True, True),
        ("a label of similar name", lane("os-int-not"), True, False),
        ("a train with the label", lane("os-int", head="train/20261027-1"), False, False),
        ("a branch merely containing train/", lane("os-int", head="x/train/y"), True, True),
        ("a throwaway with the label", lane("os-int", head="throwaway/x"), False, False),
        ("a fork with the label", lane("os-int", repo="fork/x"), False, False),
        ("a PR into main with the label", lane("os-int", base="main"), False, False),
        ("a release-line push", push, False, False),
    ]
    errors = [f"LANE_LABEL names a job ci.yml lacks: {j}" for j in sorted(LANE_LABEL - set(jobs))]
    if errors:
        return errors
    for label, c, check_want, macos_want in cases:
        for job, want in (("os-int-label", check_want), ("macos-int-lane", macos_want)):
            if runs(jobs[job], c) != want:
                errors.append(f"{job}: {label} {'skips' if want else 'runs'}")
    # The check reads the pull request's own diff: against the merge commit's first parent, not the moving base tip.
    check_runs = " ".join(str(st.get("run", "")) for st in jobs["os-int-label"]["steps"])
    if "os_sensitive_diff.py --base HEAD^1 --head HEAD" not in check_runs or '--expect-second-parent "$PR_HEAD_SHA"' not in check_runs:
        errors.append("os-int-label: the check must diff HEAD against HEAD^1 (the merge's first parent) and refuse a checkout "
                      "whose second parent is not the pull request's head")
    # The lane's macOS job is the train's int shard, and only it: its suite with the shard named int, then its lib part,
    # which holds the rows that start the gateway binary the suite built.
    lane_runs = [str(st.get("run", "")) for st in jobs["macos-int-lane"]["steps"] if "shard_tests.py" in str(st.get("run", ""))]
    train = [str(st.get("run", "")) for st in jobs["macos-shards"]["steps"] if "shard_tests.py" in str(st.get("run", ""))]
    train_int = [r.replace("${{ matrix.shard }}", "int") for r in train if "matrix.shard" in r or " macos int-lib " in r]
    if lane_runs != train_int:
        errors.append(f"macos-int-lane runs {lane_runs}, the train's int shard runs {train_int}")
    return errors


def label_exists_errors(jobs: dict) -> list[str]:
    """The os-int-label job is red when a label CI reads is gone: its lookup step, run with a `gh` that knows $KNOWN."""
    step = next((st for st in jobs["os-int-label"]["steps"] if "/labels/" in str(st.get("run", ""))), None)
    if step is None:
        return ["os-int-label: no step looks the labels up"]
    errors = []
    with tempfile.TemporaryDirectory() as tmp:
        gh = Path(tmp, "gh")
        gh.write_text('#!/bin/sh\nfor l in $KNOWN; do [ "${2##*/}" = "$l" ] && echo "$l" && exit 0; done\necho "HTTP 404"; exit 1\n')
        gh.chmod(0o755)
        for known, want in (("os-int windows-shards", 0), ("os-int", 1), ("windows-shards", 1)):
            env = {"PATH": f"{tmp}:{os.environ['PATH']}", "KNOWN": known, "GITHUB_REPOSITORY": REPO}
            code = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], env=env, capture_output=True).returncode
            if code != want:
                errors.append(f"os-int-label: with only the labels '{known}' the lookup exits {code}, not {want}")
    return errors


def windows_decision_errors(jobs: dict) -> list[str]:
    """scope publishes `windows_shards` from a step of its own that runs on a same-repository lane and nowhere else, and
    over the whole graph a `false` there takes away the two shard jobs on a lane and nothing anywhere else. What the
    step runs is not pinned: switching the rule off edits that line alone."""
    scope = jobs["scope"]
    m = re.fullmatch(r"\$\{\{ steps\.([\w-]+)\.outputs\.windows_shards \}\}", str((scope.get("outputs") or {}).get("windows_shards", "")))
    step = next((st for st in scope["steps"] if m and st.get("id") == m.group(1)), None)
    if step is None or step["id"] == "decide":
        return ["scope: no output windows_shards published from a step of its own"]
    errors = []
    for label, (c, _) in routes().items():
        lane = label in SHARD_SKIP_LANES
        if step_runs(step, c) != lane:
            errors.append(f"scope: {label} {'skips' if lane else 'runs'} the Windows shard decision")
        today = simulate(jobs, with_scope(c, "success", None), keep_scope=True)
        for output in ("true", "false"):
            want = today - WINDOWS_SHARD_JOBS if lane and output == "false" else today
            got = simulate(jobs, with_scope(c, "success", output), keep_scope=True)
            if got != want:
                errors.append(f"scope: {label} with windows_shards {output} changes {sorted(got ^ want)}")
    return errors


def post_merge_errors(jobs: dict) -> list[str]:
    """A release-line push runs everything but POST_MERGE_SKIPPED and NOT_ON_PRS, and the macOS jobs."""
    errors = []
    unknown = POST_MERGE_SKIPPED - set(jobs)
    if unknown:
        errors.append(f"POST_MERGE_SKIPPED names jobs ci.yml lacks: {sorted(unknown)}")
    c = ctx("push", "success", "false")
    c["github"].update(POST_MERGE_PUSH)
    ran = simulate(jobs, c) - NOT_ON_PRS - LANE_LABEL
    want = ((SKIPPED | KEPT | INLINE) - POST_MERGE_SKIPPED) | MACOS_TRAIN
    if ran != want:
        errors.append(f"release-line push: unexpected runs {sorted(ran - want)}, unexpected skips {sorted(want - ran)}")
    return errors


def dead_save_errors(jobs: dict) -> list[str]:
    """Refuse a dead cache save. Saves are meant for pushes to the release line or main, the runs whose caches pull
    requests restore (by policy: a manual dispatch on the line would also write a restorable cache, but dispatches are
    rare and are not a warming route); which save conditions are allowed at all is cache_writers.py's rule, not this
    check's. A step whose save condition is true on none of the pushes its job runs on, or that its own `if` keeps
    from running there, never saves, yet reads as
    warming: macos-shards built cold on every train while its step looked like it kept a cache (measured 2026-11-25).
    Such a step must say false. Clippy's `check` runs on the release-line push for exactly that reason (comment above
    POST_MERGE_SKIPPED)."""
    runs_on = {}
    for ref in SAVING_PUSHES:
        c = ctx("push", "success", "false")
        c["github"].update({"event_name": "push", "ref": ref})
        runs_on[ref] = (c, simulate(jobs, c))
    errors = []
    for job_id, job in sorted(jobs.items()):
        for step in job.get("steps") or []:
            uses = str(step.get("uses", ""))
            flag = next((f for prefix, f in SAVE_FLAGS.items() if uses.startswith(prefix)), None)
            if flag is None:
                continue
            value = (step.get("with") or {}).get(flag, True)
            if cache_writers.is_literal_false(value):
                continue
            if not any(job_id in ran and step_runs(step, c) and (value is True or bool(evaluate(str(value), c)))
                       for c, ran in runs_on.values()):
                errors.append(f"{job_id}: its {uses.split('@')[0]} step's {flag} is true on no push this job runs "
                              f"on (release line, main), so it never saves; write {flag}: false")
    return errors


def main() -> int:
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    errors = []
    errors += release_pr_errors(jobs)
    errors += macos_train_errors(jobs)
    errors += lane_label_errors(jobs) + label_exists_errors(jobs) + windows_decision_errors(jobs)
    errors += post_merge_errors(jobs)
    errors += dead_save_errors(jobs)
    # test_os_shards.py must load alone, so it spells the condition out instead of importing it.
    if test_os_shards.SHARDS_UNNEEDED != SHARDS_UNNEEDED:
        errors.append("test_os_shards.py's SHARDS_UNNEEDED differs from gating_ctx.py's")
    # The Windows decision's checks must be able to fail: each mutant is caught by the row named beside it.
    def step_unlaned(j: dict) -> None:
        for st in j["scope"]["steps"]:
            if LANE in str(st.get("if", "")):
                st["if"] = "${{ github.event_name == 'pull_request' }}"
    for label, mutate, expected in (
        ("the output missing from scope", lambda j: j["scope"]["outputs"].pop("windows_shards", None),
         "scope: no output windows_shards published from a step of its own"),
        ("the decision step loses its lane condition", step_unlaned, "scope: code train runs the Windows shard decision"),
        ("the lib shards ignore the decision", lambda j: j["windows-lib-shards"].update(
            {"if": "${{ !cancelled() }}"}), "scope: code PR with windows_shards false changes ['windows-lib-shards']"),
    ):
        mutated = copy.deepcopy(jobs)
        mutate(mutated)
        if expected not in windows_decision_errors(mutated):
            errors.append(f"Windows decision self-test: '{label}' was not caught by: {expected}")
    # The macOS cases must be able to fail: each mutant is caught by the case
    # named beside it, not merely by some case.
    # The train gate, with the os-sensitive label's alternative inside it.
    gate = (" && (github.event_name != 'pull_request' || (startsWith(github.head_ref, 'train/')"
            " && github.event.pull_request.head.repo.full_name == github.repository)"
            " || (github.event_name == 'pull_request' && github.base_ref == 'docs/ranking-1-release-line'"
            " && contains(github.event.pull_request.labels.*.name, 'os-sensitive')))")
    def ungate(j: dict, job: str) -> None:
        j[job]["if"] = str(j[job]["if"]).replace(gate, "")
    def waits_on_scope(j: dict) -> None:
        j["macos-shards"]["needs"] = "scope"
    def line_push_skip(j: dict, clause: str) -> None:
        j["macos-shards"]["needs"] = "scope"
        j["macos-shards"]["if"] = str(j["macos-shards"]["if"]).replace(" }}", f" && {clause} }}}}")
    def skips_docs_only(j: dict) -> None:
        j["macos-shards"]["needs"] = "scope"
        j["macos-shards"]["if"] = str(j["macos-shards"]["if"]).replace(
            " }}", " && needs.scope.outputs.docs_only != 'true' }}")
    def fork_trains_too(j: dict) -> None:
        for job in MACOS_TRAIN:
            j[job]["if"] = str(j[job]["if"]).replace(
                " && github.event.pull_request.head.repo.full_name == github.repository) ||", ") ||")
    def check_loses_always(j: dict) -> None:
        j["macos-check"]["if"] = str(j["macos-check"]["if"]).replace("${{ !cancelled() && ", "${{ ")
    macos_mutants = {
        "macos-shards loses its train gate": (lambda j: ungate(j, "macos-shards"), "macos-shards: code PR runs"),
        "macos-check loses its train gate": (lambda j: ungate(j, "macos-check"), "macos-check: code PR runs"),
        "macOS waits on the scope job": (waits_on_scope, "macos-shards: needs scope, not []"),
        "macOS skips a docs-only change": (skips_docs_only, "macos-shards: docs-only train skips"),
        "a fork's train branch gets macOS": (fork_trains_too, "macos-shards: train branch from a fork runs"),
        "macos-check loses !cancelled()": (check_loses_always, "macos-check: a train with a failure shard skips"),
        "macOS skips every release-line push again": (
            lambda j: line_push_skip(j, "!(github.event_name == 'push' && github.ref == 'refs/heads/docs/ranking-1-release-line')"),
            "macos-shards: release-line push skips"),
        "macOS skips a docs-only release-line push again": (
            lambda j: line_push_skip(j, "!(github.event_name == 'push' && needs.scope.outputs.docs_only == 'true')"),
            "macos-shards: docs-only release-line push skips"),
    }
    for label, (mutate, expected) in macos_mutants.items():
        mutated = copy.deepcopy(jobs)
        mutate(mutated)
        if expected not in macos_train_errors(mutated):
            errors.append(f"macOS self-test: '{label}' was not caught by: {expected}")
    errors += inline_errors(jobs)
    # The inline decision must be able to fail: each mutant is caught by the row named beside it.
    def unguard_outcome(j: dict) -> None:
        for st in j["check"]["steps"]:
            if "if" in st:
                st["if"] = str(st["if"]).replace("steps.docs.outcome == 'success' && ", "")
    inline_mutants = {
        "the guard trusts a failed decision": (unguard_outcome, "check: decision failure+true skips"),
        "a work step loses its guard": (lambda j: j["check"]["steps"][-1].pop("if", None),
                                        "check: decision success+true runs"),
        "the decision loses continue-on-error": (
            lambda j: [st.pop("continue-on-error", None) for st in j["check"]["steps"]],
            "check: the docs decision is not continue-on-error"),
        "Clippy waits on the scope job again": (lambda j: j["check"].update({"needs": "scope"}), "check: needs scope"),
        "Clippy waits behind fmt": (lambda j: j["check"].update({"needs": "fmt"}), "check: needs fmt"),
        "a failed self-test is masked": (
            lambda j: [st.update({"run": str(st["run"]).replace("--self-test\n", "--self-test || true\n")})
                       for st in j["check"]["steps"] if st.get("id") == "docs"],
            "check: the docs decision masks a failure"),
        "the decision reads another PR head": (
            lambda j: [st["env"].update({"HEAD_SHA": "${{ github.sha }}"}) for st in j["check"]["steps"] if st.get("id") == "docs"],
            "check: the docs decision's HEAD_SHA is missing or differs from scope's"),
        "errexit is turned off": (
            lambda j: [st.update({"run": str(st["run"]).replace("set -euo pipefail\n", "set -euo pipefail\nset +e\n")})
                       for st in j["check"]["steps"] if st.get("id") == "docs"],
            "check: the docs decision masks a failure"),
        "an input is dropped from both decisions": (
            lambda j: [st["env"].pop("PR_NUMBER") for job in ("check", "scope") for st in j[job]["steps"]
                       if st.get("id") in ("docs", "decide")],
            "check: the docs decision's PR_NUMBER is missing"),
        "a work step is PR-only": (lambda j: j["check"]["steps"][-1].update({"if": "github.event_name == 'pull_request'"}),
                                   "check: a release-line push skips"),
        "the decision trusts an untested classifier": (
            lambda j: [st.update({"run": str(st["run"]).replace("bash scripts/ci/changed-scope.sh --self-test\n", "")})
                       for st in j["check"]["steps"] if st.get("id") == "docs"],
            "check: the docs decision does not self-test the classifier first"),
    }
    for label, (mutate, expected) in inline_mutants.items():
        mutated = copy.deepcopy(jobs)
        mutate(mutated)
        if not any(e.startswith(expected) for e in inline_errors(mutated)):
            errors.append(f"inline self-test: '{label}' was not caught by: {expected}")
    errors += aggregate_cancel_errors(jobs)
    # The cancel rows must be able to fail: always() back on any one aggregate is caught.
    for job in AGGREGATES:
        mutated = copy.deepcopy(jobs)
        mutated[job]["if"] = str(mutated[job]["if"]).replace("${{ !cancelled() && ", "${{ always() && ")
        expected = f"{job}: a cancelled run with failure shards runs it"
        if expected not in aggregate_cancel_errors(mutated):
            errors.append(f"cancel self-test: always() on {job} was not caught by: {expected}")
    # The feature-combination routing must be able to fail: each mutant is caught by the case named beside it.
    fc = "feature-combos-pr"
    train_only = ("${{ !cancelled() && github.event_name == 'pull_request' && github.base_ref == 'docs/ranking-1-release-line'"
                  " && startsWith(github.head_ref, 'train/') && github.event.pull_request.head.repo.full_name == github.repository"
                  " && (needs.scope.result != 'success' || needs.scope.outputs.docs_only != 'true') }}")
    throwaway = (" && !(github.event.pull_request.head.repo.full_name == github.repository"
                 " && startsWith(github.head_ref, 'throwaway/'))")
    docs = " && (needs.scope.result != 'success' || needs.scope.outputs.docs_only != 'true')"
    def fc_set(j: dict, cond: str) -> None:
        j[fc]["if"] = cond
    fc_mutants = {
        "feature combinations stay train-only": (lambda j: fc_set(j, train_only), f"{fc}: code PR skips"),
        "feature combinations run on a throwaway": (
            lambda j: fc_set(j, str(j[fc]["if"]).replace(throwaway, "")), f"{fc}: same-repo throwaway PR runs"),
        "feature combinations run on a docs-only change": (
            lambda j: fc_set(j, str(j[fc]["if"]).replace(docs, "")), f"{fc}: docs-only PR runs"),
    }
    for label, (mutate, expected) in fc_mutants.items():
        mutated = copy.deepcopy(jobs)
        if fc not in mutated:
            errors.append(f"feature-combos self-test: ci.yml has no {fc} job")
            break
        before = str(mutated[fc].get("if", ""))
        mutate(mutated)
        if str(mutated[fc].get("if", "")) == before:
            errors.append(f"feature-combos self-test: '{label}' changed nothing (clause not found)")
        elif expected not in release_pr_errors(mutated):
            errors.append(f"feature-combos self-test: '{label}' was not caught by: {expected}")
    # The post-merge check must be able to fail: each mutation is caught.
    mutations = {
        "a heavy job loses its post-merge skip": lambda j: j["test"].update(
            {"if": str(j["test"]["if"]).replace(" && !(github.event_name == 'push' && github.ref == 'refs/heads/docs/ranking-1-release-line')", "")}),
        "a kept job comes to depend on a skipped one": lambda j: j["release-criteria"].update({"needs": "test"}),
        "a kept job skips the release-line push": lambda j: j["file-size-ceiling"].update(
            {"if": "${{ github.event_name != 'push' }}"}),
    }
    for label, mutate in mutations.items():
        mutated = copy.deepcopy(jobs)
        mutate(mutated)
        if not post_merge_errors(mutated):
            errors.append(f"post-merge self-test: '{label}' was not caught")
    # The dead-save check must be able to fail: a release-line save put on windows-shards (it runs on main pushes
    # only, where that condition is false) is caught, and so is a step with no save-if in macos-int-lane (it runs on
    # no push, so even the action's save-always default never fires).
    line_save = "${{ github.ref == 'refs/heads/docs/ranking-1-release-line' }}"
    for label, job, edit in (("a release-line save", "windows-shards", lambda w: w.update({"save-if": line_save})),
                             ("no save-if", "macos-int-lane", lambda w: w.pop("save-if", None)),
                             # linux-lib-union runs on main pushes only: its line-or-main uv save is live, a
                             # line-only one is dead (the real ci.yml passing shows the live form is accepted).
                             ("a release-line uv save", "linux-lib-union",
                              lambda w: w.update({"save-cache": line_save}))):
        mutated = copy.deepcopy(jobs)
        for step in mutated[job]["steps"]:
            if str(step.get("uses", "")).startswith(("Swatinem/rust-cache@", "astral-sh/setup-uv@")):
                edit(step["with"])
        if not any(e.startswith(f"{job}:") for e in dead_save_errors(mutated)):
            errors.append(f"dead-save self-test: {label} on {job} was not caught")
    # A save written `${{ false }}` says false, as cache_writers.is_literal_false reads it: not a dead save.
    mutated = copy.deepcopy(jobs)
    wrapped = 0
    for step in mutated["macos-shards"]["steps"]:
        if str(step.get("uses", "")).startswith("Swatinem/rust-cache@"):
            step["with"]["save-if"] = "${{ false }}"
            wrapped += 1
    if not wrapped:
        errors.append("dead-save self-test: macos-shards has no rust-cache step (changed nothing)")
    elif any(e.startswith("macos-shards:") for e in dead_save_errors(mutated)):
        errors.append("dead-save self-test: a `${{ false }}` save-if on macos-shards was refused")
    # A step that never runs never saves, whatever its save flag says: its own `if` counts, as in
    # cache_writers.py. linux-lib-union's live save, behind an `if` false on every push, is caught.
    for label, cond in (("if: false", False),
                        ("an if false on every push", "${{ github.event_name == 'pull_request' }}")):
        mutated = copy.deepcopy(jobs)
        gated = 0
        for step in mutated["linux-lib-union"]["steps"]:
            if str(step.get("uses", "")).startswith(("Swatinem/rust-cache@", "astral-sh/setup-uv@")):
                step["if"] = cond
                gated += 1
        if not gated:
            errors.append("dead-save self-test: linux-lib-union has no cache step (changed nothing)")
        elif not any(e.startswith("linux-lib-union:") for e in dead_save_errors(mutated)):
            errors.append(f"dead-save self-test: a live save behind {label} on linux-lib-union was not caught")
    # The step's `if` and its save flag must hold on the SAME push: a job running on every push (no job if)
    # whose step runs only on main while it saves only on the release line never saves; the same step
    # saving on main is live; a `${{ false }}` step if never runs.
    line_ref, main_ref = f"${{{{ github.ref == 'refs/heads/{RELEASE_LINE}' }}}}", "${{ github.ref == 'refs/heads/main' }}"
    for label, step_if, save_if, dead in (("a step on main saving on the line", main_ref, line_ref, True),
                                         ("a step on main saving on main", main_ref, main_ref, False),
                                         ("a `${{ false }}` step if", "${{ false }}", True, True)):
        probe = {"probe": {"steps": [{"uses": "Swatinem/rust-cache@x", "if": step_if, "with": {"save-if": save_if}}]}}
        caught = any(e.startswith("probe:") for e in dead_save_errors(probe))
        if caught != dead:
            errors.append(f"dead-save self-test: {label} was {'accepted' if dead else 'refused'}")
    for e in errors:
        print(f"gating-routes: {e}", file=sys.stderr)
    if not errors:
        print("gating-routes: release, macOS, inline, cancel, lane-label, Windows decision, post-merge and dead-save routes hold")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
