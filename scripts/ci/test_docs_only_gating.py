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
from test_throwaway_routing import REPO, RELEASE_LINE, ROOT, evaluate  # noqa: E402
import cache_writers  # noqa: E402

SKIPPED = {
    "kani", "fmt", "audit",
    "helm-chart-smoke", "helm-oci-roundtrip", "helm-supply-chain", "helm-airgap",
    "k8s-kind-rollback", "upgrade-rehearsal", "service-template-smoke",
    "usability-smoke",
    # One SDK journey test (tests/task_upstream_recovery_sdk.rs); it reads no docs file.
    "task-sdk-recovery",
    # Real gws against the gws capability files; no docs file is read.
    "gws-dry-run",
    # One keychain test against a real Secret Service; no docs file is read.
    "linux-keychain",
}
# On the run's longest chain, so they do not wait for scope (a `needs: scope` job is created only once scope
# has had a runner, then queues again: Clippy 22 + 18 min on train run 48357638139). The job always runs and
# decides docs-only in its own `docs` step; on a docs-only PR every later step skips, so the check reports
# success, not skipped. A failed, cancelled or silent decision runs every step. Checked by inline_errors.
INLINE = {"check", "check-registry", "check-probes"}
INLINE_DECISION = 'bash scripts/ci/changed-scope.sh "$MERGE_SHA" "$PR_NUMBER" "$HEAD_SHA"'
# Workflows with no pull_request trigger: they cannot run on a docs-only PR, so
# they need no gate. Gaining a pull_request trigger fails main() until gated.
PUSH_ONLY_WORKFLOWS = ("affected-map.yml", "codeql.yml", "feature-combos.yml", "mingw-debs.yml", "packaged-suite.yml")
# Every job that runs tests stays on docs-only PRs, except task-sdk-recovery
# and gws-dry-run (neither reads a docs file): tests read docs files
# (include_str!, doc-claim tests), in the lib/bin suite as well as tests/.
KEPT = {
    "scope", "public-repo-hygiene", "test", "windows-check",
    # Their shards (MIK-8482): the aggregates above only read these results.
    "test-shards", "windows-shards", "windows-clippy",
    # Windows' one lib test exe build and the four lib legs that run from it.
    "windows-lib-build", "windows-lib-shards",
    # The lib test binary in parts, the union check over them, the gateway binary the lib shards' sandbox rows
    # launch, and the lib shards that run them.
    "linux-lib-build", "linux-lib-union", "linux-gateway-bin", "test-shards-lib",
    "orphan-test-modules",
    # Compiles every test target from the packaged crate: a test that reads a
    # repository file (docs included) the package leaves out only fails here.
    "package-tests", "public-claims", "release-script-tests",
    "release-criteria", "capability-pins", "secrets-scan", "secret-leak-lint",
    "file-size-ceiling", "control-drift-probes", "registry-packages",
    # A few seconds of Python; a docs-only change is simply not judged.
    "event-source-scope", "timing-asserts", "request-panics", "doc-backticks",
    # The unlocked-install checker's self-test, against stub binaries: seconds, no build.
    "unlocked-install-checker",
    # Release signing's own unit tests; docker-build waits for them.
    "release-signing-checks",
    # The required Clippy verdict over the INLINE parts: they run on a docs-only PR, so it judges them there too;
    # a skipped verdict would pass branch protection over a failed part.
    "clippy-pedantic",
}
# Never run on an ordinary pull request (tag, dispatch or throwaway only).
NOT_ON_PRS = {"test-throwaway-hosted", "test-trusted", "docker-build", "docker-manifest",
              "packaged-suite-rehearsal", "binary-signing-rehearsal", "binary-sbom-rehearsal",
              "helm-chart-publish"}  # dispatch-only, or a tag
# Runs on a pull request into the release line, lane or merge train, that is not
# docs-only and not a throwaway; feature-combos.yml covers every release-line push.
# Checked by its own cases below, so it is in neither SKIPPED nor KEPT.
RELEASE_PRS = {"feature-combos-pr"}
# On a pull request, macOS runs only for a merge train (a `train/` branch in
# this repository), docs-only or not, into any base; every non-PR event runs it,
# every release-line push included (docs-only too: rare, and a skipped macOS leg
# reads distinctly to the train tooling). A lane PR into the release line labelled
# os-sensitive runs them too (test_os_label_routing.py). None of them needs scope: the
# shards are created at the run's start, and the two aggregates wait only for the
# shards (and the union). Checked by its own cases below, so it is in neither SKIPPED nor KEPT.
MACOS_TRAIN = {"macos-shards", "macos-check", "macos-lib-union"}
# Lane pull requests into the release line only (never a train, a throwaway, a fork or another base), and no push:
# the os-int label's check, and the macOS int shard that label turns on. Checked by lane_label_errors below, so they
# are in neither SKIPPED nor KEPT. Both skip a release-line push (POST_MERGE_SKIPPED).
LANE_LABEL = {"os-int-label", "macos-int-lane"}
# Judged on a merge train by HEAVY_GATE (scripts/ci/test_heavy_train_gating.py).
# Each also runs on a lane pull request by its SKIPPED or KEPT rule above, so a
# Windows, feature or release-tooling break fails the pull request that made it.
HEAVY_JUDGED = {
    "windows-shards", "windows-lib-build", "windows-lib-shards", "windows-clippy", "windows-check",
    "release-script-tests", "task-sdk-recovery", "gws-dry-run", "linux-keychain", "kani", "upgrade-rehearsal",
    "feature-combos-pr",
}
# Kani is not train-only: a lane pull request that is not docs-only runs it too, so code that
# does not compile under cfg(kani) fails its own CI, not a train (train 40l attempt 2 lost a full
# train CI to two assert!-only variables). It stays in SKIPPED and POST_MERGE_SKIPPED.
HEAVY_GATE = "heavy-gate"
BINARY_STEPS = ("Build the shipped binary", "Verify pins with cap validate (real files accepted, tampered copy refused)")

# Skipped on a push to the release line (MIK-8163, merge skew); every other job
# that runs on a pull request also runs on that push, so a check two green PRs
# break together goes red on the merge. Each skip names what covers it instead.
POST_MERGE_SKIPPED = {
    # packaged-suite.yml runs `cargo test --all-features` on every release-line push.
    # (package-tests, a build of that crate, keeps running: #1812 pins it to every ref.)
    "test",
    # Per-item properties two clean PRs cannot break together; the tag reruns them.
    # (`check`, the pedantic clippy job, is NOT skipped on a release-line push: a pull request can
    # only restore a cache saved on the release line, so its push run is what keeps the Linux
    # clippy build cache warm for every lane PR and train; without it each PR rebuilds ~350
    # dependencies for each of the job's eight cargo steps.)
    "kani",
    # Platform builds: scarce hosted runners; the tag workflow runs both. macOS is not here: it
    # runs on the release-line push (MACOS_TRAIN), so the line tip always has a macOS result.
    "windows-check",
    # The shards behind test and windows-check (MIK-8482).
    "test-shards", "windows-shards", "windows-lib-build", "windows-lib-shards", "windows-clippy",
    "linux-lib-build", "linux-lib-union", "linux-gateway-bin", "test-shards-lib",
    # Build-heavy smokes; docker.yml builds and smokes the image per merge, the tag reruns them.
    "service-template-smoke", "usability-smoke", "upgrade-rehearsal", "helm-oci-roundtrip",
    "helm-supply-chain", "helm-airgap", "k8s-kind-rollback", "gws-dry-run", "task-sdk-recovery",
    "linux-keychain",
}
POST_MERGE_PUSH = {"event_name": "push", "ref": f"refs/heads/{RELEASE_LINE}"}


def simulate(jobs: dict, c: dict, keep_scope: bool = False) -> set[str]:
    """Jobs that run, resolving `needs` in order with each prerequisite's own
    simulated result, so a kept job behind a skipped one counts as skipped.
    `keep_scope`: take the scope job's result and outputs from `c` (a docs-only or
    failed decision) instead of simulating it as a successful code change."""
    results: dict[str, str] = {}
    pending = dict(jobs)
    scope_outputs = {"docs_only": "false"}
    if keep_scope and "scope" in pending:
        results["scope"] = c["needs"]["scope"]["result"]
        scope_outputs = c["needs"]["scope"]["outputs"]
        del pending["scope"]
    while pending:
        progressed = False
        for name, job in list(pending.items()):
            needs = job.get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            if any(n not in results for n in needs):
                continue
            local = dict(c, needs={n: {"result": results[n], "outputs": scope_outputs if n == "scope" else {}}
                                   for n in needs})
            results[name] = "success" if runs(job, local) else "skipped"
            del pending[name]
            progressed = True
        assert progressed, f"needs cycle among {sorted(pending)}"
    return {k for k, v in results.items() if v == "success"}


def as_train(c: dict, head: str = "train/20261027-1", repo: str = REPO) -> dict:
    """`c` as a pull request from `head` in `repo` (a merge train by default)."""
    c["github"]["head_ref"] = head
    c["github"]["event"] = {"pull_request": {"head": {"repo": {"full_name": repo}}}}
    return c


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


AGGREGATES = ("test", "windows-check", "macos-check", "macos-lib-union", HEAVY_GATE)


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
    # The lane's macOS job is the train's int shard, and only it: same command, with the shard named int.
    lane_runs = [str(st.get("run", "")) for st in jobs["macos-int-lane"]["steps"] if "shard_tests.py" in str(st.get("run", ""))]
    train = [str(st.get("run", "")) for st in jobs["macos-shards"]["steps"] if "shard_tests.py run macos " in str(st.get("run", ""))
             and "run-prebuilt" not in str(st.get("run", ""))]
    train_int = [r.replace("${{ matrix.shard }}", "int") for r in train if "matrix.shard" in r]
    if lane_runs != train_int:
        errors.append(f"macos-int-lane runs {lane_runs}, the train's int shard runs {train_int}")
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


SAVE_FLAGS = {"Swatinem/rust-cache@": "save-if", "astral-sh/setup-uv@": "save-cache"}
SAVING_PUSHES = (f"refs/heads/{RELEASE_LINE}", "refs/heads/main")


def step_runs(step: dict, c: dict) -> bool:
    """Whether a step's own `if` lets it run in context `c`: no `if` runs, and a literal false (also
    `${{ false }}`, as cache_writers.py reads it) never runs."""
    if "if" not in step:
        return True
    cond = step["if"]
    if cache_writers.is_literal_false(cond):
        return False
    return cond is True or bool(evaluate(str(cond), c))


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


def ctx(event: str, scope_result: str, docs_only: str | None) -> dict:
    g = {"repository": REPO, "event_name": event, "ref": "refs/heads/x",
         "base_ref": RELEASE_LINE if event == "pull_request" else "",
         "head_ref": "feature/x" if event == "pull_request" else "",
         "event": {"pull_request": {"head": {"repo": {"full_name": REPO}}}} if event == "pull_request" else {}}
    outputs = {} if docs_only is None else {"docs_only": docs_only}
    return {"github": g, "vars": {}, "inputs": {},
            "needs": {"scope": {"result": scope_result, "outputs": outputs}},
            "_status": {"cancelled": False, "success": scope_result == "success",
                        "failure": scope_result == "failure"}}


def runs(job: dict, c: dict) -> bool:
    """GitHub's rule: the `needs` context holds only declared dependencies, and
    an `if:` that calls no status function is implicitly `success() && ...`,
    so the job is skipped when any dependency did not succeed."""
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else needs
    declared = {n: c["needs"][n] for n in needs if n in c["needs"]}
    all_ok = all(declared.get(n, {"result": "success"})["result"] == "success" for n in needs)
    local = dict(c, needs=declared)
    results = [declared.get(n, {"result": "success"})["result"] for n in needs]
    local["_status"] = dict(c["_status"], success=all_ok, failure="failure" in results)
    cond = str(job.get("if", ""))
    if not re.search(r"\b(cancelled|always|success|failure)\s*\(", cond) and not all_ok:
        return False
    return evaluate(cond, local) if cond else all_ok


def expression_value(text, github: dict):
    """A concurrency value: each `${{ }}` in `text` evaluated with GitHub's `&&`/`||` returning
    operands (Python's `and`/`or` do the same), over the subset ci.yml's concurrency block uses.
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
        expr = re.sub(r"\bgithub(?:\.[\w-]+)+", name, expr)
        expr = re.sub(r"!(?!=)", " not ", expr).replace("&&", " and ").replace("||", " or ")
        return eval(expr, {"__builtins__": {}}, {})  # noqa: S307 - literals only after substitution

    whole = re.fullmatch(r"\$\{\{(.*)\}\}", text, re.S)
    if whole and "${{" not in whole.group(1):
        return one(whole.group(1))
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: str(one(m.group(1))), text)


def concurrency_errors(block: dict) -> list[str]:
    """Release-line pushes share one group and cancel older ones; every other non-PR event keeps
    a group of its own run and never cancels; a pull request keeps pr-<n> and cancels."""
    out = []
    line = {"event_name": "push", "ref": f"refs/heads/{RELEASE_LINE}", "run_id": "101"}
    cases = {
        "release-line push": (line, "shared", True),
        "next release-line push": ({**line, "run_id": "102"}, "shared", True),
        "tag push": ({"event_name": "push", "ref": "refs/tags/v4.0.0", "run_id": "103"}, "own", False),
        "main push": ({"event_name": "push", "ref": "refs/heads/main", "run_id": "104"}, "own", False),
        "other branch push": ({"event_name": "push", "ref": "refs/heads/x", "run_id": "105"}, "own", False),
        "dispatch on the line": ({"event_name": "workflow_dispatch", "ref": f"refs/heads/{RELEASE_LINE}",
                                  "run_id": "106"}, "own", False),
        "pull request": ({"event_name": "pull_request", "ref": "refs/pull/7/merge", "run_id": "107",
                          "event": {"pull_request": {"number": 7}}}, "pr", True),
    }
    groups = {}
    for label, (github, kind, cancels) in cases.items():
        github = {"workflow": "CI", **github}
        group = str(expression_value(block.get("group", ""), github))
        cancel = expression_value(block.get("cancel-in-progress", False), github)
        groups[label] = group
        if bool(cancel) is not cancels:
            out.append(f"concurrency: a {label} {'does not cancel' if cancels else 'cancels'} an older run")
        if kind == "own" and github["run_id"] not in group:
            out.append(f"concurrency: a {label} shares a group ({group}); it must keep a run of its own")
        if kind == "pr" and not group.endswith("pr-7"):
            out.append(f"concurrency: a pull request's group is {group}, not its pr-<n>")
    if groups["release-line push"] != groups["next release-line push"]:
        out.append("concurrency: two release-line pushes get different groups; the newer cannot cancel the older")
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
    unclassified = set(jobs) - SKIPPED - KEPT - INLINE - NOT_ON_PRS - RELEASE_PRS - MACOS_TRAIN - LANE_LABEL - {HEAVY_GATE}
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
        left_out = NOT_ON_PRS | RELEASE_PRS | MACOS_TRAIN | LANE_LABEL | {HEAVY_GATE}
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
    errors += release_pr_errors(jobs)
    errors += macos_train_errors(jobs)
    errors += lane_label_errors(jobs)
    errors += post_merge_errors(jobs)
    errors += dead_save_errors(jobs)
    errors += cache_writers.errors() + cache_writers.self_test()
    errors += ui_tests_apt_errors()
    # The macOS cases must be able to fail: each mutant is caught by the case
    # named beside it, not merely by some case.
    import copy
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
    # The post-merge check must be able to fail (MIK-8163): each mutation is caught.
    import copy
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
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    on = workflow.get(True) or workflow.get("on") or {}
    if RELEASE_LINE not in (on.get("push") or {}).get("branches", []):
        errors.append(f"ci.yml does not run on a push to {RELEASE_LINE}")
    errors += pr_trigger_errors(on)
    for label, types in (("no types list", None), ("ready_for_review dropped", ["opened", "synchronize", "reopened"]),
                         ("an extra type", ["opened", "synchronize", "reopened", "ready_for_review", "edited"])):
        if not pr_trigger_errors({"pull_request": {} if types is None else {"types": types}}):
            errors.append(f"pull_request trigger self-test: '{label}' was not caught")
    # A newer release-line tip cancels the push runs of older tips (lead decision 2026-11-09,
    # superseding the post-merge rule "every merge keeps its own run, so a red one names its merge
    # commit"):
    # a 7-merge train queued about 250 push jobs behind every PR's CI. The train already tested the
    # exact landed tree, bisecting one train's merges is local, and every PR's own CI and the train
    # run the shrink gates. Tags, dispatches (the release freeze dispatches on the line), main and
    # other branches keep a run of their own; pull requests keep their per-PR group.
    errors += concurrency_errors(workflow.get("concurrency") or {})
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
