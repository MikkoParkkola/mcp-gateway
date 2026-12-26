#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Shared pieces of the ci.yml routing tests: the job sets, the evaluation context and the
helpers that simulate which jobs and steps run. test_docs_only_gating.py re-exports every name
here, so the other routing tests keep importing from it."""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_throwaway_routing import REPO, RELEASE_LINE, evaluate  # noqa: E402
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
# (include_str!, doc-claim tests), in the lib/bin suite as well as tests/. The Windows
# shards follow scope's other output, windows_shards, not docs_only (WINDOWS_SHARD_JOBS).
KEPT = {
    "scope", "public-repo-hygiene", "test", "windows-check",
    # Their shards: the aggregates above only read these results.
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

# Skipped on a push to the release line (merge skew); every other job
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
    # The shards behind test and windows-check.
    "test-shards", "windows-shards", "windows-lib-build", "windows-lib-shards", "windows-clippy",
    "linux-lib-build", "linux-lib-union", "linux-gateway-bin", "test-shards-lib",
    # Build-heavy smokes; docker.yml builds and smokes the image per merge, the tag reruns them.
    "service-template-smoke", "usability-smoke", "upgrade-rehearsal", "helm-oci-roundtrip",
    "helm-supply-chain", "helm-airgap", "k8s-kind-rollback", "gws-dry-run", "task-sdk-recovery",
    "linux-keychain",
}
# A lane: a same-repository pull request into the release line that is neither a train nor a throwaway.
LANE = ("github.event_name == 'pull_request' && github.base_ref == 'docs/ranking-1-release-line'"
        " && github.event.pull_request.head.repo.full_name == github.repository"
        " && !startsWith(github.head_ref, 'train/') && !startsWith(github.head_ref, 'throwaway/')")
# The one case that skips the Windows shards on top of their guard (docs/design/lane-windows-shards.md).
SHARDS_UNNEEDED = LANE + " && needs.scope.result == 'success' && needs.scope.outputs.windows_shards == 'false'"
WINDOWS_SHARD_JOBS = {"windows-shards", "windows-lib-shards"}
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


AGGREGATES = ("test", "windows-check", "macos-check", "macos-lib-union", HEAVY_GATE)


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


def with_scope(c: dict, result: str, windows_shards: str | None) -> dict:
    """`c` with scope at `result` and its `windows_shards` output at the given value (None: empty)."""
    outputs = {k: v for k, v in c["needs"]["scope"]["outputs"].items() if k != "windows_shards"}
    if windows_shards is not None:
        outputs["windows_shards"] = windows_shards
    return dict(c, needs=dict(c["needs"], scope={"result": result, "outputs": outputs}))


def with_needs(job: dict, c: dict, result: str) -> dict:
    """`c` with every dependency of `job` other than scope at `result`."""
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else needs
    extra = {n: {"result": result, "outputs": {}} for n in needs if n != "scope"}
    return dict(c, needs=dict(c["needs"], **extra))
