# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Expected draft routing of the Linux test family (F1): the matrix and the golden pins, as data.

One matrix: every F1 job plus windows-lib-shards as the control, against eleven contexts. A cell is whether the job
RUNS, evaluated on its full `if:`. Consumers are given the producer results the columns' producers yield.
"""
from __future__ import annotations

COLUMNS = ("draft lane", "ready lane", "draft train", "draft fork train", "draft Train (case)", "tag",
           "release-line push", "ready throwaway", "draft throwaway", "main draft", "main ready")
PRODUCERS = ("linux-lib-build", "linux-gateway-bin", "test-shards")
CONSUMERS = ("linux-lib-union", "test-shards-lib", "gws-dry-run", "linux-keychain")
ROLLUP = "test"
CONTROL = "windows-lib-shards"
F1 = frozenset(PRODUCERS + CONSUMERS + (ROLLUP,))


def row(*cells: int) -> dict[str, bool]:
    assert len(cells) == len(COLUMNS)
    return {c: bool(v) for c, v in zip(COLUMNS, cells)}


#                      draft  ready  draft  fork   Train  tag  line  ready  draft  main   main
#                      lane   lane   train  train  (case)      push  throw  throw  draft  ready
PRODUCER_ROW = row(0, 1, 1, 0, 1, 1, 0, 0, 0, 0, 1)
EXPECT = {name: PRODUCER_ROW for name in PRODUCERS + CONSUMERS}
# `Tests` always runs on a draft (it fails there); it skips on a same-repo train (merge-train judges it), a throwaway, a push to the line.
EXPECT[ROLLUP] = row(1, 1, 0, 1, 0, 1, 0, 0, 0, 1, 1)
# The control never reads the draft flag: its routing is the pre-F1 one.
EXPECT[CONTROL] = row(1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1)

# `needs` of each F1 job, exactly (a dropped need would shrink what the rows can see).
NEEDS = {
    "linux-lib-build": [], "linux-gateway-bin": [], "test-shards": [],
    "linux-lib-union": ["linux-lib-build"],
    "test-shards-lib": ["linux-lib-build", "linux-gateway-bin"],
    "gws-dry-run": ["scope", "linux-lib-build"],
    "linux-keychain": ["scope", "linux-lib-build"],
    "test": ["linux-lib-build", "linux-lib-union", "test-shards-lib", "test-shards"],
}

D = ("!(github.event_name == 'pull_request' && github.event.pull_request.draft == true"
     " && !(startsWith(github.head_ref, 'train/') && github.event.pull_request.head.repo.full_name == github.repository))")
THROWAWAY = ("!(github.event_name == 'pull_request' && github.base_ref == 'docs/ranking-1-release-line'"
             " && github.event.pull_request.head.repo.full_name == github.repository && startsWith(github.head_ref, 'throwaway/'))")
LINE_PUSH = "!(github.event_name == 'push' && github.ref == 'refs/heads/docs/ranking-1-release-line')"
DOCS = "(needs.scope.result != 'success' || needs.scope.outputs.docs_only != 'true')"
TRAIN_SKIP = ("!(github.event_name == 'pull_request' && github.base_ref == 'docs/ranking-1-release-line'"
              " && github.event.pull_request.head.repo.full_name == github.repository && startsWith(github.head_ref, 'train/'))")


def wrap(body: str) -> str:
    return "${{ " + body + " }}"


def skipped(*producers: str) -> str:
    return "".join(f" && needs.{p}.result != 'skipped'" for p in producers)


# The full `if:` of every F1 job after the change: the text it had before, then the appended clause (the roll-up and the
# control keep exactly their old text). The three producers carry one identical string.
IF = {
    **{p: wrap(f"{THROWAWAY} && {LINE_PUSH} && {D}") for p in PRODUCERS},
    "linux-lib-union": wrap(f"!cancelled() && {THROWAWAY} && {LINE_PUSH}{skipped('linux-lib-build')}"),
    "test-shards-lib": wrap(f"!cancelled() && {THROWAWAY} && {LINE_PUSH}{skipped('linux-lib-build', 'linux-gateway-bin')}"),
    "gws-dry-run": wrap(f"!cancelled() && {DOCS} && {THROWAWAY} && {LINE_PUSH}{skipped('linux-lib-build')}"),
    "linux-keychain": wrap(f"!cancelled() && {DOCS} && {THROWAWAY} && {LINE_PUSH}{skipped('linux-lib-build')}"),
    "test": wrap(f"!cancelled() && {THROWAWAY} && {LINE_PUSH} && {TRAIN_SKIP}"),
    CONTROL: wrap(f"!cancelled() && {THROWAWAY} && {LINE_PUSH}"),
}

# Every job id in ci.yml is in exactly one list: F1 (this change), LATER (families deferred by their own later changes; none
# reads the draft flag yet), KEEP (runs on every draft, today and after). A new job id fails until it is placed here.
LATER = frozenset("""windows-shards windows-lib-build windows-lib-shards windows-check macos-shards macos-lib-union macos-check
macos-int-lane package-tests release-script-tests helm-oci-roundtrip helm-supply-chain helm-airgap k8s-kind-rollback
service-template-smoke task-sdk-recovery kani feature-combos-pr""".split())
KEEP = frozenset("""audit binary-sbom-rehearsal binary-signing-rehearsal capability-pins check check-probes check-registry
clippy-pedantic control-drift-probes doc-backticks docker-build docker-manifest event-source-scope file-size-ceiling fmt
heavy-gate helm-chart-publish helm-chart-smoke orphan-test-modules os-int-label packaged-suite-rehearsal public-claims
public-repo-hygiene registry-packages release-criteria release-signing-checks request-panics scope secret-leak-lint
secrets-scan test-throwaway-hosted test-trusted timing-asserts unlocked-install-checker upgrade-rehearsal usability-smoke
windows-clippy""".split())

# The `Tests` roll-up's first step: it runs exactly when D is false, says why, and fails. No continue-on-error.
DEFER_STEP = {
    "name": "A draft run defers the heavy jobs, so this check fails by design",
    "if": wrap("github.event_name == 'pull_request' && github.event.pull_request.draft == true"
               " && !(startsWith(github.head_ref, 'train/') && github.event.pull_request.head.repo.full_name == github.repository)"),
    "run": 'echo "::error::draft: the heavy jobs are deferred, mark the PR ready for the full run"\nexit 1\n',
}
# Its verdict step: check_needs.py over exactly these ids, the needs' JSON as input, nothing that can swallow a failure.
ROLLUP_EXPECTS = "test-shards test-shards-lib linux-lib-build linux-lib-union"
ROLLUP_NAME = "Tests"
# The verdict step, whole: no `if`, no continue-on-error, and `run` is the real call.
VERDICT_STEP = {
    "name": "Every Linux shard succeeded",
    "env": {"NEEDS": "${{ toJSON(needs) }}", "ROLLUP_EXPECTS": ROLLUP_EXPECTS},
    "run": ("# shellcheck disable=SC2086 # ROLLUP_EXPECTS is a space-separated id list on purpose\n"
            "python3 scripts/ci/check_needs.py $ROLLUP_EXPECTS\n"),
}
