# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The workflow scanner and the fixture tree behind the pre-push drift test
(test_prepush_ci_checks.py), and its repository-level cases, which that file collects."""
from __future__ import annotations

import pathlib
import re
import shlex
import sys
import tempfile
import textwrap
import unittest

import yaml

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

import workflow_shell  # noqa: E402

RUN_LIST = pathlib.Path("scripts/dev/prepush-ci-checks.txt")
CI_ONLY_CLASSES = ("cargo", "binary", "artifact", "release", "ci-env", "network", "budget", "windows")
# form (script, args) -> "class: free text". Forms whose own step makes them
# CI-only (a pwsh step, a base bound to a URL or to push-only event data) are
# classified by the walker and are not listed here.
CI_ONLY: dict[tuple[str, tuple[str, ...]], str] = {
    ("scripts/ci/apt-drop-microsoft.sh", ()): "ci-env: deletes the hosted runner image's Microsoft apt source files with sudo",
    ("scripts/ci/check-codeql-ignore.py", ()): "cargo: runs cargo metadata/build; Spark only",
    ("scripts/ci/check-reads-token.py", ()): "cargo: builds the library with the read-token probe; Spark only",
    ("scripts/ci/check_docker_hub_pulls.py", ()): "network: queries Docker Hub",
    ("scripts/ci/check_needs.py", ("$ROLLUP_EXPECTS",)): "ci-env: reads NEEDS from ${{ toJSON(needs) }}",
    ("scripts/ci/check_toolchain_pin.py", ("--runtime",)): "cargo: compares the installed rustc with the pinned channel; the runner's compiler",
    ("scripts/dev/test_build_rs_parts.py", ()): "cargo: compiles build.rs with the runner's rustc and runs it",
    ("scripts/ci/check_needs.py", ("${skippable[@]}", "$ROLLUP_EXPECTS")): "ci-env: reads NEEDS from ${{ toJSON(needs) }}",
    ("scripts/ci/job_time_watch.py", ("macos-shards",)): "ci-env: reads this run's jobs from the Actions API (GITHUB_RUN_ID, actions: read)",
    ("scripts/ci/shard_tests.py", ("run", "linux", "${{matrix.shard}}")): "cargo: runs cargo test shards",
    ("scripts/ci/shard_tests.py", ("run", "macos", "${{matrix.shard}}")): "cargo: runs cargo test shards",
    ("scripts/ci/ignored-integration-rows.sh", ()):
        "cargo: runs the ignored integration rows against the gateway the int-a shard built",
    ("scripts/ci/shard_tests.py", ("run-prebuilt-parts", "macos", "lib-b", "--build", "<TMP>/parts")):
        "cargo: builds and runs macOS lib test parts 1 and 3, one at a time",
    ("scripts/ci/shard_tests.py", ("run-prebuilt-parts", "macos", "lib-c", "--build", "<TMP>/parts")):
        "cargo: builds and runs macOS lib test parts 2 and 4, one at a time",
    ("scripts/ci/check_needs.py", ("macos-shards",)): "ci-env: reads NEEDS from ${{ toJSON(needs) }}",
    ("scripts/ci/shard_tests.py", ("run-prebuilt-parts", "macos", "int-lib", "--build", "<TMP>/parts")):
        "cargo: builds and runs macOS lib test part 5",
    ("scripts/ci/lib-parts.sh", ("export", "$PART", "<TMP>/lib-bin")): "cargo: builds one part of the Linux lib test binary",
    ("scripts/ci/lib-parts.sh", ("export", "1", "<TMP>/lib-bin")): "cargo: builds part 1 of the Linux lib test binary, the live map rows' part",
    # pre-push lints the whole target on the developer's machine (its clippy --all-targets step covers these calls).
    ("scripts/ci/lib-parts.sh", ("clippy", "--all-features", "--", "-D", "warnings")):
        "cargo: lints the lib test target one part at a time",
    ("scripts/ci/lib-parts.sh", ("clippy", "$combo", "--", "-D", "warnings")):
        "cargo: lints the lib test target one part at a time, per feature combination",
    ("scripts/ci/memory-tripwire.sh", ("2048", "<TMP>/memory-trend.txt")): "ci-env: reads this job's swap-out and cgroup memory.peak",
    ("scripts/ci/lib_union.py", ("<TMP>/lib-bin", "<TMP>/expected")): "artifact: compares the lists of the part binaries linux-lib-build built",
    ("scripts/dev/test_parts.py", ("expect", "x86_64-unknown-linux-gnu", "<TMP>/expected")): "artifact: writes the expected lists the union check compares with the part binaries'",
    ("scripts/ci/lib_union.py", ("<TMP>/lists", "<TMP>/expected")): "artifact: compares the part lists the macOS legs uploaded",
    ("scripts/dev/test_parts.py", ("expect", "aarch64-apple-darwin", "<TMP>/expected")): "artifact: writes the expected lists the macOS union check compares with the legs' lists",
    ("scripts/ci/shard_tests.py", ("run", "macos", "int")): "cargo: runs the macOS integration shard (the os-int label's lane job)",
    ("scripts/ci/os_sensitive_diff.py", ("--base", "HEAD^1", "--head", "HEAD", "--pr", "$PR_NUMBER", "--labels", "$LABELS",
                                         "--expect-second-parent", "$PR_HEAD_SHA")):
        "ci-env: reads the pull request number, labels and head sha from the event payload",
    ("scripts/ci/os_sensitive_diff.py", ("--windows-shards", "--base", "HEAD^1", "--head", "HEAD", "--labels", "$LABELS",
                                         "--expect-second-parent", "$PR_HEAD_SHA")):
        "ci-env: reads the pull request's labels and head sha from the event payload",
    ("scripts/ci/shard_tests.py", ("run-prebuilt-parts", "linux", "${{matrix.shard}}", "<TMP>/lib-bin")):
        "artifact: runs the lib test part binaries linux-lib-build built",
    # The shadow selection needs CI's own inputs: the event payload, the merge commit and the restored map.
    ("scripts/ci/affected_select.py", ("$LEG", "$RECORD")): "ci-env: a test leg's event, merge commit and map",
    ("scripts/ci/affected_select.py", ("$LEG", "$RECORD", "--lib-bin", "<TMP>/lib-bin")):
        "artifact: also lists the part binaries linux-lib-build uploaded",
    ("scripts/ci/shard_tests.py", ("run-one", "--module", "commands::upgrade::upgrade_notice_tests::", "<TMP>/lib-bin"),
     ('python3 scripts/ci/shard_tests.py run-one --module commands::upgrade::upgrade_notice_tests:: "$RUNNER_TEMP/lib-bin" 2>&1',
      'tee "$RUNNER_TEMP/assembled-lib.log"')):
        "artifact: runs one module from the lib test part binaries",
    ("scripts/ci/shard_tests.py", ("run-one", "--exact", "capability::executor::gws_real_tests::every_gws_capability_is_accepted_by_the_real_binary_in_dry_run", "<TMP>/lib-bin", "--", "--ignored"),
     ('python3 scripts/ci/shard_tests.py run-one --exact capability::executor::gws_real_tests::every_gws_capability_is_accepted_by_the_real_binary_in_dry_run "$RUNNER_TEMP/lib-bin" -- --ignored 2>&1',
      'tee "$RUNNER_TEMP/gws.log"')):
        "artifact: runs one test from the lib test part binaries",
    ("scripts/ci/shard_tests.py", ("which", "config::keychain_linux_tests::a15_the_real_secret_service_reads_back_byte_exact_and_refuses_when_locked",
                                   "<TMP>/lib-bin", "--", "--ignored")):
        "artifact: finds a test's part binary among the ones linux-lib-build built",
    ("scripts/ci/shard_tests.py", ("which", "config::keychain_linux::writer_tests::b18_the_real_secret_service_round_trips_then_refuses_locked",
                                   "<TMP>/lib-bin", "--", "--ignored")):
        "artifact: finds a test's part binary among the ones linux-lib-build built",
    ("scripts/ci/sign_in_keyring_row.sh", ("<TMP>/gateway-bin/mcp-gateway",)):
        "artifact: runs the binary linux-gateway-bin built, against a real keyring; refuses outside its CI job",
    ("scripts/dev/runtime-provider-docker-smoke.sh", ("--prebuilt", "<TMP>/lib-bin")):
        "artifact: runs two lib rows from the part binaries linux-lib-build built, against a live Docker daemon",
    ("scripts/dev/check-registry-packages.py", ()): "network: live npm/PyPI/HTTP lookups",
    ("scripts/dev/check-registry-packages.py", ("scripts/dev/testdata/registry-dead.rs", "--integrity", "scripts/dev/testdata/registry-dead.integrity.json")): "network: live lookups, CI expects exit 1 (registry-packages.yml, known-dead step)",
    ("scripts/dev/check-registry-packages.py", ("scripts/dev/testdata/registry-integrity.rs", "--integrity", "scripts/dev/testdata/registry-integrity.integrity.json")): "network: live digest lookup, CI expects exit 1 (wrong-digest step)",
    ("scripts/dev/check-registry-packages.py", ("--behind",)): "network: asks npm, PyPI, OSV.dev and GitHub about every pin (behind job)",
    ("scripts/dev/check-registry-packages.py", ("--start",)):"network: fetches and starts packages in Docker (starts job)",
    ("scripts/dev/check-registry-packages.py", ("--start", "scripts/dev/testdata/registry-integrity.rs", "--integrity", "scripts/dev/testdata/registry-integrity.integrity.json")): "network: real npm pack in Docker, CI expects exit 1 (served-bytes step)",
    ("scripts/dev/check-registry-packages.py", ("--start", "scripts/dev/testdata/registry-wont-start.rs", "--integrity", "scripts/dev/testdata/registry-wont-start.integrity.json")): "network: starts packages in Docker, CI expects exit 1 (won't-start step)",
    ("scripts/dev/check-tool-services.py", ()): "network: one live call to each keyless service (registry-packages.yml, tool-services job)",
    ("scripts/release/check_known_issues.py", ("--release",)): "release: tag-time form",
    ("scripts/release/check_man_page.py", ("release/mcp-gateway.1", "release/$NAME")): "binary: needs a built release binary (the signing rehearsal)",
    ("scripts/release/check_release_assets.py", ("sbom", "--version", "$version", "--sbom-only", "${{matrix.artifact}}${{matrix.suffix}}")): "binary: needs a built release binary and syft",
    ("scripts/release/check_scope_acceptance.py", ("--publish-check",)): "release: publish-time form",
    ("scripts/release/check_tag_manifest.py", ()): "release: needs a tag in GITHUB_REF_NAME",
    ("scripts/release/critical_function_coverage.py", ("$@",)): "artifact: reads a cargo llvm-cov profile",
    # Two invocations, not a duplicate: coverage-probe.yml bundles each part
    # ($PART) and, in a job of its own, the SDK journey (sdk).
    ("scripts/ci/coverage_shard_bundle.sh", ("$PART",)): "artifact: packs a part's coverage profiles and instrumented binaries",
    ("scripts/ci/coverage_shard_bundle.sh", ("sdk",)): "artifact: packs the SDK part's coverage profiles and instrumented binaries",
    ("scripts/ci/coverage_shard_merge.sh", ("${expected[@]}",)): "artifact: unpacks the parts' coverage bundles into target/",
    ("scripts/ci/coverage_shards.py", ("canary", "linux.lcov")): "artifact: reads the merged coverage report",
    ("scripts/ci/coverage_shards.py", ("check", "$COVERAGE_PARTS", "metadata.json")): "cargo: reads cargo metadata output",
    ("scripts/ci/coverage_shards.py", ("objects", "report-lcov.log", "shards/cov-shard-*/manifest.txt")): "artifact: reads the coverage parts' manifests and report log",
    ("scripts/ci/coverage_union.py", ("report-lcov.log", "linux-single.lcov", "linux.lcov")): "artifact: re-runs the grade's logged llvm-cov export per lib part and joins the exports",
    ("scripts/ci/coverage_shards.py", ("plan", "$COVERAGE_PARTS")): "ci-env: writes the part plan to GITHUB_OUTPUT",
    ("scripts/ci/coverage_shards.py", ("lists", "<TMP>/lib-lists", "shards")): (
        "artifact: reads the downloaded coverage lib parts' test lists"),
    ("scripts/ci/shard_tests.py", ("export-home", "$GITHUB_ENV")): (
        "ci-env: makes a gateway home in RUNNER_TEMP and appends its variables to GITHUB_ENV"),
    ("scripts/ci/lib-parts.sh", ("cov", "$COVERAGE_PARTS", "$PART")): (
        "cargo: builds and runs one instrumented coverage part under the memory gate"),
    ("scripts/ci/lib_union.py", ("<TMP>/lib-lists", "<TMP>/expected")): (
        "artifact: compares the coverage lib parts' lists with the source's sets"),
    ("scripts/ci/coverage_shards.py", ("run", "$COVERAGE_PARTS", "sdk"),
     ('python3 scripts/ci/coverage_shards.py run "$COVERAGE_PARTS" sdk 2>&1', "tee run.log")): (
        "cargo: runs the instrumented SDK journey"),
    ("scripts/release/critical_path_coverage.py", ("art/coverage-linux/linux.lcov",)): "artifact: reads a CI coverage artifact",
    ("scripts/dev/test_run_prepush_ci_checks.py", ()): (
        "budget: tests the runner itself; 22.5 s would put the CI-checks stage at about 114 s of its "
        "120 s budget on every push; CI runs it on every PR"
    ),
    ("scripts/release/test_workflow_wiring_mutations.py", ()): "budget: 329 s alone, over the 120 s budget",
    # Shell-script steps: CI-only ones, each with the reason it cannot run before a push.
    ("scripts/ci/check-license-headers.sh", ()): (
        "budget: 36 s alone would push the CI-checks stage past its 120 s budget; the pre-push kit's "
        "cheap stage runs it on Spark, and CI on every PR"
    ),
    ("deploy/kubernetes/enterprise-alpha/scripts/kind-rollback-smoke.sh", ()): (
        "ci-env: needs the kind cluster the workflow's kind-action step creates"
    ),
    ("tests/public_repo_hygiene.sh", ()): (
        "budget: 16 s, over the 10 s cap for one replayed entry; it tests the hygiene checker itself, "
        "which pre-push already runs on the change, and CI runs this suite on every PR"
    ),
    ('scripts/ci/changed-scope.sh', ('$MERGE_SHA', '$PR_NUMBER', '<HEAD>')): "ci-env: classifies this PR's changes from the event's merge SHA and PR number",
    ('scripts/ci/check-cap-validate-pins.sh', ('target/debug/mcp-gateway',)): 'binary: runs a built target/debug/mcp-gateway',
    ('scripts/ci/check-recursion-margin.sh', ()): "cargo: builds and measures the gateway's stack use",
    ('scripts/ci/mingw-debs.sh', ('download', '$HOME/mingw-debs')): 'network: fetches or installs MinGW packages with apt-get',
    ('scripts/ci/mingw-debs.sh', ('install', '$HOME/mingw-debs')): 'network: fetches or installs MinGW packages with apt-get',
    ('scripts/ci/mingw-debs.sh', ('install-local', '$HOME/mingw-debs')): 'network: fetches or installs MinGW packages with apt-get',
    ('scripts/ci/packaged-tests.sh', ('build',)): 'cargo: builds the packaged crate and starts it',
    ('scripts/ci/packaged-tests.sh', ('run',)): 'cargo: builds and runs the packaged test suite',
    ('scripts/ci/smoke-full-image.sh', ('${REGISTRY}/mikkoparkkola/mcp-gateway:scan-full',)): 'artifact: runs the built container image (docker, cosign)',
    ('scripts/ci/smoke-full-image.sh', ('ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}',)): 'artifact: runs the built container image (docker, cosign)',
    ('scripts/ci/smoke-image.sh', ('${REGISTRY}/mikkoparkkola/mcp-gateway:scan',)): 'artifact: runs the built container image (docker, cosign)',
    ('scripts/ci/smoke-image.sh', ('ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}',)): 'artifact: runs the built container image (docker, cosign)',
    ('scripts/ci/verify-artifact-licenses.sh', ()): 'cargo: reads the dependency graph with cargo',
    ('scripts/dev/check-pr-body-hygiene.sh', ()): 'ci-env: reads the pull request body from the event (PR_BODY, gh)',
    ('scripts/dev/check-public-repo-hygiene.sh', ('--base', 'origin/$BASE_REF')): "ci-env: base is the PR's base ref; pre-push runs the same check from its merge base (step public repo hygiene)",
    ('scripts/dev/check_clock_lint.sh', ('--self-test',)): 'cargo: runs clippy on a planted scratch tree',
    ('scripts/dev/docker-smoke.sh', ()): 'artifact: builds and runs the gateway in docker',
    ('scripts/dev/helm-airgap-smoke.sh', ()): 'artifact: needs docker, kind, helm and cosign',
    ('scripts/dev/helm-chart-smoke.sh', ()): 'artifact: installs the chart into a kind cluster',
    ('scripts/dev/helm-kind-lifecycle.sh', ()): 'artifact: installs the chart into a kind cluster',
    ('scripts/dev/helm-kind-real-image.sh', ('${REGISTRY}/mikkoparkkola/mcp-gateway:scan',)): 'artifact: runs the built image in a kind cluster',
    ('scripts/dev/helm-supply-chain-smoke.sh', ()): 'artifact: needs docker, helm and cosign',
    ('scripts/dev/service-template-smoke.sh', ()): 'cargo: builds and runs target/debug/mcp-gateway in docker',
    ('scripts/dev/usability-smoke.sh', ()): 'cargo: builds and runs target/debug/mcp-gateway',
    ('scripts/release/grep_no_test_hook.sh', ('image-mcp-gateway',)): 'artifact: inspects the built image or release binary',
    ('scripts/release/grep_no_test_hook.sh', ('target/release/mcp-gateway',)): 'artifact: inspects the built image or release binary',
    ('scripts/release/nfr_upgrade_1_rehearsal.sh', ()): 'binary: runs a built target/debug/mcp-gateway (upgrade rehearsal)',
    ('scripts/release/sign-release-assets.sh', ('release', '$version', '--doc', 'mcp-gateway.1', '$NAME')): 'release: signs release assets',
    ('scripts/release/verify-release-assets.sh', ('published', '$VERSION', '--doc', 'mcp-gateway.1', '$NAME')): 'release: verifies published release assets',
    ('scripts/test-task-sdk-recovery.sh', ()): 'cargo: builds and runs the task SDK recovery test under docker',
}



PR_EVENTS = ("pull_request", "pull_request_target")
NON_POSIX_SHELLS = ("pwsh", "powershell", "cmd")
# The doc/CLI-reading Rust targets (§7). Derived on every push and checked
# against this set (R3): a new reader is pinned here, a lost one is a regression.
RUST_TARGETS = frozenset({
    "capability_pin_policy", "cli_confirm", "cli_debug_assert", "cli_local_errors", "cli_surface_inventory", "client_matrix_claims", "completion_shells",
    "docs_yaml_examples_load", "e2e_quickstart_minimal_config", "init_admin_token_docs", "kubernetes_manifest_tests", "mik_5226_acs", "mik_6550_roadmap",
    "mik_6556_trust_cbom", "mik_6977_acs", "mik_7272_conformance", "mik_8783_cli_help",
    "mik_8783_docs", "mik_8783_upgrade_retired_settings", "preview_sandbox_docs", "public_claims_validation",
    "registry_doc_counts", "shadow_scan_docs", "team_deployment_guide_claims",
    "upgrading_entry", "upgrading_summary_rows", "webui_management_tests",
})
UNTRANSLATED = re.compile(r"\$\{\{|\$\{?RUNNER_")
RUST_READS = re.compile(r'"[^"\n]*\bdocs/|include_str!\("\.\./docs|Cli::command\(\)|Cli::(?:try_)?parse_from\(')


def _load(path):
    return yaml.safe_load(path.read_text()) or {}


def _is_pr(doc) -> bool:
    on = doc.get(True, doc.get("on"))  # PyYAML reads a bare `on:` key as True
    if isinstance(on, str):
        return on in PR_EVENTS
    if isinstance(on, (list, dict)):
        return any(event in on for event in PR_EVENTS)
    return False


def pr_workflows(root: pathlib.Path) -> list[pathlib.Path]:
    """Workflows triggered by pull_request or pull_request_target, any YAML form."""
    found = [*(root / ".github/workflows").glob("*.yml"), *(root / ".github/workflows").glob("*.yaml")]
    return sorted(p for p in found if _is_pr(_load(p)))


def _job_steps(root, path, seen, caller=""):
    """(workflow path, workflow env, job, job name chain, step) for every step,
    following local reusable-workflow calls (the caller's name is carried)."""
    if path in seen:
        return
    seen.add(path)
    doc = _load(path)
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        names = f"{caller} / {job.get('name', '')}" if caller else str(job.get("name", ""))
        uses = job.get("uses", "")
        if uses.startswith("./.github/workflows/"):
            yield from _job_steps(root, root / uses[2:], seen, names)
            continue
        for step in job.get("steps") or []:
            yield path, doc.get("env") or {}, job, names, step


def _steps(root, path, seen):
    """(workflow name, step) for every step, following local reusable-workflow calls."""
    for workflow, _, _, _, step in _job_steps(root, path, seen):
        yield workflow.name, step


# Lines that name a .sh in a non-canonical form and stay so, each CI-only with a reason
# (workflow file, the line with its whitespace collapsed). Every other such line fails closed.
CI_ONLY_LINES: dict[tuple[str, str], str] = {
    ("ci.yml", 'if scripts/release/verify-release-assets.sh tampered "$VERSION" --doc mcp-gateway.1 "$NAME" 2> "$RUNNER_TEMP/tampered.err"; then'):
        "release: the tag release job's tampered-copy check, against a draft release",
    ("ci.yml", 'TAG_COMMIT="$GITHUB_SHA" SIGNER_IDENTITY="$IDENTITY" SIGNER_ISSUER="$SIGNER_ISSUER" '
               'CHART_NOTES="$RUNNER_TEMP/chart-notes.md" scripts/release/publish_pinned_chart.sh "$image" "$repo" '
               '| tee "$RUNNER_TEMP/publish.log"'):
        "release: publishes and signs the chart in the tag release job",
    ("docker.yml", 'if [ "$(bash scripts/ci/changed-scope.sh "$MERGE_SHA" "$PR_NUMBER" "$HEAD_SHA")" = docs_only=true ]; then'):
        "ci-env: classifies a pull request into main from the event's merge SHA and PR number",
    # A grep pattern over the changed paths: it names .sh files, it runs none.
    ("docker.yml", r"""if grep -Eq '^(Dockerfile|\.dockerignore|\.trivyignore|\.github/trivyignore-full\.yaml|Cargo\.toml|Cargo\.lock|\.github/workflows/docker\.yml|\.github/osv-scanner\.toml|docker/|scripts/ci/smoke-[^/]*\.sh|scripts/dev/helm-kind-real-image\.sh|deploy/|README\.md|docs/QUICKSTART\.md|docs/DEPLOYMENT\.md|scripts/dev/(docker-smoke\.sh|smoke_fixture_server\.py|smoke-fixture-capability\.sh|assert_capability_response\.py))' <<<"$files"; then"""):
        "ci-env: matches this pull request's changed paths against the image's inputs",
    ("hygiene-base.yml", 'bash "$GITHUB_WORKSPACE/scripts/dev/check-public-repo-hygiene.sh" --base "$BASE_SHA"'):
        "ci-env: judges a pull request's tree with the base checkout's checker, from the event's SHAs",
    ("feature-combos.yml", 'echo "key=$(scripts/ci/mingw-debs.sh key)" >> "$GITHUB_OUTPUT"'):
        "network: names the apt package cache for the Windows cross toolchain",
    ("feature-combos.yml", 'echo "prefix=$(scripts/ci/mingw-debs.sh prefix)" >> "$GITHUB_OUTPUT"'):
        "network: names the apt package cache for the Windows cross toolchain",
}


def _scan(root, ci_only_lines=None):
    """(form -> [workflows], form -> automatic CI_ONLY reason, problems)."""
    # Keys compared with whitespace collapsed, as the walker compares the workflow's lines.
    lines_table = {(wf, " ".join(line.split())): reason
                   for (wf, line), reason in (CI_ONLY_LINES if ci_only_lines is None else ci_only_lines).items()}
    forms, auto, found = {}, {}, []
    seen, listed_seen = set(), set()
    for workflow in pr_workflows(root):
        for name, step in _steps(root, workflow, seen):
            run = step.get("run") if isinstance(step, dict) else None
            if not run:
                continue
            listed = frozenset(line for wf, line in lines_table if wf == name)
            listed_seen |= {(name, " ".join(l.split())) for l in run.replace("\\\n", " ").splitlines()}
            windows = str(step.get("shell", "")).split()[:1] in ([s] for s in NON_POSIX_SHELLS)
            try:
                # A non-POSIX step is not bash: its quotes and parentheses mean something else, so
                # bash's multi-line reading would swallow later lines. One line at a time, as
                # its forms only need finding to be classed windows.
                blocks = run.splitlines() if windows else [run]
                executed = [e for block in blocks for e in workflow_shell.executions(block, ci_only_lines=listed)]
            except workflow_shell.UnsupportedSyntax as err:
                found.append(f"unsupported execution syntax in {name} step {step.get('name', '?')!r}: {err}")
                continue
            for ex in executed:
                scripts = sorted(str(p.relative_to(root)) for p in root.glob(ex.script)) if "*" in ex.script else [ex.script]
                if not scripts:
                    found.append(f"glob matches no file: {ex.script} ({name})")
                for script in scripts:
                    form = _form(script, ex)
                    forms.setdefault(form, []).append(name)
                    if windows:
                        auto[form] = "windows: runs under a non-POSIX shell step"
                    elif ex.auto_class:
                        auto[form] = ex.auto_class
    for key, reason in sorted(lines_table.items()):
        if key not in listed_seen:
            found.append(f"stale CI_ONLY line (no PR workflow has it): {key[0]}: {key[1]}")
        if reason.split(":")[0].strip() not in CI_ONLY_CLASSES:
            found.append(f"CI_ONLY line reason names no class from {CI_ONLY_CLASSES}: {key[1]}: {reason!r}")
    return forms, auto, found


def _form(script, ex):
    """A form's identity: script and args, plus the whole pipeline when it has one (F5)."""
    return (script, ex.args, ex.pipeline) if ex.pipeline else (script, ex.args)


def _label(form):
    return " ".join((form[0], *form[1])) + (f" [pipeline: {' | '.join(form[2])}]" if len(form) > 2 else "")


def _forms_of(text):
    forms = set()
    for command in text.splitlines():
        command = command.split("\t")[0].strip()
        if command and not command.startswith("#"):
            forms |= {_form(e.script, e) for e in workflow_shell.executions(command)}
    return forms


def scanned_forms(root: pathlib.Path) -> dict:
    return _scan(root)[0]


def buckets(root: pathlib.Path, *, ci_only=None):
    """(RUN forms, ALREADY forms, CI_ONLY form -> reason)."""
    table = CI_ONLY if ci_only is None else ci_only
    run = _forms_of((root / RUN_LIST).read_text()) if (root / RUN_LIST).exists() else set()
    # pre-push.sh and the checks script it runs first are read only to credit forms they already run: a line
    # either writes some other way earns nothing.
    already = {_form(e.script, e)
               for name in ("pre-push.sh", "pre-push-checks.sh") if (root / "scripts/dev" / name).exists()
               for e in workflow_shell.executions((root / "scripts/dev" / name).read_text(),
                                                  workflow_shell.ShellLines.SKIP)}
    return run, already, {**table, **_scan(root, ci_only_lines=None if ci_only is None else {})[1]}


def problems(root: pathlib.Path, *, ci_only=None) -> list[str]:
    """Every drift problem, each naming its form and, when scanned, its workflows."""
    table = CI_ONLY if ci_only is None else ci_only
    # A fixture passing its own CI_ONLY table lists no lines either; the real repo uses both tables.
    forms, auto, found = _scan(root, ci_only_lines=None if ci_only is None else {})
    run, already, ci = buckets(root, ci_only=ci_only)
    for form, workflows in sorted(forms.items()):
        label = _label(form) + f" ({', '.join(sorted(set(workflows)))})"
        homes = [b for b, members in (("RUN", run), ("ALREADY", already), ("CI_ONLY", ci)) if form in members]
        if not homes:
            found.append(f"in no bucket: {label}")
        elif len(homes) > 1:
            found.append(f"in two buckets {homes}: {label}")
        if form not in ci and any(UNTRANSLATED.search(a) for a in form[1]):
            found.append(f"untranslated CI token in {label}")
    found += clippy_problems(root)
    for form in sorted(run - set(forms)):
        found.append(f"stale RUN line (no PR workflow runs it): {_label(form)}")
    for form, reason in sorted(table.items()):
        if form not in forms:
            found.append(f"stale CI_ONLY entry: {form[0]}")
        if reason.split(":")[0].strip() not in CI_ONLY_CLASSES:
            found.append(f"CI_ONLY reason names no class from {CI_ONLY_CLASSES}: {form[0]}: {reason!r}")
    return found


def _module_resolver():
    """scripts/dev/check-orphan-test-modules.py's Rust module resolver: one
    reading of `mod` and `#[path]`, shared with the orphan-module check."""
    import importlib.util

    path = pathlib.Path(__file__).with_name("check-orphan-test-modules.py")
    spec = importlib.util.spec_from_file_location("orphan_test_modules", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.declarations


INCLUDE = re.compile(r'\binclude!\s*\(\s*"([^"]+)"\s*\)')


def _sources(target):
    """`target` and every file its module tree pulls in, resolved as rustc does:
    `mod`/`#[path]` through the shared resolver, `include!` textually. A file is
    visited once per module context, since its `mod` children resolve per context."""
    declarations = _module_resolver()
    pending, visited, files = [(target, True)], set(), []
    while pending:
        source, owns_dir = pending.pop()
        if (source, owns_dir) in visited or not source.is_file():
            continue
        visited.add((source, owns_dir))
        if source not in files:
            files.append(source)
        pending += sorted(declarations(source, owns_dir))
        text = source.read_text(errors="replace")
        pending += [((source.parent / rel).resolve(), owns_dir) for rel in INCLUDE.findall(text)]
    return files


# Clippy coverage. A pre-push clippy step covers a CI one when both
# lint the same code the same way: same profile, same feature selection, a
# superset of targets, identical lint args and other flags, and the same
# build-relevant environment (CLIPPY_CONF_DIR above all: the registry ban runs
# under its own config).
ALL_TARGETS = frozenset({"lib", "bins", "tests", "benches", "examples"})
DEFAULT_TARGETS = frozenset({"lib", "bins"})  # cargo's selection with no target flag
CLIPPY_ENV = re.compile(r"^(CLIPPY_CONF_DIR|RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS|CARGO_PROFILE_\w+)$")
WORKSPACE_PREFIXES = ("${{github.workspace}}/", "${{ github.workspace }}/", "$GITHUB_WORKSPACE/", "${GITHUB_WORKSPACE}/",
                      "$REPO_ROOT/", "${REPO_ROOT}/")
CARGO_VALUE_OPTIONS = {"--color", "--config", "-Z", "-C", "--manifest-path"}
RESOLUTION_ONLY = {"--quiet", "-q", "--locked", "--frozen", "--offline"}


def _env_value(value):
    value = str(value).strip().strip("'\"")
    for prefix in WORKSPACE_PREFIXES:
        if value.startswith(prefix):
            return value[len(prefix):]
    return value


def _clippy_key(words, env):
    """(profile, features, targets, lints, other flags, env) of `clippy <words>`."""
    flags, lints = (words[:words.index("--")], words[words.index("--") + 1:]) if "--" in words else (words, [])
    profile, features, named, targets, other, i = "dev", [], [], set(), [], 0
    while i < len(flags):
        flag = flags[i]
        if flag == "--release":
            profile = "release"
        elif flag == "--profile" and i + 1 < len(flags):
            profile, i = flags[i + 1], i + 1
        elif flag in ("--features", "-F") and i + 1 < len(flags):
            features += flags[i + 1].replace(",", " ").split()
            i += 1
        elif flag in ("--all-features", "--no-default-features"):
            named.append(flag)
        elif flag == "--all-targets":
            targets |= ALL_TARGETS
        elif flag in ("--lib", "--bins", "--tests", "--benches", "--examples"):
            targets.add(flag[2:])
        elif flag not in RESOLUTION_ONLY:
            other.append(flag)
        i += 1
    env = {k: _env_value(v) for k, v in env.items() if CLIPPY_ENV.match(k)}
    # The workflow's RUSTFLAGS=-Dwarnings repeats `-- -D warnings`; anything else must match.
    if env.get("RUSTFLAGS", "").replace(" ", "") == "-Dwarnings" and lints == ["-D", "warnings"]:
        env.pop("RUSTFLAGS")
    return (profile, (tuple(sorted(named)), tuple(sorted(features))), frozenset(targets) or DEFAULT_TARGETS,
            tuple(lints), tuple(other), tuple(sorted(env.items())))


def _covers(pre, ci):
    """Whether pre-push's clippy key `pre` lints everything CI's `ci` does, the same way."""
    return pre[0] == ci[0] and pre[1] == ci[1] and pre[2] >= ci[2] and pre[3:] == ci[3:]


def _clippy_words(words):
    """`(prefix env, words after clippy)` when `words` run cargo clippy, else None.
    Raises ValueError for a subcommand the scan cannot read (an expression)."""
    env = {}
    if words[:1] == ["env"]:
        words = words[1:]
    while words and workflow_shell.ASSIGN.match(words[0]):
        name, _, value = words[0].partition("=")
        env[name], words = value, words[1:]
    if words[:1] != ["cargo"]:
        return None
    i, globals_ = 1, []
    while i < len(words) and (words[i].startswith("+") or words[i].startswith("-")):
        globals_.append(words[i])
        if words[i] in CARGO_VALUE_OPTIONS and i + 1 < len(words):
            globals_.append(words[i + 1])
            i += 1
        i += 1
    if i < len(words) and "${{" in words[i]:
        raise ValueError(f"cargo subcommand is an expression: {' '.join(words)}")
    if i < len(words) and words[i] == "clippy":
        return env, [g for g in globals_ if not g.startswith("+")] + words[i + 1:]
    return None


def _shell_commands(text):
    """Every simple command in shell `text` as shlex words (continuations joined)."""
    for raw in workflow_shell.heredocs_dropped(text.replace("\\\n", " ").splitlines()):
        for piece in workflow_shell._chains(raw):
            for stage in workflow_shell._pipe_stages(piece):
                yield stage


def pre_push_clippy(root: pathlib.Path) -> list[tuple[list[str], dict]]:
    """pre-push.sh's clippy steps: (words after `clippy`, exported env at that line)."""
    found, env = [], {}
    for stage in _shell_commands((root / "scripts/dev/pre-push.sh").read_text()):
        try:
            words = shlex.split(stage, comments=True)
        except ValueError:
            continue
        if words[:1] == ["export"]:
            for item in words[1:]:
                name, eq, value = item.partition("=")
                if eq:
                    env[name] = value
        elif words[:1] == ["unset"]:
            for name in words[1:]:
                env.pop(name, None)
        elif words[:1] == ["run_cargo"] and len(words) > 2 and words[2] == "clippy":
            found.append((words[3:], dict(env)))
    return found


def _helper_clippy_words(stage):
    """The words after `clippy` that `scripts/ci/lib-parts.sh clippy FLAGS -- ARGS` stands for, or None. The helper
    lints what `cargo clippy FLAGS --all-targets -- ARGS` would (one lib test part at a time), so pre-push must still
    cover that command."""
    try:
        words = shlex.split(stage)
    except ValueError:
        return None
    if len(words) >= 2 and words[0].endswith("scripts/ci/lib-parts.sh") and words[1] == "clippy":
        return ["--all-targets", *words[2:]]
    return None


def _ci_clippy(root):
    """(workflow, command text, words after clippy, env) for every clippy command a
    PR workflow's pedantic job runs; an unreadable one is (workflow, text, None, error)."""
    found = []
    seen = set()
    for workflow in pr_workflows(root):
        for path, wf_env, job, names, step in _job_steps(root, workflow, seen):
            if "pedantic" not in names.lower() or not isinstance(step, dict) or not step.get("run"):
                continue
            base_env = {**wf_env, **(job.get("env") or {}), **(step.get("env") or {})}
            for stage in _shell_commands(str(step["run"])):
                stage = " ".join(stage.split())
                helper = _helper_clippy_words(stage)
                if helper is not None:
                    found.append((path.name, stage, helper, dict(base_env)))
                    continue
                if "cargo" not in stage:  # not "clippy": `cargo ${{ matrix.cmd }}` must be read
                    continue
                try:
                    hit = _clippy_words(shlex.split(stage))
                except ValueError as err:
                    found.append((path.name, stage, None, str(err)))
                    continue
                if hit:
                    found.append((path.name, stage, hit[1], {**base_env, **hit[0]}))
    return found


def clippy_problems(root: pathlib.Path) -> list[str]:
    """A pedantic-job clippy command no pre-push clippy step covers, or cannot read, named."""
    pre_push = root / "scripts/dev/pre-push.sh"
    pre = [_clippy_key(w, e) for w, e in pre_push_clippy(root)] if pre_push.exists() else []
    problems = []
    for name, text, words, env in _ci_clippy(root):
        if words is None:
            problems.append(f"cannot read CI clippy command ({name}): {text}: {env}")
            continue
        ci = _clippy_key(words, env)
        if not any(_covers(p, ci) for p in pre):
            conf = dict(ci[5]).get("CLIPPY_CONF_DIR")
            where = f" [CLIPPY_CONF_DIR={conf}]" if conf else ""
            problems.append(f"pre-push runs no clippy covering CI's: {text}{where} ({name})")
    return problems


def rust_targets(root: pathlib.Path) -> list[str]:
    """Test targets whose sources read docs/ or the CLI definition (§7)."""
    names = []
    for target in sorted((root / "tests").glob("*.rs")):
        if any(RUST_READS.search(s.read_text(errors="replace")) for s in _sources(target)):
            names.append(target.stem)
    return names


def rust_drift(root: pathlib.Path) -> list[str]:
    """The derived Rust target set against RUST_TARGETS, run on the push path (R3)."""
    derived = set(rust_targets(root))
    return [f"Rust target reads docs/CLI but is not pinned in RUST_TARGETS: {t}" for t in sorted(derived - RUST_TARGETS)] + [
        f"Rust target pinned in RUST_TARGETS is no longer derived: {t}" for t in sorted(RUST_TARGETS - derived)
    ]


# ---------------------------------------------------------------- fixtures


class Tree:
    """A throwaway repository root with workflows, scripts and a run list."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / "scripts/dev").mkdir(parents=True)
        (self.root / RUN_LIST).write_text("")
        (self.root / "scripts/dev/pre-push.sh").write_text("#!/usr/bin/env bash\n")

    def close(self):
        self._tmp.cleanup()

    def workflow(self, name, body):
        (self.root / ".github/workflows" / name).write_text(textwrap.dedent(body))

    def script(self, path):
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("print('ok')\n")

    def run_list(self, *lines):
        (self.root / RUN_LIST).write_text("".join(f"{line}\n" for line in lines))

    def pre_push(self, text):
        (self.root / "scripts/dev/pre-push.sh").write_text(textwrap.dedent(text))


def pr_job(*runs, on="pull_request:", extra=""):
    steps = "".join(f"      - run: {r}\n" if "\n" not in r else f"      - run: |\n{textwrap.indent(r, ' ' * 10)}\n" for r in runs)
    return f"on:\n  {on}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n{steps}{extra}"


def scripts_of(forms):
    return {form[0] for form in forms}


class Repository(unittest.TestCase):
    # R1
    def test_r1_every_executed_form_has_one_bucket(self):
        names = sorted(p.name for p in pr_workflows(REPO))
        self.assertEqual(
            names,
            sorted([
                "alert-rules.yml", "c6-obligations.yml", "changelog.yml", "ci.yml", "coverage-probe.yml",
                "dependabot-auto-merge.yml", "docker.yml", "maps-live-smoke.yml", "mrtr7b-full-burst.yml",
                "npm-wrapper.yml",
                "hygiene-base.yml",
                "pr-body-hygiene.yml", "registry-packages.yml", "rustdoc.yml", "ui-tests.yml",
            ]),
        )
        self.assertEqual(problems(REPO), [])
        # MIK-8733.REL.1/3: the scan sees all five pedantic clippy commands (so
        # "clean" is not vacuous), and the release pair under the registry-ban
        # config is covered by pre-push's (problems() above is empty).
        ci = _ci_clippy(REPO)
        self.assertEqual(len(ci), 5, [c[1] for c in ci])
        self.assertEqual(sum("--release" in c[1] and "registry-ban" in str(c[3].get("CLIPPY_CONF_DIR")) for c in ci), 2)
        # The gate's own suites run in CI (lead 2026-10-23): the scanner suite
        # also in pre-push (ALREADY), the runner suite in CI only (budget).
        _, already, ci_only = buckets(REPO)
        scanner, runner_suite = ("scripts/dev/test_prepush_ci_checks.py", ()), ("scripts/dev/test_run_prepush_ci_checks.py", ())
        self.assertIn(scanner, scanned_forms(REPO))
        self.assertIn(runner_suite, scanned_forms(REPO))
        self.assertIn(scanner, already)
        self.assertNotIn(runner_suite, already)
        self.assertTrue(ci_only.get(runner_suite, "").startswith("budget:"), ci_only.get(runner_suite))

    # R2
    def test_r2_rust_targets_are_derived_from_sources(self):
        self.assertEqual(set(rust_targets(REPO)), RUST_TARGETS)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tests").mkdir()
            (root / "tests/only_parse_from.rs").write_text('fn t(){ let _ = Cli::parse_from(["x"]); }\n')
            (root / "tests/unrelated.rs").write_text("fn t(){}\n")
            self.assertEqual(rust_targets(root), ["only_parse_from"])

    # D23 (impl r1 F9): a target whose docs read sits in a `#[path]` or `mod`
    # file outside tests/<stem>/ is derived.
    def test_d23_path_and_mod_sources_outside_the_stem_dir_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tests/common").mkdir(parents=True)
            (root / "tests/common/reads.rs").write_text('pub fn r(){ let _ = std::fs::read("docs/x.md"); }\n')
            (root / "tests/helper.rs").write_text('pub fn h(){ let _ = std::fs::read("docs/y.md"); }\n')
            (root / "tests/via_path.rs").write_text('#[path = "common/reads.rs"]\nmod reads;\nfn t(){}\n')
            (root / "tests/via_mod.rs").write_text("mod helper;\nfn t(){}\n")
            (root / "tests/plain.rs").write_text("fn t(){}\n")
            # A plain `mod` inside a `#[path]` file resolves beside it (r2 gpt).
            (root / "tests/lib2").mkdir()
            (root / "tests/lib2/outer.rs").write_text("mod deeper;\n")
            (root / "tests/lib2/deeper.rs").write_text('pub fn d(){ let _ = std::fs::read("docs/w.md"); }\n')
            (root / "tests/via_deep.rs").write_text('#[path = "lib2/outer.rs"]\nmod outer;\nfn t(){}\n')
            # `include!` pulls a file in textually (r3 gpt).
            (root / "tests/inc").mkdir()
            (root / "tests/inc/reader.rs").write_text('fn r(){ let _ = std::fs::read("docs/v.md"); }\n')
            (root / "tests/via_include.rs").write_text('include!("inc/reader.rs");\nfn t(){}\n')
            # One file reached in two module contexts: its `mod` children
            # resolve differently in each, so both are followed (r3 gpt).
            (root / "tests/two").mkdir()
            (root / "tests/two/helper").mkdir()
            (root / "tests/two/helper.rs").write_text("mod child;\n")
            (root / "tests/two/helper/child.rs").write_text('fn c(){ let _ = std::fs::read("docs/u.md"); }\n')
            (root / "tests/via_two.rs").write_text('#[path = "two/helper.rs"]\nmod a;\nmod two { mod helper; }\nfn t(){}\n')
            self.assertEqual(rust_targets(root), ["helper", "via_deep", "via_include", "via_mod", "via_path", "via_two"])

    # R3 (impl r1 F10): the push path checks the derived Rust set against the
    # pinned one, so a derivation regression stops the push, not only this suite.
    def test_r3_the_rust_target_set_is_checked_on_the_push_path(self):
        self.assertEqual(rust_drift(REPO), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tests").mkdir()
            (root / "tests/new_doc_reader.rs").write_text('fn t(){ let _ = std::fs::read("docs/z.md"); }\n')
            found = rust_drift(root)
            self.assertTrue(any("new_doc_reader" in p for p in found), found)
            self.assertTrue(any("cli_surface_inventory" in p for p in found), found)
