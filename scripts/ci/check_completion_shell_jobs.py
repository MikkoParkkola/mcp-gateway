#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Every job that runs the integration tests on Linux uses the completion-shells action before its test step.

tests/completion_shells.rs needs fish and pwsh, and in required mode (every CI job: CI is set) a missing shell fails
its rows. A job runs them when a step calls one of the entry points in RUNNERS, or a `cargo test` / `cargo nextest
run` that no target flag (LIMITS) narrows. The action must be unconditional, except in a matrix job whose own
`strategy.matrix` lists `int-a` under a key: there `if: matrix.<that key> == 'int-a'` limits it to that leg; and on a
GitHub-hosted label, `if: runner.environment == 'github-hosted'` (always true there) is accepted too, so a hosted job
keeps the same steps as its self-hosted twin. A job
on macOS or Windows is out of scope (the rows are Linux only); a job that cannot install packages is in EXEMPT.

Every job that runs the library tests on Linux also lifts Ubuntu's limit on user namespaces (USERNS) before them, or
the read-only mount row in src/config_persistence_lock_read_only_tests.rs fails there. The step carries no condition
but the hosted-only one above. USERNS_EXEMPT names the jobs without it, with the reason.

Usage: check_completion_shell_jobs.py [--self-test]
"""
from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = "./.github/actions/completion-shells"
RUNNERS = re.compile(r"scripts/ci/(shard_tests\.py\s+run\s+linux|lib-parts\.sh\s+(run|cov)|packaged-tests\.sh\s+run)\b")
CARGO = re.compile(r"\bcargo\s+(?:test|nextest\s+run)\b([^\n;&|]*)")
LIMITS = re.compile(r"(?<!\S)--(lib|test|bins?|doc|no-run)(?=[\s=]|$)")
LEG_ONLY = re.compile(r"^matrix\.(\w+) == 'int-a'$")
NOT_LINUX = re.compile(r"macos|windows", re.I)
HOSTED_ONLY = "runner.environment == 'github-hosted'"
HOSTED = re.compile(r"^ubuntu-[\w.-]+$")
VERIFY_RUNS_ON = ("  verify:\n    needs: [security-gate, secret-leak-lint, release-criteria, task-sdk-recovery, "
                  "mrtr7b-full-burst, unlocked-install]\n    runs-on: ubuntu-latest\n")
EXEMPT = {
    ("ci.yml", "test-trusted"): (
        "the self-hosted runner's user has no sudo (scripts/ci/trusted-runner/setup.sh), so it cannot apt-get "
        "install fish; its host carries its own tools, and the hosted throwaway job installs them"
    ),
}
USERNS = "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
# Entry points that run library tests without the integration tests.
LIB_RUNNERS = re.compile(r"scripts/ci/shard_tests\.py\s+run-prebuilt-parts\s+linux\b|scripts/ci/affected_map\.py\s+part\b"
                         r"|(?:run_repeat|run_mutants|gate_batch)\.py\"?\s+run\b")
MUTANTS = "a batch runs only the tests its rows name, and each must pass on the unchanged code first"
USERNS_EXEMPT = {
    ("ci.yml", "test-trusted"): "the self-hosted runner's user has no sudo (scripts/ci/trusted-runner/setup.sh)",
    ("mutants.yml", "linux-gate"): MUTANTS,
    ("mutants.yml", "linux-hosted"): MUTANTS,
    ("mutants.yml", "linux-trusted"): MUTANTS,
}


def runs_tests(run: str) -> bool:
    if RUNNERS.search(run):
        return True
    return any(not LIMITS.search(m.group(1).split(" -- ")[0]) for m in CARGO.finditer(run))


def runs_lib_tests(run: str) -> bool:
    """`cargo test --lib` too, which runs_tests leaves out; a build alone (`--no-run`) runs nothing."""
    if runs_tests(run) or LIB_RUNNERS.search(run):
        return True
    limits = [set(LIMITS.findall(m.group(1).split(" -- ")[0])) for m in CARGO.finditer(run)]
    return any("lib" in found and "no-run" not in found for found in limits)


def check_userns(workflows: Path) -> list[str]:
    problems = []
    for path in sorted(workflows.glob("*.yml")):
        jobs = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs") or {}
        for name, job in jobs.items():
            label = str(job.get("runs-on", ""))
            steps = job.get("steps") or []
            tests = [i for i, s in enumerate(steps) if runs_lib_tests(str(s.get("run", "")))]
            if not tests or (path.name, name) in USERNS_EXEMPT or NOT_LINUX.search(label):
                continue
            # The one command alone, so no `|| true` or echo can stand in for it.
            lifts = [s for s in steps[:tests[0]] if str(s.get("run", "")).strip() == USERNS]
            if not any("if" not in s or (str(s["if"]).strip() == HOSTED_ONLY and HOSTED.match(label)) for s in lifts):
                problems.append(f"{path.name} job {name}: runs the library tests without an unconditional step "
                                f"`{USERNS}` before them")
    return problems


def check(workflows: Path) -> list[str]:
    problems = []
    for path in sorted(workflows.glob("*.yml")):
        jobs = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs") or {}
        for name, job in jobs.items():
            steps = job.get("steps") or []
            tests = [i for i, s in enumerate(steps) if runs_tests(str(s.get("run", "")))]
            if not tests or (path.name, name) in EXEMPT or NOT_LINUX.search(str(job.get("runs-on", ""))):
                continue
            where = f"{path.name} job {name}"
            installs = [i for i, s in enumerate(steps) if s.get("uses") == ACTION]
            if not installs or installs[0] > tests[0]:
                problems.append(f"{where}: runs the integration tests without {ACTION} before them")
                continue
            cond = steps[installs[0]].get("if")
            # Always true on a hosted label; it keeps a step list shared with a self-hosted twin identical.
            if cond is None or (str(cond).strip() == HOSTED_ONLY and HOSTED.match(str(job.get("runs-on", "")))):
                continue
            leg = LEG_ONLY.match(str(cond).strip())
            matrix = (job.get("strategy") or {}).get("matrix") or {}
            values = matrix.get(leg.group(1)) if leg and isinstance(matrix, dict) else None
            if not (isinstance(values, list) and "int-a" in values):
                problems.append(f"{where}: {ACTION} runs under {cond!r}; only matrix.<key> == 'int-a' is allowed, "
                                "where the job's own matrix lists int-a under that key, or the hosted-only "
                                "condition on a GitHub-hosted label")
    return problems


def self_test() -> None:
    real = ROOT / ".github/workflows"
    assert check(real) == [], check(real)
    release = (real / "release.yml").read_text(encoding="utf-8")
    step = f"      - name: Install fish (completion rows)\n        uses: {ACTION}\n"
    assert release.count(step) == 1, "release.yml uses the action once, in verify"
    assert release.count(VERIFY_RUNS_ON) == 1, "verify's runs-on line is where the self-hosted case expects it"
    publish = "      - name: Verify publish package\n"
    moved = release.replace(step, "").replace(publish, f"      - uses: {ACTION}\n" + publish)
    assert moved.count(ACTION) == 1 and moved.index(ACTION) > moved.index("      - name: Test\n"), "the move happened"
    cases = {
        "release.yml without the action": (release.replace(step, ""), "job verify: runs"),
        "the action after the test step": (moved, "job verify: runs"),
        "the action under another condition": (
            release.replace(step, step.replace("\n        uses", "\n        if: github.event_name == 'push'\n        uses")),
            "only matrix"),
        "verify with an int-a condition": (
            release.replace(step, step.replace("\n        uses", "\n        if: matrix.shard == 'int-a'\n        uses")),
            "only matrix"),
        "the hosted-only condition on a self-hosted job that is not exempt": (
            release.replace(VERIFY_RUNS_ON, VERIFY_RUNS_ON.replace("ubuntu-latest", "mcpgw-trusted-arm64"))
            .replace(step, step.replace("\n        uses", f"\n        if: {HOSTED_ONLY}\n        uses")),
            "only matrix"),
        "a plain cargo test without the action": (
            "jobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: cargo test --all-features --no-fail-fast"
            " -- --skip x\n", "job t: runs"),
    }
    for label, (text, want) in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "release.yml").write_text(text, encoding="utf-8")
            got = check(Path(tmp))
            assert any(want in p for p in got), (label, got)
    for narrowed in ("cargo test --lib", "cargo test --test x", "cargo test --doc", "cargo nextest run --bins",
                     "cargo test --all-features --no-run", "cargo test --bin=mcp-gateway"):
        assert not runs_tests(narrowed), narrowed
    for whole in ("cargo test", "cargo test --all-features -- --test-threads 1", "cargo nextest run --workspace"):
        assert runs_tests(whole), whole
    self_test_userns(real)
    print("check_completion_shell_jobs self-test: ok")


def self_test_userns(real: Path) -> None:
    assert check_userns(real) == [], check_userns(real)
    lift, test = f"      - run: {USERNS}\n", "      - run: scripts/ci/packaged-tests.sh run\n"
    head = "jobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n"
    hosted = f"        if: {HOSTED_ONLY}\n"
    cases = {
        "the step first": (head + lift + test, False),
        "hosted-only on a hosted label": (head + lift + hosted + test, False),
        "no step": (head + test, True),
        "the step after the tests": (head + test + lift, True),
        "the step under another condition": (head + lift + "        if: github.event_name == 'push'\n" + test, True),
        "hosted-only on a self-hosted label": (
            head.replace("ubuntu-24.04", "mcpgw-trusted-arm64") + lift + hosted + test, True),
        "the command only echoed": (head + lift.replace("sudo", "echo sudo") + test, True),
        "macOS": (head.replace("ubuntu-24.04", "macos-15") + test, False),
    }
    for label, (text, bad) in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "x.yml").write_text(text, encoding="utf-8")
            assert bool(check_userns(Path(tmp))) == bad, label
    # Every real job in scope turns red without its step, so none passes by going unseen.
    seen = set()
    for path in sorted(real.glob("*.yml")):
        with tempfile.TemporaryDirectory() as tmp:
            text = path.read_text(encoding="utf-8").replace(USERNS, "true")
            (Path(tmp) / path.name).write_text(text, encoding="utf-8")
            seen |= {p.split(":")[0] for p in check_userns(Path(tmp))}
    for want in ("affected-map.yml job part", "ci.yml job test-throwaway-hosted", "coverage-probe.yml job linux-part",
                 "packaged-suite.yml job packaged-suite", "release.yml job verify"):
        assert want in seen, (want, seen)
    assert sum(name.startswith(("ci.yml", "repeat.yml")) for name in seen) == 4, seen
    for runs in ("cargo test --lib x", "cargo test --lib --all-features"):
        assert runs_lib_tests(runs), runs
    for other in ("cargo test --lib --no-run", "cargo test --test x", 'python3 "$RUNNER_TEMP/run_repeat.py" plan'):
        assert not runs_lib_tests(other), other


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return 0
    problems = check(ROOT / ".github/workflows") + check_userns(ROOT / ".github/workflows")
    for p in problems:
        print(f"::error::{p}")
    if not problems:
        print("every job that runs the integration tests installs the completion-row shells first")
        print("every job that runs the library tests on Linux allows user namespaces first")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
