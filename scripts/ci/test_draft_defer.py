#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Draft routing of the Linux test family (F1) in ci.yml.

A pull request that is a draft and not a same-repository `train/` head defers the Linux test jobs: the three producers
skip by one Actions expression (D), their consumers skip because a producer skipped, and the `Tests` roll-up runs and
fails with a plain message. A ready PR, a train, a push and a tag run everything as before. A failed producer leaves its
consumers red, never skipped. Nothing outside the family reads the draft flag.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_needs import verdict  # noqa: E402
from test_docs_only_gating import REPO, ROOT, as_train, ctx, runs  # noqa: E402

D = ("!(github.event_name == 'pull_request' && github.event.pull_request.draft == true"
     " && !(startsWith(github.head_ref, 'train/') && github.event.pull_request.head.repo.full_name == github.repository))")
PRODUCERS = ("linux-lib-build", "linux-gateway-bin", "test-shards")
CONSUMERS = {"linux-lib-union": ("linux-lib-build",), "test-shards-lib": ("linux-lib-build", "linux-gateway-bin"),
             "gws-dry-run": ("linux-lib-build",), "linux-keychain": ("linux-lib-build",)}
ROLLUP = "test"
F1 = set(PRODUCERS) | set(CONSUMERS) | {ROLLUP}
# windows-lib-shards shared the union's guard by YAML anchor; F1 detaches it and leaves its routing as it was.
WINDOWS_LIB_SHARDS_IF = ("${{ !cancelled() && !(github.event_name == 'pull_request' && github.base_ref == 'docs/ranking-1-release-line'"
                         " && github.event.pull_request.head.repo.full_name == github.repository && startsWith(github.head_ref, 'throwaway/'))"
                         " && !(github.event_name == 'push' && github.ref == 'refs/heads/docs/ranking-1-release-line') }}")


def event(kind: str, docs_only: str = "false") -> dict:
    """A context of `kind`: draft lane, ready lane, draft train, draft fork train, draft Train (case), draft throwaway, tag."""
    if kind == "tag":
        c = ctx("push", "success", docs_only)
        c["github"]["ref"] = "refs/tags/v4.0.0"
        return c
    head, repo = {"draft lane": ("feature/x", REPO), "ready lane": ("feature/x", REPO),
                  "draft train": ("train/20261217-1", REPO), "draft fork train": ("train/x", "fork/x"),
                  "draft Train (case)": ("Train/x", REPO), "draft throwaway": ("throwaway/x", REPO)}[kind]
    c = as_train(ctx("pull_request", "success", docs_only), head=head, repo=repo)
    c["github"]["event"]["pull_request"]["draft"] = kind != "ready lane"
    return c


def with_needs(job: dict, c: dict, **results: str) -> dict:
    """`c` with each dependency of `job` at its result in `results` (scope keeps its own); a missing one is `success`."""
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else needs
    held = {n: (c["needs"]["scope"] if n == "scope" else {"result": results.get(n.replace("-", "_"), "success"), "outputs": {}})
            for n in needs}
    return dict(c, needs=held)


def producer_errors(jobs: dict) -> list[str]:
    want = {"draft lane": False, "ready lane": True, "draft train": True, "draft fork train": False,
            "draft Train (case)": True, "draft throwaway": False, "tag": True}
    errors = []
    for job in PRODUCERS:
        cond = str(jobs[job].get("if", ""))
        if cond.count(D) != 1:
            errors.append(f"{job}: its if does not carry the draft condition exactly once")
        for kind, expect in want.items():
            if runs(jobs[job], event(kind)) != expect:
                errors.append(f"{job}: {kind} {'skips' if expect else 'runs'}")
    return errors


def consumer_errors(jobs: dict) -> list[str]:
    errors = []
    for job, producers in CONSUMERS.items():
        cond = str(jobs[job].get("if", ""))
        for p in producers:
            if f"needs.{p}.result != 'skipped'" not in cond:
                errors.append(f"{job}: its if does not skip when {p} was skipped")
        scope_failed = event("draft lane")
        scope_failed["needs"]["scope"] = {"result": "failure", "outputs": {}}
        # (label, context, producer results, whether the consumer runs)
        rows = [("draft lane", event("draft lane"), "skipped", False),
                ("draft lane, scope failed", scope_failed, "skipped", False),
                ("ready lane", event("ready lane"), "success", True),
                ("draft train", event("draft train"), "success", True),
                ("tag", event("tag"), "success", True),
                # A failed producer leaves the consumer red, not skipped (its own guard step or missing artifacts fail it).
                ("ready lane, producer failed", event("ready lane"), "failure", True)]
        for label, c, result, want in rows:
            held = {p.replace("-", "_"): result for p in producers}
            if runs(jobs[job], with_needs(jobs[job], c, **held)) != want:
                errors.append(f"{job}: {label} {'skips' if want else 'runs'}")
        # A code change keeps the docs-only skip of the two jobs that read no docs file; a docs-only change keeps the rest.
        docs = event("ready lane", docs_only="true")
        held = {p.replace("-", "_"): "failure" for p in producers}
        keeps = job in ("gws-dry-run", "linux-keychain")
        if runs(jobs[job], with_needs(jobs[job], docs, **held)) == keeps:
            errors.append(f"{job}: a docs-only change {'runs' if keeps else 'skips'} it after a producer failure")
    return errors


def rollup_errors(jobs: dict) -> list[str]:
    """`Tests` keeps its own `if` (no draft clause), so a draft runs it; its skipped needs make check_needs fail it, and
    one step says why. The step runs exactly when D is false."""
    from test_throwaway_routing import evaluate
    job, errors = jobs[ROLLUP], []
    if ".draft" in str(job.get("if", "")):
        errors.append(f"{ROLLUP}: its if reads the draft flag; it must run on a draft and fail")
    needs = job.get("needs") or []
    draft = event("draft lane")
    if not runs(job, with_needs(job, draft, **{n.replace("-", "_"): "skipped" for n in needs})):
        errors.append(f"{ROLLUP}: a draft lane PR skips it; it must run and fail")
    if not verdict({n: {"result": "skipped"} for n in needs}, list(needs)):
        errors.append(f"{ROLLUP}: check_needs passes skipped needs")
    steps = [s for s in job.get("steps", []) if "deferred" in str(s.get("name", "")).lower()]
    if len(steps) != 1 or "exit 1" not in str(steps[0].get("run", "")):
        return errors + [f"{ROLLUP}: no single step that names the deferral and exits 1"]
    for kind, expect in (("draft lane", True), ("draft fork train", True), ("ready lane", False),
                         ("draft train", False), ("draft Train (case)", False), ("tag", False)):
        if bool(evaluate(str(steps[0].get("if", "false")), event(kind))) != expect:
            errors.append(f"{ROLLUP}: the deferral step {'skips' if expect else 'runs'} on a {kind}")
    return errors


def outside_errors(jobs: dict) -> list[str]:
    """Nothing outside the family reads the draft flag, and the Windows lib shards route as before the anchor was detached."""
    errors = [f"{j}: reads the draft flag outside the Linux family" for j, v in sorted(jobs.items())
              if j not in F1 and ".draft" in str(v.get("if", ""))]
    if jobs["windows-lib-shards"].get("if") != WINDOWS_LIB_SHARDS_IF:
        errors.append("windows-lib-shards: its if changed; F1 must leave Windows routing as it was")
    return errors


def all_errors(jobs: dict) -> list[str]:
    missing = [f"ci.yml lacks {j}" for j in sorted(F1 - set(jobs))]
    if missing:
        return missing
    return producer_errors(jobs) + consumer_errors(jobs) + rollup_errors(jobs) + outside_errors(jobs)


def mutants() -> dict:
    def edit(job: str, old: str, new: str):
        def apply(j: dict) -> None:
            j[job]["if"] = str(j[job]["if"]).replace(old, new)
        return apply
    return {
        "D without the draft test": (edit("test-shards", "github.event.pull_request.draft == true", "true"),
                                     "test-shards: its if does not carry the draft condition exactly once"),
        "D without the same-repo check": (edit("linux-lib-build", " && github.event.pull_request.head.repo.full_name == github.repository))", "))"),
                                          "linux-lib-build: its if does not carry the draft condition exactly once"),
        "consumer waits for success": (edit("linux-lib-union", "!= 'skipped'", "== 'success'"),
                                       "linux-lib-union: ready lane, producer failed skips"),
        "consumer without the producer clause": (edit("linux-keychain", " && needs.linux-lib-build.result != 'skipped'", ""),
                                                 "linux-keychain: its if does not skip when linux-lib-build was skipped"),
        "Tests skips a draft": (edit("test", "${{ !cancelled() &&", "${{ !cancelled() && github.event.pull_request.draft != true &&"),
                                "test: its if reads the draft flag; it must run on a draft and fail"),
        "Windows joins the family": (edit("windows-lib-shards", "!cancelled() &&", "!cancelled() && " + D + " &&"),
                                     "windows-lib-shards: its if changed; F1 must leave Windows routing as it was"),
    }


def main() -> int:
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    errors = all_errors(jobs)
    for label, (mutate, expected) in mutants().items():
        mutated = copy.deepcopy(jobs)
        before = copy.deepcopy(mutated)
        mutate(mutated)
        if mutated == before:
            errors.append(f"self-test: '{label}' changed nothing (clause not found)")
        elif not any(e.startswith(expected) for e in all_errors(mutated)):
            errors.append(f"self-test: '{label}' was not caught by: {expected}")
    for e in errors:
        print(f"draft-defer: {e}", file=sys.stderr)
    if not errors:
        print(f"draft-defer: {len(F1)} Linux jobs route as expected on 7 contexts, {len(mutants())} mutants caught")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
