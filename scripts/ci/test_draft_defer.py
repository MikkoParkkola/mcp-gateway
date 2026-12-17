#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Draft routing of the Linux test family (F1) in ci.yml.

A draft pull request that is not a same-repository `train/` head defers the Linux test jobs: the three producers skip,
their consumers skip because a producer skipped, and the `Tests` roll-up still runs and fails with a plain message. Every
other event runs the family as before. The expected routing is one matrix (draft_defer_table.py), evaluated on each job's
FULL `if:` by the repo's own simulator; the checks below it pin what the matrix cannot see.
"""
from __future__ import annotations

import copy
import itertools
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import draft_defer_table as T  # noqa: E402
from test_docs_only_gating import POST_MERGE_PUSH, REPO, ROOT, as_train, ctx, runs  # noqa: E402
from test_heavy_train_gating import with_needs as uniform_needs  # noqa: E402


def context(column: str) -> dict:
    """The simulator's context for one matrix column."""
    if column in ("tag", "release-line push"):
        c = ctx("push", "success", "false")
        c["github"].update(POST_MERGE_PUSH if column == "release-line push" else {"ref": "refs/tags/v4.0.0"})
        return c
    head, repo = {"draft train": ("train/20261217-1", REPO), "draft fork train": ("train/x", "fork/x"),
                  "draft Train (case)": ("Train/x", REPO), "ready throwaway": ("throwaway/x", REPO),
                  "draft throwaway": ("throwaway/x", REPO)}.get(column, ("feature/x", REPO))
    c = as_train(ctx("pull_request", "success", "false"), head=head, repo=repo)
    c["github"]["event"]["pull_request"]["draft"] = "ready" not in column
    if column.startswith("main"):
        c["github"]["base_ref"] = "main"
    if "throwaway" in column:
        c["needs"]["scope"] = {"result": "skipped", "outputs": {}}
    return c


def needs_for(job: dict, c: dict, column: str, results: dict[str, str] | None = None) -> dict:
    """`c` with each dependency of `job` at the result the matrix gives that job in `column`, or at `results`' entry."""
    held = uniform_needs(job, c, "success")
    for need in held["needs"]:
        if need != "scope" and need in T.EXPECT:
            held["needs"][need]["result"] = "success" if T.EXPECT[need][column] else "skipped"
        if results and need in results:
            held["needs"][need]["result"] = results[need]
    return held


def matrix_errors(jobs: dict) -> list[str]:
    errors = []
    for name, expect in T.EXPECT.items():
        for column in T.COLUMNS:
            c = context(column)
            got = runs(jobs[name], needs_for(jobs[name], c, column))
            if got != expect[column]:
                errors.append(f"{name}: {column}: expected {'run' if expect[column] else 'skip'}, got {'run' if got else 'skip'}")
    return errors


def pin_errors(jobs: dict) -> list[str]:
    """Golden pins: each F1 job's `needs` and its full `if:` text equal the table's (so a dropped need, a reordered or
    widened condition, or three producers that drift apart shows here, not only in a matrix cell)."""
    errors = []
    for name, want in T.NEEDS.items():
        got = jobs[name].get("needs") or []
        got = [got] if isinstance(got, str) else list(got)
        if sorted(got) != sorted(want):
            errors.append(f"{name}: needs {got}, expected {want}")
    for name, want in T.IF.items():
        got = str(jobs[name].get("if", ""))
        if got != want:
            errors.append(f"{name}: if is\n    {got}\n  expected\n    {want}")
    return errors


def rollup_errors(jobs: dict) -> list[str]:
    """`Tests`: the deferral step is FIRST and exactly the table's; a later step runs check_needs.py over the pinned ids;
    neither step can swallow a failure; and on a draft with every need skipped and a failed scope the job still runs."""
    steps = jobs[T.ROLLUP].get("steps") or []
    errors = []
    first = steps[0] if steps else {}
    for key, want in T.DEFER_STEP.items():
        if first.get(key) != want:
            errors.append(f"{T.ROLLUP}: its first step's {key} is {first.get(key)!r}, expected {want!r}")
    if "continue-on-error" in first or "shell" in first:
        errors.append(f"{T.ROLLUP}: the deferral step carries continue-on-error or a custom shell")
    verdicts = [s for s in steps[1:] if "check_needs.py" in str(s.get("run", ""))]
    if len(verdicts) != 1:
        return errors + [f"{T.ROLLUP}: expected one check_needs.py step after the deferral step, found {len(verdicts)}"]
    if verdicts[0] != T.VERDICT_STEP:
        errors.append(f"{T.ROLLUP}: the verdict step is {verdicts[0]!r}, expected exactly {T.VERDICT_STEP!r}")
    if jobs[T.ROLLUP].get("name") != T.ROLLUP_NAME:
        errors.append(f"{T.ROLLUP}: its name is {jobs[T.ROLLUP].get('name')!r}, expected {T.ROLLUP_NAME!r} (main requires it)")
    errors += [f"{name}: a job-level continue-on-error would turn a failure green" for name in sorted(T.EXPECT)
               if "continue-on-error" in jobs[name]]
    held = needs_for(jobs[T.ROLLUP], context("draft lane"), "draft lane")
    held["needs"] = {n: {"result": "skipped", "outputs": {}} for n in held["needs"]}
    if not runs(jobs[T.ROLLUP], held) or T.ROLLUP_EXPECTS.split()[0] not in held["needs"]:
        errors.append(f"{T.ROLLUP}: on a draft with every need skipped it does not run")
    return errors


def asymmetric_errors(jobs: dict) -> list[str]:
    """Consumer rows the matrix cannot show, on a ready lane PR: every producer result against every other (so `||` for
    `&&` or a dropped clause on one producer shows), a failed producer leaves the consumer RUNNING (red, never skipped),
    a docs-only change keeps exactly the two jobs that read no docs file skipped, and a failed scope on a draft skips all."""
    errors, results = [], ("success", "failure", "skipped")
    for name in T.CONSUMERS:
        producers = [n for n in T.NEEDS[name] if n != "scope"]
        for code, docs_only in (("code change", "false"), ("docs-only change", "true")):
            c = ctx("pull_request", "success", docs_only)
            for combo in itertools.product(results, repeat=len(producers)):
                got = runs(jobs[name], needs_for(jobs[name], c, "ready lane", dict(zip(producers, combo))))
                reads_docs = name in ("gws-dry-run", "linux-keychain")
                want = "skipped" not in combo and not (reads_docs and docs_only == "true")
                if got != want:
                    errors.append(f"{name}: {code}, producers {dict(zip(producers, combo))}: expected "
                                  f"{'run' if want else 'skip'}, got {'run' if got else 'skip'}")
        failed = context("draft lane")
        failed["needs"]["scope"] = {"result": "failure", "outputs": {}}
        if runs(jobs[name], needs_for(jobs[name], failed, "draft lane")):
            errors.append(f"{name}: a draft with a failed scope runs it")
    return errors


DRAFT_READ = re.compile(r"""\.draft\b|\[\s*['"]draft['"]\s*\]|\bisDraft\b|\bfromJSON\b[^}]*draft""")


def outside_errors(jobs: dict) -> list[str]:
    """Every job id is in exactly one list (F1, LATER, KEEP), and no job outside F1 reads the draft flag anywhere in its
    full definition (job and step `if`, `run`, `env`, `with`; dotted or bracket spelling)."""
    lists = {"F1": T.F1, "LATER": T.LATER, "KEEP": T.KEEP}
    errors = []
    for job in sorted(jobs):
        homes = [k for k, v in lists.items() if job in v]
        if len(homes) != 1:
            errors.append(f"{job}: in {homes or 'no'} job lists, expected exactly one of F1, LATER, KEEP")
    for kind, ids in lists.items():
        errors += [f"{kind} names {j}, which ci.yml lacks" for j in sorted(ids - set(jobs))]
    for job, body in sorted(jobs.items()):
        if job not in T.F1 and DRAFT_READ.search(yaml.safe_dump(body)):
            errors.append(f"{job}: reads the draft flag but is not in F1")
    return errors


def all_errors(jobs: dict) -> list[str]:
    missing = [f"ci.yml lacks {j}" for j in sorted((set(T.EXPECT) | T.F1) - set(jobs))]
    return missing or (matrix_errors(jobs) + pin_errors(jobs) + rollup_errors(jobs) + asymmetric_errors(jobs)
                       + outside_errors(jobs))


def intended(jobs: dict) -> dict:
    """ci.yml's jobs as F1 should leave them, built from the table: the self-test's baseline, so the checks are shown to
    pass on a correct workflow and to fail on each mutant of it, whatever the file on disk says."""
    fixed = copy.deepcopy(jobs)
    for name, text in T.IF.items():
        fixed[name]["if"] = text
    fixed[T.ROLLUP]["steps"] = [dict(T.DEFER_STEP)] + [s for s in fixed[T.ROLLUP]["steps"] if s.get("name") != T.DEFER_STEP["name"]]
    return fixed


def mutants() -> dict:
    def sub(job: str, old: str, new: str):
        def apply(j: dict) -> None:
            assert old in str(j[job]["if"]), (job, old)
            j[job]["if"] = str(j[job]["if"]).replace(old, new)
        return apply

    def needs_drop(job: str, need: str):
        return lambda j: j[job].update({"needs": [n for n in j[job]["needs"] if n != need]})
    skip_clause = "needs.linux-lib-build.result != 'skipped'"
    return {
        "a producer reads no draft flag": sub("test-shards", "github.event.pull_request.draft == true", "true"),
        "a producer loses its same-repo check": sub("linux-lib-build", " && github.event.pull_request.head.repo.full_name == github.repository))", "))"),
        "a producer gets a top-level train clause": sub("linux-lib-build", " && " + T.D, " && !startsWith(github.head_ref, 'train/') && " + T.D),
        "one producer loses the whole clause": sub("linux-gateway-bin", " && " + T.D, ""),
        "a consumer waits for success": sub("linux-lib-union", "!= 'skipped'", "== 'success'"),
        "a consumer loses its producer clause": sub("linux-keychain", " && " + skip_clause, ""),
        "two producer clauses joined by or": sub("test-shards-lib", " && needs.linux-gateway-bin", " || needs.linux-gateway-bin"),
        "a consumer forgets the second producer": sub("test-shards-lib", " && needs.linux-gateway-bin.result != 'skipped'", ""),
        "a consumer loses its throwaway guard": sub("linux-keychain", T.THROWAWAY + " && ", ""),
        "Tests skips a draft": sub("test", "!cancelled() &&", "!cancelled() && github.event.pull_request.draft != true &&"),
        "Tests gets the producer clause": sub("test", T.TRAIN_SKIP, T.TRAIN_SKIP + " && " + T.D),
        "Windows joins the family": sub("windows-lib-shards", "!cancelled() &&", "!cancelled() && " + T.D + " &&"),
        "an outside job joins the family": sub("kani", "!cancelled() &&", "!cancelled() && " + T.D + " &&"),
        "Tests drops a need": needs_drop("test", "test-shards"),
        "a consumer drops a need": needs_drop("test-shards-lib", "linux-gateway-bin"),
        "the deferral step swallows its failure": lambda j: j["test"]["steps"][0].update({"continue-on-error": True}),
        "the deferral step comes second": lambda j: j["test"]["steps"].insert(0, {"uses": "actions/checkout@x"}),
        "a new job has no home": lambda j: j.update({"brand-new": {"runs-on": "ubuntu-24.04"}}),
        "the verdict step only echoes": lambda j: j["test"]["steps"][-1].update({"run": "echo check_needs.py"}),
        "the verdict step is conditional": lambda j: j["test"]["steps"][-1].update({"if": "needs.test-shards.result == 'success'"}),
        "Tests swallows a failure": lambda j: j["test"].update({"continue-on-error": True}),
        "Tests loses its name": lambda j: j["test"].pop("name"),
    }


def self_test(jobs: dict) -> list[str]:
    base = intended(jobs)
    errors = [f"self-test: the intended workflow is refused: {e}" for e in all_errors(base)]
    for label, mutate in mutants().items():
        mutated = copy.deepcopy(base)
        mutate(mutated)
        if not all_errors(mutated):
            errors.append(f"self-test: '{label}' was not caught")
    return errors


def main() -> int:
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    errors = all_errors(jobs) + self_test(jobs)
    for e in errors:
        print(f"draft-defer: {e}", file=sys.stderr)
    if not errors:
        print(f"draft-defer: {len(T.EXPECT)} jobs x {len(T.COLUMNS)} contexts route as expected")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
