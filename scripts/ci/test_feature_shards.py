#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The feature-combination shards cover exactly the documented matrix.

feature-combos.yml runs the supported feature combinations in a few shards,
each shard a list of combinations. This fails when a combination is missing
from every shard, appears twice, or is not in
docs/release/v4.0.0-supported-matrix.md (and the other way round), so a
combination cannot silently drop out, and when a shard holds more than
MAX_PER_SHARD combinations.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gating_ctx import as_train, ctx, runs  # noqa: E402
from test_throwaway_routing import RELEASE_LINE, evaluate  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
# Each combination lints the lib test target one part at a time (11-18 min on the hosted runners), so a shard of
# three or more runs past the 30 minutes a shard may take of its 45.
MAX_PER_SHARD = 2


def shard_combos(workflow: dict) -> dict[str, list[str]]:
    include = workflow["jobs"]["feature-combos"]["strategy"]["matrix"].get("include") or []
    incomplete = [e for e in include if not (isinstance(e, dict) and e.get("shard") and e.get("combos"))]
    if incomplete:
        # Actions still launches such a row, and its loop checks nothing.
        raise SystemExit(f"feature-shards: matrix rows without a shard name or combos: {incomplete}")
    names = [e["shard"] for e in include]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        # A dict keyed by name would silently drop the repeated shard.
        raise SystemExit(f"feature-shards: duplicate shard names: {dup}")
    return {e["shard"]: [c.strip() for c in e["combos"].splitlines() if c.strip()] for e in include}


def documented(text: str) -> list[str]:
    return re.findall(r"^\|\s*`([^`]+)`\s*\|\s*`feature-combos`\s*\|", text, flags=re.M)


def check(shards: dict[str, list[str]], docs: list[str]) -> list[str]:
    errors = []
    flat = [c for combos in shards.values() for c in combos]
    for shard, combos in shards.items():
        if not combos:
            errors.append(f"shard {shard!r} runs nothing")
        if len(combos) > MAX_PER_SHARD:
            errors.append(f"shard {shard!r} runs {len(combos)} combinations, more than {MAX_PER_SHARD}")
    dup = sorted({c for c in flat if flat.count(c) > 1})
    if dup:
        errors.append(f"combinations in more than one shard: {dup}")
    missing = sorted(set(docs) - set(flat))
    extra = sorted(set(flat) - set(docs))
    if missing:
        errors.append(f"documented combinations no shard runs: {missing}")
    if extra:
        errors.append(f"shard combinations the matrix doc does not list: {extra}")
    if not docs:
        errors.append("no feature-combos rows found in the matrix doc")
    return errors


def table_problems(shards: dict[str, list[str]], table: str, others: dict[str, set[str]] | None = None) -> list[str]:
    """The lib test split's CI table (scripts/dev/test-parts-ci.tsv, read by `test_parts.py expect` to decide which
    tests compile nowhere) records exactly the feature sets the workflows pass: on x86_64-unknown-linux-gnu,
    `--all-features` and every combination here without a target; on each `--target`, that target's combinations;
    and `others` (the OS shard jobs, from os_shard_targets). A target no workflow builds is refused too. Rows with a
    custom cfg (coverage, kani, ...) are other jobs' builds and stay out of the comparison."""
    linux = "x86_64-unknown-linux-gnu"
    want: dict[str, set[str]] = {linux: {"--all-features"}}
    for combos in shards.values():
        for combo in combos:
            m = re.search(r"\s--target\s+(\S+)", combo)
            want.setdefault(m.group(1) if m else linux, set()).add(re.sub(r"\s*--target\s+\S+", "", combo).strip())
    for target, flags in (others or {}).items():
        want.setdefault(target, set()).update(flags)
    got: dict[str, set[str]] = {t: set() for t in want}
    for line in table.splitlines():
        cols = line.split("\t")
        if line.startswith("#") or cols[0] != "config" or len(cols) < 3:
            continue
        if len(cols) > 3 and cols[3].strip():
            continue
        got.setdefault(cols[1], set()).add(cols[2])
    return [f"test-parts-ci.tsv, {t}: rows missing {sorted(want.get(t, set()) - got[t])}, rows no workflow passes "
            f"{sorted(got[t] - want.get(t, set()))}" for t in sorted(got) if got[t] != want.get(t, set())]


# The hosted runners' host triples for the OS shard jobs, which run `cargo test --all-features` (shard_tests.py BASE).
OS_TARGETS = {"windows": "x86_64-pc-windows-msvc", "macos": "aarch64-apple-darwin"}
OS_SHARD_RUN = re.compile(r"shard_tests\.py\s+run(?:-prebuilt)?\s+(windows|macos)\b")


def os_shard_targets(ci: dict) -> dict[str, set[str]]:
    """target -> feature sets for each OS whose shard suite a ci.yml step runs."""
    found: dict[str, set[str]] = {}
    for job in (ci.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            for m in OS_SHARD_RUN.finditer(str(step.get("run", "")) if isinstance(step, dict) else ""):
                found.setdefault(OS_TARGETS[m.group(1)], set()).add("--all-features")
    return found


def self_test() -> list[str]:
    docs = ["--a", "--b", "--c"]
    cases = {
        "complete": ({"x": ["--a", "--b"], "y": ["--c"]}, 0),
        "dropped": ({"x": ["--a"], "y": ["--c"]}, 1),
        "duplicated": ({"x": ["--a", "--b"], "y": ["--b", "--c"]}, 1),
        "undocumented": ({"x": ["--a", "--b"], "y": ["--c", "--d"]}, 1),
        "empty shard": ({"x": ["--a", "--b"], "y": ["--c"], "z": []}, 1),
        "three in one shard": ({"x": ["--a", "--b", "--c"]}, 1),
    }
    out = []
    for name, (shards, want) in cases.items():
        if bool(check(shards, docs)) != bool(want):
            out.append(f"self-test case {name!r} misclassified")
    shards = {"x": ["--features default", "--no-default-features"], "w": ["--all-features --target t-gnu"]}
    others = {"t-mac": {"--all-features"}}
    rows = ("config\tx86_64-unknown-linux-gnu\t--all-features\t\n"
            "config\tx86_64-unknown-linux-gnu\t--features default\t\n"
            "config\tx86_64-unknown-linux-gnu\t--no-default-features\t\n"
            "config\tt-gnu\t--all-features\t\n"
            "config\tt-mac\t--all-features\t\n")
    table_cases = {
        "table matches": (rows, 0),
        "a custom-cfg row is another job's": (rows + "config\tx86_64-unknown-linux-gnu\t--features z\tcoverage\n", 0),
        "a combination missing from the table": (rows.replace("--no-default-features\t\n", "--features x\t\n"), 1),
        "a row no workflow passes": (rows + "config\tx86_64-unknown-linux-gnu\t--features y\t\n", 1),
        "the target's row missing": (rows.replace("config\tt-gnu\t--all-features\t\n", ""), 1),
        "an OS shard's row missing": (rows.replace("config\tt-mac\t--all-features\t\n", ""), 1),
        "a target no workflow builds": (rows + "config\tt-invented\t--all-features\t\n", 1),
    }
    for name, (table, want) in table_cases.items():
        if bool(table_problems(shards, table, others)) != bool(want):
            out.append(f"self-test case {name!r} misclassified")
    ci = {"jobs": {"w": {"steps": [{"run": "python scripts/ci/shard_tests.py run windows ${{ matrix.shard }}"}]},
                   "m": {"steps": [{"run": 'python3 scripts/ci/shard_tests.py run-prebuilt macos lib-a "$X"'}]},
                   "l": {"steps": [{"run": "python3 scripts/ci/shard_tests.py run linux lib-a"}]}}}
    if os_shard_targets(ci) != {"x86_64-pc-windows-msvc": {"--all-features"}, "aarch64-apple-darwin": {"--all-features"}}:
        out.append("self-test case 'OS shard targets' misclassified")
    return out


# A lane pull request runs these two shards: of the 9 failures where a combination alone failed, they caught 3
# directly and 6 by the older, wider shard each replaced (docs/design/lane-feature-combos.md). A merge train runs
# every shard, as does every run feature-combos.yml's own push, tag and dispatch triggers start.
LANE_SHARDS = {"no defaults 8/8", "windows target 2/2"}
CALLER = "feature-combos-pr"
FULL, LANE = "feature-combos", "feature-combos-lane"
# The caller's value: `all` on a merge train, `lane` on any other pull request. A string-valued expression, which
# test_throwaway_routing.evaluate cannot render, so its shape is pinned and its condition evaluated.
SHARDS_VALUE = re.compile(r"^\$\{\{\s*\((?P<cond>.+)\)\s*&&\s*'all'\s*\|\|\s*'lane'\s*\}\}$")


def caller_value(ci: dict, c: dict) -> str | None:
    """The `shards` input ci.yml's caller passes in context `c`; None when its shape is not the pinned one."""
    value = str(((ci.get("jobs") or {}).get(CALLER, {}).get("with") or {}).get("shards", ""))
    m = SHARDS_VALUE.match(value.strip())
    if not m:
        return None
    return "all" if evaluate("${{ " + m.group("cond") + " }}", c) else "lane"


def rows_of(job: dict) -> list:
    return ((job.get("strategy") or {}).get("matrix") or {}).get("include") or []


def checks(job: dict, jid: str) -> list[str]:
    """The check names a job renders: its name with each `${{ matrix.<key> }}` filled from each matrix row."""
    name = str(job.get("name") or jid)
    fill = lambda r: re.sub(r"\$\{\{\s*matrix\.(\w+)\s*\}\}", lambda m: str(r.get(m.group(1))), name)  # noqa: E731
    return [fill(r) for r in rows_of(job)] or [name]


def checks_run(workflow: dict, value: str | None, github: dict | None = None) -> list[str]:
    """Check names the called workflow renders for input `value` (None: absent, as on a push)."""
    c = {"github": github or {}, "inputs": {} if value is None else {"shards": value}, "needs": {}, "_status": {"success": True}}
    return [n for jid, j in (workflow.get("jobs") or {}).items() if runs(j, c) for n in checks(j, jid)]


# The literal names the train tooling requires on a train (each behind `feature-combos-pr / `): every name the base
# callee's static matrices expand to. Renaming them is a change to every train's required checks.
TRAIN_CHECKS = sorted([f"Feature combinations ({s})" for s in (
    *(f"defaults on {i}/4" for i in range(1, 5)), *(f"no defaults {i}/8" for i in range(1, 9)),
    "windows target 1/2", "windows target 2/2")] + ["Test compile without debug assertions"])
LANE_CHECKS = sorted([f"Feature combinations ({s})" for s in LANE_SHARDS] + ["Test compile without debug assertions"])


def lane_errors(ci: dict, workflow: dict) -> list[str]:
    """COMBO.1-3: lanes run the two lane shards, everything else all of them; the lane job renders a subset of the
    full job's checks, so a lane's passed names are names its train runs, and a train can skip none."""
    import copy
    errors = []
    jobs = workflow.get("jobs") or {}
    full, lane = jobs.get(FULL) or {}, jobs.get(LANE)
    if lane is None:
        return [f"feature-combos.yml has no {LANE} job"]
    for r in rows_of(lane):
        if r not in rows_of(full):
            errors.append(f"lane row {r.get('shard')!r} is not a row of the full matrix")
    # The whole job, but for its `if` and its rows, is the full job's.
    bare = [copy.deepcopy(j) for j in (full, lane)]
    for j in bare:
        j.pop("if", None)
        ((j.get("strategy") or {}).get("matrix") or {}).pop("include", None)
    if bare[0] != bare[1]:
        errors.append("the lane job differs from the full job in more than its if and matrix rows")
    # `checks` reads include rows only; any other matrix key would render more checks than it counts.
    if ((bare[0].get("strategy") or {}).get("matrix") or {}) != {}:
        errors.append("the full matrix has a key besides include")
    # A called job's check is `<caller> / <name>`; without a `name:` the caller part is its id.
    if "name" in ((ci.get("jobs") or {}).get(CALLER) or {}):
        errors.append(f"{CALLER} has a display name, which renames every check trains require")
    on = workflow.get(True) or workflow.get("on") or {}  # PyYAML reads the `on:` key as the boolean True
    default = (((on.get("workflow_call") or {}).get("inputs") or {}).get("shards") or {}).get("default")
    if default != "all":
        errors.append(f"the shards input defaults to {default!r}, not 'all': a caller passing nothing gets fewer shards")
    # GitHub compares strings case-insensitively: `LANE` is `lane`.
    for value, want in (("lane", LANE_CHECKS), ("LANE", LANE_CHECKS), ("all", TRAIN_CHECKS), ("ALL", TRAIN_CHECKS),
                        (None, TRAIN_CHECKS), ("", TRAIN_CHECKS), ("lanes", TRAIN_CHECKS)):
        got = sorted(checks_run(workflow, value))
        if got != want:
            errors.append(f"input {value!r} runs {got}, not {want}")
    # A dispatch takes no input (its value is null), so nobody can pick `lane` by hand.
    for trigger, want in (("push", {"branches": ["main", RELEASE_LINE], "tags": ["v*"]}), ("workflow_dispatch", None)):
        if trigger not in on or on[trigger] != want:
            errors.append(f"trigger {trigger} is {on.get(trigger, 'absent')!r}, not {want!r}")
    for event, ref in (("push", "refs/heads/main"), ("push", f"refs/heads/{RELEASE_LINE}"),
                       ("push", "refs/tags/v9.9.9"), ("workflow_dispatch", "refs/heads/main"),
                       ("workflow_dispatch", "refs/heads/feature/x")):
        got = sorted(checks_run(workflow, None, dict(ctx(event, "success", "false")["github"], ref=ref)))
        if got != TRAIN_CHECKS:
            errors.append(f"a {event} of {ref} runs {got}, not every shard")
    # Every name the callee's static matrices expand to is required on a train, rendered there exactly once.
    required = sorted({n for jid, j in jobs.items() for n in checks(j, jid)})
    if required != TRAIN_CHECKS:
        errors.append(f"the callee expands to {required}, not the names trains require {TRAIN_CHECKS}")
    train = as_train(ctx("pull_request", "success", "false"))
    lane_pr = ctx("pull_request", "success", "false")
    fork = as_train(ctx("pull_request", "success", "false"), repo="fork/x")
    nested = as_train(ctx("pull_request", "success", "false"), head="x/train/y")
    for label, c, want in (("a merge train", train, "all"), ("a lane", lane_pr, "lane"),
                           ("a fork's train/ branch", fork, "lane"), ("a branch merely containing train/", nested, "lane")):
        got = caller_value(ci, c)
        if got != want:
            errors.append(f"{CALLER} passes {got!r} on {label}, not {want!r}")
    ran = sorted(checks_run(workflow, caller_value(ci, train) or "lane"))
    if ran != TRAIN_CHECKS:
        errors.append(f"a train runs {ran}, not every required {TRAIN_CHECKS}")
    return errors


def lane_self_test(ci: dict, workflow: dict) -> list[str]:
    """Each planted mutant is caught by lane_errors."""
    import copy

    def train_passes_lane(c: dict, w: dict) -> None:
        c["jobs"][CALLER]["with"]["shards"] = "${{ (false) && 'all' || 'lane' }}"

    def lane_row_off_matrix(c: dict, w: dict) -> None:
        row = w["jobs"][LANE]["strategy"]["matrix"]["include"][0]
        w["jobs"][LANE]["strategy"]["matrix"]["include"][0] = dict(row, combos=row["combos"] + "--features invented\n")

    def unknown_skips_full(c: dict, w: dict) -> None:
        w["jobs"][FULL]["if"] = "${{ inputs.shards == 'all' }}"

    def guard_excludes_all(c: dict, w: dict) -> None:
        w["jobs"][FULL]["if"] = "${{ inputs.shards != 'lane' && inputs.shards != 'ALL' }}"

    def both_renamed(c: dict, w: dict) -> None:
        for jid in (FULL, LANE):
            w["jobs"][jid]["name"] = "Feature combos (${{ matrix.shard }})"

    def default_lane(c: dict, w: dict) -> None:
        w[True]["workflow_call"]["inputs"]["shards"]["default"] = "lane"

    def lane_fails_fast(c: dict, w: dict) -> None:
        w["jobs"][LANE]["strategy"]["fail-fast"] = True

    def second_axis(c: dict, w: dict) -> None:
        for jid in (FULL, LANE):
            w["jobs"][jid]["strategy"]["matrix"]["os"] = ["a", "b"]

    def caller_named(c: dict, w: dict) -> None:
        c["jobs"][CALLER]["name"] = "Combos"

    def skips_pushes(c: dict, w: dict) -> None:
        w["jobs"][FULL]["if"] = "${{ inputs.shards != 'lane' && github.event_name != 'push' }}"

    def dispatch_picks(c: dict, w: dict) -> None:
        w[True]["workflow_dispatch"] = {"inputs": {"shards": {"type": "string", "default": "lane"}}}

    def tags_dropped(c: dict, w: dict) -> None:
        del w[True]["push"]["tags"]

    out = []
    for label, mutate in (("a train passing lane", train_passes_lane),
                          ("a lane shard missing from the full matrix", lane_row_off_matrix),
                          ("an unknown value that skips jobs", unknown_skips_full),
                          ("a guard excluding ALL", guard_excludes_all),
                          ("both name templates renamed together", both_renamed),
                          ("the input defaulting to lane", default_lane),
                          ("a lane job key differing from the full job", lane_fails_fast),
                          ("a second axis in both matrices", second_axis),
                          ("a display name on the caller", caller_named),
                          ("a guard that skips pushes", skips_pushes), ("tags no longer trigger", tags_dropped),
                          ("a shards input on a manual run", dispatch_picks)):
        c, w = copy.deepcopy(ci), copy.deepcopy(workflow)
        try:
            mutate(c, w)
        except (KeyError, IndexError, TypeError) as missing:
            out.append(f"lane self-test: '{label}' could not be applied: {missing!r}")
            continue
        if not lane_errors(c, w):
            out.append(f"lane self-test: '{label}' was not caught")
    return out


def main() -> int:
    errors = self_test()
    workflow = yaml.safe_load((ROOT / ".github/workflows/feature-combos.yml").read_text(encoding="utf-8"))
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    docs = documented((ROOT / "docs/release/v4.0.0-supported-matrix.md").read_text(encoding="utf-8"))
    shards = shard_combos(workflow)
    errors += check(shards, docs)
    errors += table_problems(shards, (ROOT / "scripts/dev/test-parts-ci.tsv").read_text(encoding="utf-8"),
                             os_shard_targets(ci))
    errors += lane_errors(ci, workflow) + lane_self_test(ci, workflow)
    for e in errors:
        print(f"feature-shards: {e}", file=sys.stderr)
    if not errors:
        n = sum(len(c) for c in shards.values())
        print(f"feature-shards: {n} documented combinations in {len(shards)} shards, each exactly once")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
