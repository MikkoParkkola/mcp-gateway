#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A release gate's mutation rows, judged side by side in one run of mutants.yml and passed as one.

A push to `throwaway/mutants-gate-<digits>` is one batch commit (run_mutants.py's own format)
whose manifest is the obligation resolver's at the frozen parent, every row of it:
  plan   refuses a manifest that is not exactly the resolver's, and deals the rows into jobs;
  run    judges one job's rows with run_mutants.py's rules, building only the test program of each
         row's own killer;
  judge  the one verdict. Exit 0 only when every row the resolver lists has exactly one finished
         result over all jobs and attempts, from this commit and this run, RED, with the
         killer's own thread panicking at the row's declared file:line.
Re-running failed jobs is for a job that ended without a verdict (cancelled, timed out, runner
lost). It runs judge again too, on attempt 2 or later, and the best such a run can get is
READ_LOGS: a person reads what the earlier attempts judged. `throwaway/mutants-gate-trial-<digits>` takes a part of the rows and never exits 0.
The rows, their tables and the resolver are the batch's parent's: plan lets the batch commit
change nothing else, and the parent must be a commit on the release line.
Standard library only; run_mutants.py is imported from beside this file.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import run_mutants as rm

GATE_RE = re.compile(r"^refs/heads/throwaway/mutants-gate-(trial-)?[0-9]+$")
RESULT_RE = re.compile(r"^gate-s[0-9]+-a[0-9]+$")
# Rows per job: 3 to 5 min per build on a hosted runner (run 51995165273, two rows); the job limit is 360 min.
SHARD_ROWS = 6
# judge's exit when every row is RED but the run is not on its first attempt: no pass until the earlier logs are read.
READ_LOGS = 3


@dataclass(frozen=True)
class Want:
    """What a RED must show: the killer's test filter and the file:line its gap row declares."""
    test: str
    site: str


def is_gate(ref: str) -> bool:
    return bool(GATE_RE.match(ref))


def is_trial(ref: str) -> bool:
    m = GATE_RE.match(ref)
    return bool(m and m.group(1))


def deal(rows: list) -> list[list]:
    """The rows cut, in order, into as few jobs of at most SHARD_ROWS as hold them, sizes at most one apart."""
    jobs = -(-len(rows) // SHARD_ROWS)
    return [rows[k * len(rows) // jobs:(k + 1) * len(rows) // jobs] for k in range(jobs)]


def killer(row: rm.Row) -> tuple[str, str] | None:
    """(target, test filter) of a row, target "" for the library; None when its arguments are of any other shape."""
    if any(not name or name.startswith("-") for name in row.args[1:]):
        return None
    match row.args:
        case ["--lib", test]:
            return "", test
        case ["--test", target, test]:
            return target, test
    return None


def by_build(rows: list[rm.Row]) -> list[rm.Row]:
    """The rows with those that build the same program next to each other: a job then compiles fewer clean ones."""
    table = rm.part_table()[0]
    build = {r.id: (k[0], 0 if k[0] else rm.guess_part(k[1], table) or 0) if (k := killer(r)) else ("", 0) for r in rows}
    return sorted(rows, key=lambda r: build[r.id])


def program(target: str, part: int | None, log: Path) -> tuple[rm.Outcome, list[dict]]:
    """Builds one test program, the library's `part` or an integration target, and nothing else."""
    env = {k: v for k, v in os.environ.items() if k != rm.PART_ENV}
    if part is not None:
        env[rm.PART_ENV] = str(part)
    built = rm.run_cmd(["cargo", "test", *(["--test", target] if target else ["--lib"]), "--all-features", "--no-run",
                        "--message-format=json-render-diagnostics"], rm.COMPILE_LIMIT, log, env)
    if built.timed_out or built.exit != 0:
        return built, []
    name = target or rm.LIB_TARGET
    made = [a for a in rm.test_programs(built.output) if a["target"]["name"] == name]
    if len(made) != 1:
        raise rm.Abort(f"the build made {len(made)} test programs named {name}; see logs/{log.name}")
    return built, made


def killer_only(rows: list[rm.Row], logs: Path):
    """How a gate job builds (rm.every_target has the contract): each row's own test program and no other. All
    baselines run here, on the clean head. A killer is the test whose full path the row gives, or else the only
    test of the whole target the row's shorter name matches; none or several is VOID. It runs alone, by full path."""
    clean: dict[tuple[str, ...], rm.Verdict | None] = {}
    named: dict[tuple[str, ...], tuple[int | None, str]] = {}  # a row's part and its killer's full path
    want = {tuple(r.args): k for r in rows if (k := killer(r))}

    def clean_part(k: int) -> list[dict]:
        built, made = program("", k, logs / f"baseline-p{k}-compile.log")
        if not made:
            raise rm.Abort(f"part {k} of the clean head does not compile (exit {built.exit}); nothing can be classified")
        return made

    def baseline(args: tuple[str, ...], found: list[tuple[int | None, str]], exe) -> None:
        """`found`: every (part, test) the row's name matches; `exe(part)`: the clean program to run it in."""
        found = [f for f in found if f[1] == want[args][1]] or found
        if len(found) != 1:
            clean[args] = rm.Verdict("VOID", f"killer-in-{len(found)}-places")
            return
        named[args] = part, test = found[0]
        clean[args] = rm.reverting(lambda: rm.classify_baseline(rm.run_cmd(
            [exe(part), "--exact", test], rm.TEST_LIMIT, logs / f"baseline-run-{len(clean)}.log")))

    def hits(test: str, listed: set[str]) -> list[str]:
        return [name for name in listed if test in name]  # as the test program itself filters

    in_lib = {args: test for args, (target, test) in want.items() if not target}
    with tempfile.TemporaryDirectory() as scratch:
        if in_lib:
            copies, found = rm.place_in_parts(sorted(set(in_lib.values())), clean_part, Path(scratch), logs, hits)
            for args, test in in_lib.items():
                baseline(args, found[test], lambda part: rm.checked(copies[part]))
    for target in dict.fromkeys(target for target, _ in want.values() if target):
        _, made = program(target, None, logs / f"baseline-{target}-compile.log")
        listed = rm.listed_tests(made[0]["executable"], logs / f"list-{target}.log") if made else set()
        for args in (args for args, (t, _) in want.items() if t == target):
            if made:
                baseline(args, [(None, name) for name in hits(want[args][1], listed)], lambda _: made[0]["executable"])
            else:
                clean[args] = rm.Verdict("VOID", "baseline-compile")

    def build(row: rm.Row, log: Path) -> tuple[rm.Outcome, list[str]]:
        part, test = named[tuple(row.args)]
        built, made = program(want[tuple(row.args)][0], part, log)
        return built, [made[0]["executable"], "--exact", test] if made else []

    return lambda row, log: clean.get(tuple(row.args), rm.Verdict("VOID", "killer-args")), build


def resolver(root: Path):
    """The tree's own scripts/release/c6_resolve.py: the frozen commit names its obligations."""
    if "c6_resolve" not in sys.modules:
        spec = importlib.util.spec_from_file_location("c6_resolve", root / "scripts/release/c6_resolve.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["c6_resolve"] = module  # its dataclasses look their module up
        spec.loader.exec_module(module)
    return sys.modules["c6_resolve"]


def resolve(rev: str, out: Path, root: Path) -> list[rm.Row]:
    """The resolver's manifest and patches for `rev`, written to `out`; its rows."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = resolver(root).main(["--root", str(root), "--tree", rev, "--manifest", str(out)])
    if code != 0:
        raise rm.Abort(f"the obligations do not all resolve at {rev}:\n{said.getvalue()}")
    return rm.parse_manifest((out / "manifest.tsv").read_text(encoding="utf-8"))[1]


def differences(batch: Path, resolved: Path, trial: bool) -> list[str]:
    """Why the batch's manifest and patches are not the resolver's; a trial may leave rows out."""
    (sha, mine), (frozen, theirs) = (rm.parse_manifest((d / "manifest.tsv").read_text(encoding="utf-8"))
                                     for d in (batch, resolved))
    out = [] if sha == frozen else [f"head_sha {sha} is not the resolved commit {frozen}"]
    have, want = ({r.id: r for r in rows} for rows in (mine, theirs))
    if not trial and len(have) != len(want):
        out.append(f"the batch has {len(have)} rows, the resolver has {len(want)}")
    for i in sorted(have.keys() | want.keys()):
        if i not in have:
            out += [] if trial else [f"{i}: missing from the batch"]
        elif i not in want:
            out.append(f"{i}: not an obligation row")
        elif have[i] != want[i] or (batch / have[i].patch).read_bytes() != (resolved / want[i].patch).read_bytes():
            out.append(f"{i}: its row or patch differs from the resolver's")
    return out


def wanted(rows: list[rm.Row], rev: str, root: Path) -> dict[str, Want]:
    """Each row's killer and declared line, from the killer-gap table at `rev`."""
    c6 = resolver(root)
    sites = {}
    for gap in c6._rows(c6.Tree(rev, root).read(c6.GAP_TABLE)):
        if m := c6._SITE.match(gap["declared_assertion"]):
            sites[f"{c6.PATCH_DIR[gap['path']].upper()}_{int(gap['rank']):02d}"] = f"{m.group(1)}:{m.group(2)}"
    if unnamed := [r.id for r in rows if r.id not in sites]:
        raise rm.Abort(f"rows with no declared line in the gap table: {', '.join(unnamed)}")
    return {r.id: Want(r.args[-1], sites[r.id]) for r in rows}


def red_refusal(row: str, want: Want, log: Path) -> str | None:
    """Why a RED does not count (G7): the log must show the killer's own thread panicking at the declared line."""
    if not log.is_file():
        return f"{row}: RED, but its log is missing"
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if m := rm.PANIC_RE.match(line.strip()):
            # The thread is named by the test's whole path. A row may give the bare name; the resolver proved it unique.
            thread = m.group(1) if "::" in want.test else m.group(1).rsplit("::", 1)[-1]
            if thread == want.test and f"{m.group(2)}:{m.group(3)}" == want.site:
                return None
    return f"{row}: RED, but not at {want.site} on the thread of {want.test}"


def problems(want: dict[str, Want], results: Path, batch_sha: str, run_id: str) -> list[str]:
    """Everything that keeps these results from being a pass; empty when they are one."""
    out: list[str] = []
    finished: dict[str, list[Path]] = {}  # row id -> the finished jobs that judged it
    folders = sorted(results.iterdir()) if results.is_dir() else []
    # A run's only artifact is unpacked into `results` itself, without a folder named after it.
    # Nothing else may lie there: one directory, for the logs, and the two result files.
    loose = {f.name for f in folders if not f.is_dir()}
    lone = loose == {"mutants-linux.json", "mutants-linux.tsv"} and [f.name for f in folders if f.is_dir()] == ["logs"]
    for job in [results] if lone else folders:
        if not lone and not RESULT_RE.match(job.name):
            out.append(f"{job.name}: not a gate result")
            continue
        final = job / "mutants-linux.json"
        if not final.is_file():
            continue  # the job ended without a verdict: its rows need a finished result elsewhere
        try:
            doc = json.loads(final.read_text(encoding="utf-8"))
            if doc["batch_sha"] != batch_sha:
                out.append(f"{job.name}: from commit {doc['batch_sha']}, not {batch_sha}")
            if doc["run_id"] != run_id:
                out.append(f"{job.name}: from run {doc['run_id']}, not {run_id}")
            for row in doc["results"]:
                finished.setdefault(row["id"], []).append(job)
                if row["result"] != "RED":
                    out.append(f"{row['id']}: {row['result']} ({row['detail']}) in {job.name}")
        except (OSError, ValueError, KeyError, TypeError) as error:
            out.append(f"{job.name}: unreadable ({error!r})")
    out += [f"{i}: not an obligation row" for i in sorted(finished.keys() - want.keys())]
    for i in sorted(want):
        jobs = finished.get(i, [])
        if not jobs:
            out.append(f"{i}: no finished result")
        elif len(jobs) > 1:
            out.append(f"{i}: judged {len(jobs)} times ({', '.join(j.name for j in jobs)})")
        elif not any(line.startswith(f"{i}: ") for line in out) and (why := red_refusal(i, want[i], jobs[0] / "logs" / f"{i}.log")):
            out.append(why)
    return out


def host_ended(exits: Path, jobs: int) -> dict[str, str]:
    """A build-host run in GitHub's words, from its exits.txt: one attempt, and a success only when
    each planned job has exactly one record and it is exit 0."""
    said = exits.read_text(encoding="utf-8").splitlines() if exits.is_file() else []
    planned = [f"job {k} exit 0" for k in range(jobs)]
    return {"ROWS_RESULT": "success" if sorted(said) == sorted(planned) else "failure", "GITHUB_RUN_ATTEMPT": "1"}


def judge(want: dict[str, Want], results: Path, batch_sha: str, env: dict) -> int:
    """Print the verdict: 0 for a complete gate, READ_LOGS for a complete one that needs a reader, else 1.

    A re-run of any failed job re-runs this one, which depends on it, and every re-run counts the
    attempt up. So attempt 1 alone proves nothing ran before; artifact names do not, since a job
    that died may have left none.
    https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs
    https://docs.github.com/en/actions/reference/workflows-and-actions/variables (GITHUB_RUN_ATTEMPT)"""
    out = problems(want, results, batch_sha, env.get("GITHUB_RUN_ID", ""))
    attempt = env.get("GITHUB_RUN_ATTEMPT", "")
    if not re.fullmatch("[1-9][0-9]*", attempt):
        out.append(f"GITHUB_RUN_ATTEMPT {attempt!r} is not an attempt number")
    if not want:
        out.append("no expected rows")
    if env.get("ROWS_RESULT") != "success":
        out.append(f"the matrix ended {env.get('ROWS_RESULT') or 'with no result'}, not success")
    for line in out:
        print(f"::error::{line}")
    if out:
        print(f"GATE FAIL: {len(out)} problem(s) over {len(want)} rows at {batch_sha}")
        return 1
    kind = "TRIAL" if is_trial(env.get("GITHUB_REF", "")) else "GATE"
    if attempt != "1":
        print(f"::error::{kind} COMPLETE, BUT this is attempt {attempt} of the run; read the log of every earlier "
              f"attempt and record each row's verdict, thread and panic line ({len(want)} rows RED at {batch_sha})")
    if kind == "TRIAL":
        print(f"::error::TRIAL COMPLETE: {len(want)} rows RED at {batch_sha}; a trial is never a gate result")
        return 1
    if attempt != "1":
        return READ_LOGS
    print(f"GATE PASS: {len(want)} rows, each RED once at its declared line, at {batch_sha}")
    return 0


def on_the_line(rev: str) -> bool:
    """Whether `rev` is a commit of the release line. A workflow checkout is two commits deep, so it
    fetches the line's whole history first; a local clone is never deepened (see fetch_release_line)."""
    shallow = os.environ.get("GITHUB_ACTIONS") == "true" and rm.git("rev-parse", "--is-shallow-repository") == "true"
    rm.git("fetch", "--quiet", *(["--unshallow"] if shallow else []), "origin", rm.RELEASE_LINE)
    done = subprocess.run(["git", "merge-base", "--is-ancestor", rev, "FETCH_HEAD"], capture_output=True, text=True)
    if done.returncode not in (0, 1):
        raise rm.Abort(f"git merge-base failed: {done.stderr.strip()}")
    return done.returncode == 0


def checked_rows(ref: str, root: Path) -> list[rm.Row]:
    """The batch's rows, once its manifest is the resolver's at a parent on the release line.

    rm.plan comes first: the resolver is the tree's own, so a batch commit that changes anything
    but the manifest and the harness is refused before that code is loaded."""
    if not is_gate(ref):
        raise rm.Abort(f"ref {ref!r} is not throwaway/mutants-gate-<digits>")
    rows = rm.plan()
    if not on_the_line("HEAD^"):
        raise rm.Abort(f"the batch's parent is not a commit on {rm.RELEASE_LINE}")
    with tempfile.TemporaryDirectory() as scratch:
        resolve("HEAD^", Path(scratch), root)
        if why := differences(Path(rm.MUTANTS_DIR), Path(scratch), is_trial(ref)):
            raise rm.Abort("the manifest is not the resolver's:\n" + "\n".join(why))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["plan", "run", "judge"])
    ap.add_argument("--shard", type=int, help="run: the job's number from plan")
    ap.add_argument("--out", type=Path, default=Path("mutants-out"), help="run: where the results go")
    ap.add_argument("--results", type=Path, default=Path("results"), help="judge: the downloaded results")
    ap.add_argument("--exits", type=Path, help="judge: a build-host run's exits.txt, which stands in for GitHub's job result")
    a = ap.parse_args()
    ref, root = os.environ.get("GITHUB_REF", ""), Path.cwd()
    try:
        if a.mode == "run":
            if a.shard is None:
                ap.error("run needs --shard")
            return rm.run("linux", a.out, lambda rows: deal(by_build(rows))[a.shard], killer_only)
        if a.mode == "judge":
            rows = checked_rows(ref, root)
            env = {**os.environ, **(host_ended(a.exits, len(deal(rows))) if a.exits else {})}
            return judge(wanted(rows, "HEAD^", root), a.results, rm.git("rev-parse", "HEAD"), env)
        rows = checked_rows(ref, root)
        shards = f"shards={json.dumps(list(range(len(deal(rows)))))}"
        print(f"{len(rows)} rows\n{shards}")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                f.write(shards + "\n")
        return 0
    except rm.Abort as exc:
        print(f"::error::gate batch refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
