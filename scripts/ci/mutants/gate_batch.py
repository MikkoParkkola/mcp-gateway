#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A release gate's mutation rows, judged side by side in one run of mutants.yml and passed as one.

A push to `throwaway/mutants-gate-<digits>` is one batch commit (run_mutants.py's own format)
whose manifest is the obligation resolver's at the frozen parent, every row of it:
  plan   refuses a manifest that is not exactly the resolver's, and deals the rows into jobs;
  run    judges one job's rows with run_mutants.py, unchanged;
  judge  the one verdict. Exit 0 only when every row the resolver lists has exactly one finished
         result over all jobs and attempts, from this commit and this run, RED, with the
         killer's own thread panicking at the row's declared file:line. A verdict other than RED
         in any attempt stays a refusal, whatever a later attempt says.
Re-running failed jobs is for a job that ended without a verdict (cancelled, timed out, runner
lost). `throwaway/mutants-gate-trial-<digits>` takes a part of the rows and never exits 0.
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
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import run_mutants as rm

GATE_RE = re.compile(r"^refs/heads/throwaway/mutants-gate-(trial-)?[0-9]+$")
RESULT_RE = re.compile(r"^gate-s([0-9]+)-a([0-9]+)$")
# Rows per job: about 28 min each on a hosted runner (2026-11-26), under the 360-minute job limit.
SHARD_ROWS = 6
# judge's exit when every row is RED but an attempt vanished with its runner: not a pass until its log is read.
LOST_ATTEMPT = 3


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
    """The rows cut round robin into as few jobs of at most SHARD_ROWS as hold them."""
    jobs = -(-len(rows) // SHARD_ROWS)
    return [rows[k::jobs] for k in range(jobs)]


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
        m = rm.PANIC_RE.match(line.strip())
        if m and want.test in m.group(1) and f"{m.group(2)}:{m.group(3)}" == want.site:
            return None
    return f"{row}: RED, but not at {want.site} on the thread of {want.test}"


def problems(want: dict[str, Want], results: Path, batch_sha: str, run_id: str) -> list[str]:
    """Everything that keeps these results from being a pass; empty when they are one."""
    out: list[str] = []
    finished: dict[str, list[Path]] = {}  # row id -> the finished jobs that judged it
    for job in sorted(results.iterdir()) if results.is_dir() else []:
        if not RESULT_RE.match(job.name):
            out.append(f"{job.name}: not a gate result")
            continue
        try:
            final, rows = job / "mutants-linux.json", []
            if (job / "judged.jsonl").is_file():
                rows = [json.loads(line) for line in (job / "judged.jsonl").read_text(encoding="utf-8").splitlines()]
            if final.is_file():
                doc = json.loads(final.read_text(encoding="utf-8"))
                if doc["batch_sha"] != batch_sha:
                    out.append(f"{job.name}: from commit {doc['batch_sha']}, not {batch_sha}")
                if doc["run_id"] != run_id:
                    out.append(f"{job.name}: from run {doc['run_id']}, not {run_id}")
                for row in doc["results"]:
                    finished.setdefault(row["id"], []).append(job)
                rows += doc["results"]
            # Both files are read, so neither can hide what the other holds; a dict keeps each refusal once.
            out += dict.fromkeys(f"{r['id']}: {r['result']} ({r['detail']}) in {job.name}"
                                 for r in rows if r["result"] != "RED")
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


def lost_attempts(results: Path) -> list[str]:
    """Each earlier attempt of a job that left nothing behind: only its log can say what it saw."""
    seen = {tuple(map(int, m.groups())) for d in results.iterdir() if (m := RESULT_RE.match(d.name))}
    return [f"attempt {n} of job {s} was lost; read its log and record what it showed"
            for s in sorted({s for s, _ in seen})
            for n in range(1, max(a for k, a in seen if k == s)) if (s, n) not in seen]


def judge(want: dict[str, Want], results: Path, batch_sha: str, env: dict) -> int:
    """Print the verdict: 0 for a complete gate, LOST_ATTEMPT for a complete one that needs a reader, else 1."""
    out = problems(want, results, batch_sha, env.get("GITHUB_RUN_ID", ""))
    if not want:
        out.append("no expected rows")
    if env.get("ROWS_RESULT") != "success":
        out.append(f"the matrix ended {env.get('ROWS_RESULT') or 'with no result'}, not success")
    if env.get("PLAN_ATTEMPT") != "1":
        out.append("the whole run was started again: a complete re-run is a new push")
    lost = lost_attempts(results) if results.is_dir() else []
    for line in out:
        print(f"::error::{line}")
    if out:
        print(f"GATE FAIL: {len(out)} problem(s) over {len(want)} rows at {batch_sha}")
        return 1
    if is_trial(env.get("GITHUB_REF", "")):
        print(f"::error::TRIAL COMPLETE: {len(want)} rows RED at {batch_sha}; a trial is never a gate result")
        return 1
    for line in lost:
        print(f"::error::GATE COMPLETE, BUT {line} ({len(want)} rows RED at {batch_sha})")
    if lost:
        return LOST_ATTEMPT
    print(f"GATE PASS: {len(want)} rows, each RED once at its declared line, at {batch_sha}")
    return 0


def checked_rows(ref: str, root: Path) -> list[rm.Row]:
    """The batch's rows, once its manifest is the resolver's at the frozen parent."""
    if not is_gate(ref):
        raise rm.Abort(f"ref {ref!r} is not throwaway/mutants-gate-<digits>")
    with tempfile.TemporaryDirectory() as scratch:
        resolve("HEAD^", Path(scratch), root)
        if why := differences(Path(rm.MUTANTS_DIR), Path(scratch), is_trial(ref)):
            raise rm.Abort("the manifest is not the resolver's:\n" + "\n".join(why))
    return rm.parse_manifest(Path(rm.MUTANTS_DIR, "manifest.tsv").read_text(encoding="utf-8"))[1]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["plan", "run", "judge"])
    ap.add_argument("--shard", type=int, help="run: the job's number from plan")
    ap.add_argument("--out", type=Path, default=Path("mutants-out"), help="run: where the results go")
    ap.add_argument("--results", type=Path, default=Path("results"), help="judge: the downloaded results")
    a = ap.parse_args()
    ref, root = os.environ.get("GITHUB_REF", ""), Path.cwd()
    try:
        if a.mode == "run":
            if a.shard is None:
                ap.error("run needs --shard")
            return rm.run("linux", a.out, lambda rows: deal(rows)[a.shard])
        if a.mode == "judge":
            return judge(wanted(checked_rows(ref, root), "HEAD^", root), a.results, rm.git("rev-parse", "HEAD"),
                         dict(os.environ))
        rm.plan()
        rows = checked_rows(ref, root)
        lines = [f"shards={json.dumps(list(range(len(deal(rows)))))}",
                 f"attempt={os.environ.get('GITHUB_RUN_ATTEMPT', '')}"]
        print(f"{len(rows)} rows\n" + "\n".join(lines))
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        return 0
    except rm.Abort as exc:
        print(f"::error::gate batch refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
