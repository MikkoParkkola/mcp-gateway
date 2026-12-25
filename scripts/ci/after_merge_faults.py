#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""What made a full run red: the code, or something else (read by after_merge.py; no command of its own).

A change is undone only for a failure of kind `test`: a job whose own `run:` step failed, in two attempts, with no
sign of a machine or network fault in its log. Everything doubtful gets another kind, and then nothing is undone:

    infra      the job lost its machine, or a set-up step or the network failed
    outside    the job reads something that changes without a commit (the advisory list)
    unclear    a time limit, or a job that failed for the first time on the second attempt

A job that `needs` a job that failed is a consequence, and is left out when another job explains it.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

RED = ("failure", "timed_out", "startup_failure")
# Jobs, by id, whose answer can change while the code does not.
OUTSIDE = {"audit"}
# A step without a name is shown as `Run <action>`; these are the runner's own.
SET_UP = re.compile(r"^(Set up job|Complete job|Initialize containers|Stop containers|Post |Pre |Run \./|Run [\w.-]+/[\w./-]+@)")
# What a machine or network fault leaves in a log. Each is the wording of the tool that gave up, not a word a test of
# this project would print about its own sockets.
NOT_THE_CODE = re.compile("|".join((
    r"No space left on device \(os error 28\)", r"Could not resolve host", r"Temporary failure (?:in name resolution|resolving)",
    r"The runner has received a shutdown signal", r"runner lost communication with the server",
    r"spurious network error", r"failed to download from `", r"failed to get successful HTTP response",
    r"error: could not download file", r"E: Failed to fetch", r"E: Unable to (?:fetch|locate)", r"toomanyrequests",
    r"requested URL returned error: (?:429|5\d\d)", r"Unable to download artifact",
    r"npm (?:ERR!|error) (?:network|code E(?:CONN|TIMEDOUT|AI_AGAIN))",
    r"\(signal: 9, SIGKILL", r"rustc.*SIGBUS", r"SSL_ERROR_SYSCALL",
)))
TAIL = 60_000  # characters of a log that are read, from its end


@dataclass(frozen=True)
class Fault:
    kind: str
    text: str


def job_id(name: str, jobs: dict) -> str:
    """The ci.yml id behind a name on the run page. A called workflow's jobs show as `id / name`. Two jobs may share a
    name but for its matrix value, so a listed matrix is written out and only an unknown value matches anything."""
    for key, job in jobs.items():
        matrix = job.get("strategy", {}).get("matrix", {})

        def part(text: str, matrix: dict = matrix) -> str:
            if not text.startswith("${{"):
                return re.escape(text)
            values = matrix.get(text[3:-2].strip().removeprefix("matrix.")) if isinstance(matrix, dict) else None
            return f"(?:{'|'.join(re.escape(str(v)) for v in values)})" if isinstance(values, list) else ".+"
        pattern = "".join(part(p) for p in re.split(r"(\$\{\{.*?\}\})", str(job.get("name", key))))
        if re.fullmatch(pattern + (r" / .+" if "uses" in job else ""), name):
            return key
    return ""


def needs(job: dict) -> list[str]:
    n = job.get("needs") or []
    return [n] if isinstance(n, str) else list(n)


def is_set_up(step: str, job: dict) -> bool:
    """A step that only prepares the machine: the runner's own, or one that uses an action."""
    named = {str(s["name"]) for s in job.get("steps", []) if "uses" in s and "name" in s}
    return bool(SET_UP.match(step)) or step in named


def kind_of(row: dict, key: str, job: dict, twice: bool, log: Callable[[int], str]) -> tuple[str, str]:
    """The kind of one failed job, and why."""
    if row["conclusion"] == "timed_out":
        return "unclear", "ran into its time limit"
    step = next((s["name"] for s in row.get("steps") or [] if s.get("conclusion") in ("failure", "timed_out")), "")
    if not step:
        return "infra", "lost its machine: no step failed"
    if is_set_up(step, job):
        return "infra", f"failed in the set-up step `{step}`"
    if key in OUTSIDE:
        return "outside", f"`{step}` reads a list that changes without a commit"
    if not twice:
        return "unclear", f"`{step}` failed for the first time on the second attempt"
    if m := NOT_THE_CODE.search(log(row["id"])[-TAIL:]):
        return "infra", f"`{step}` failed, and its log says `{m[0][:80]}`"
    return "test", f"`{step}` failed twice"


def fault_of(rows: list[dict], workflow: str, log: Callable[[int], str]) -> Fault:
    """`rows` are the jobs of every attempt of the run, `workflow` the text of its file."""
    import yaml  # only `decide` gets here; a release and an undo need no package installed

    jobs = yaml.safe_load(workflow)["jobs"]
    last = max((r["run_attempt"] for r in rows), default=0)
    red = [r for r in rows if r["run_attempt"] == last and r["conclusion"] in RED]
    before = {r["name"] for r in rows if r["run_attempt"] < last and r["conclusion"] in RED}
    ids = {r["name"]: job_id(r["name"], jobs) for r in red}
    failed = set(ids.values())
    own = [r for r in red if not failed & set(needs(jobs.get(ids[r["name"]], {})))]
    found = []
    for r in own or red:
        key = ids[r["name"]]
        try:
            found.append((r["name"], *kind_of(r, key, jobs.get(key, {}), r["name"] in before, log)))
        except Exception as error:  # noqa: BLE001 - a log that cannot be read is no proof against the change
            found.append((r["name"], "unclear", f"its log could not be read ({type(error).__name__})"))
    for kind in ("test", "unclear", "outside", "infra"):
        if mine := [f for f in found if f[1] == kind]:
            return Fault(kind, "\n".join(f"- {name}: {why}" for name, _, why in mine))
    return Fault("unclear", "No failed job was found in the run.")
