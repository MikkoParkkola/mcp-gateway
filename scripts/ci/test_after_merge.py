#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for after_merge.py, after_merge_faults.py, after-merge.yml and release.yml's gate on the full run.

The undo rows run git for real, against a repository in a temporary folder. Nothing here reaches GitHub.
Run: python3 scripts/ci/test_after_merge.py
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import after_merge as am  # noqa: E402
from after_merge import Commit, Run, Seen  # noqa: E402
from after_merge_faults import Fault, fault_of, job_id  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FLOWS = ROOT / ".github/workflows"
LINE = "docs/ranking-1-release-line"
CODE = Fault("test", "- Linux shard int-a: `Run the shard` failed twice")


def sha(n: int) -> str:
    return f"{n:040x}"


def line(*messages: str) -> list[Commit]:
    """Commits 1, 2, 3 .. in merge order, returned newest first as git log gives them."""
    return [Commit(sha(n), m) for n, m in enumerate(messages, 1)][::-1]


def run(n: int, conclusion: str, attempt: int = 1, status: str = "completed", number: int = 0) -> Run:
    return Run(number or 100 + n, sha(n), status, conclusion, attempt)


class Decide(unittest.TestCase):
    commits = line("a (#1)", "b (#2)", "c (#3)", "d (#4)", "e (#5)")

    def go(self, *runs: Run, commits: list[Commit] | None = None, seen: Seen | None = None, full=lambda r: True,
           fault: Fault = CODE, branch: str = LINE) -> list[dict]:
        self.asked = []
        return am.decide(branch, commits or self.commits, list(runs), seen or Seen(), full,
                         lambda r: self.asked.append(r.id) or (fault[r.id] if isinstance(fault, dict) else fault))

    def kinds(self, *runs: Run, **kw) -> list[str]:
        return [a["do"] for a in self.go(*runs, **kw)]

    def test_green_or_nothing_yet(self) -> None:
        self.assertEqual(self.go(), [])
        self.assertEqual(self.go(run(1, "success"), run(2, "success")), [])
        self.assertEqual(self.go(run(1, "success"), run(2, "", status="in_progress")), [])

    def test_red_once_is_run_again_and_not_judged(self) -> None:
        self.assertEqual(self.go(run(1, "success"), run(2, "failure")), [{"do": "rerun", "run": 102}])
        self.assertEqual(self.asked, [])

    def test_green_on_the_rerun_was_a_flaky_job(self) -> None:
        self.assertEqual(self.go(run(1, "success"), run(2, "success", 2)), [])

    def test_one_change_is_undone(self) -> None:
        got = self.go(run(1, "success"), run(2, "failure", 2))
        self.assertEqual([(a["do"], a["changes"], a["green"], a["red"]) for a in got],
                         [("undo", [{"sha": sha(2), "pull": 2}], sha(1), sha(2))])

    def test_a_batch_is_undone_newest_first(self) -> None:
        got = self.go(run(1, "success"), run(2, "cancelled"), run(4, "failure", 2))
        self.assertEqual([c["pull"] for c in got[0]["changes"]], [4, 3, 2])

    def test_changes_after_the_red_run_are_left_alone(self) -> None:
        got = self.go(run(1, "success"), run(3, "failure", 2), run(5, "", status="queued"))
        self.assertEqual([c["pull"] for c in got[0]["changes"]], [3, 2])

    def test_the_branch_was_red_before(self) -> None:
        # Only the oldest red run since the last green one is acted on; the next one's change is never blamed.
        for later in (run(3, "failure", 2), run(3, "failure")):
            got = self.go(run(1, "success"), run(2, "failure", 2), later)
            self.assertEqual([c["pull"] for a in got for c in a["changes"]], [2])
        # No green run is known at all.
        got = self.go(run(2, "failure", 2))
        self.assertEqual((got[0]["do"], "red already" in got[0]["body"]), ("tell", True))

    def test_with_no_green_run_only_the_newest_one_counts(self) -> None:
        # The first day: old red runs are neither rerun nor told about one by one.
        self.assertEqual(self.go(run(1, "failure"), run(2, "failure", 2), run(4, "failure"), run(5, "cancelled")),
                         [{"do": "rerun", "run": 104}])
        self.assertEqual(self.go(run(1, "failure"), run(2, "success"), full=lambda r: False), [])
        self.assertEqual(self.go(run(1, "failure"), run(2, "", status="queued")), [])
        # One issue for the branch, not one for every push.
        keys = {self.go(run(n, "failure", 2))[0]["key"] for n in (2, 3)}
        self.assertEqual(keys, {f"{LINE}@no-green-run"})

    def test_a_green_run_that_skipped_most_jobs_is_no_proof(self) -> None:
        got = self.go(run(1, "success"), run(2, "success"), run(3, "failure", 2), full=lambda r: r.id == 101)
        self.assertEqual([c["pull"] for c in got[0]["changes"]], [3, 2])
        self.assertEqual(self.kinds(run(1, "success"), run(2, "failure", 2), full=lambda r: False), ["tell"])

    def test_an_older_run_that_is_not_done_is_waited_for(self) -> None:
        self.assertEqual(self.go(run(1, "success"), run(2, "", 2, "in_progress"), run(3, "failure", 2)), [])

    def test_not_the_code(self) -> None:
        for kind in ("infra", "outside", "unclear"):
            got = self.go(run(1, "success"), run(2, "failure", 2), fault=Fault(kind, "why"))
            self.assertEqual([a["do"] for a in got], ["tell"], kind)
        # The next red run is then the first that says something, and its batch starts at the same green one.
        got = self.go(run(1, "success"), run(2, "failure", 2), run(3, "failure", 2),
                      fault={102: Fault("infra", "x"), 103: CODE})
        self.assertEqual([a["do"] for a in got], ["tell", "undo"])
        self.assertEqual([c["pull"] for c in got[1]["changes"]], [3, 2])

    def test_a_run_that_could_not_start(self) -> None:
        self.assertEqual(self.kinds(run(1, "success"), run(2, "startup_failure")), ["tell"])

    def test_a_revert_is_never_undone(self) -> None:
        for message in (f"Undo #2: the full run was red (#9)\n\nThis reverts commit {sha(1)}.", 'Revert "a" (#9)',
                        f"chore: back out a (#9)\n\nThis reverts commit {sha(1)}."):
            commits = line("a (#1)", "b (#2)", message)
            self.assertEqual(self.kinds(run(2, "success"), run(3, "failure", 2), commits=commits), ["tell"], message)
        # Also when it only sits in the same batch as another change.
        commits = line("a (#1)", 'Revert "z" (#2)', "c (#3)")
        self.assertEqual(self.kinds(run(1, "success"), run(3, "failure", 2), commits=commits), ["tell"])

    def test_an_undo_squashed_with_its_title_alone_is_still_a_revert(self) -> None:
        for n in (1, 2):
            title, _ = am.undo_text({"changes": [{"sha": sha(2), "pull": 2}] * n, "branch": LINE, "run": 1, "red": "", "green": "", "why": ""})
            self.assertTrue(Commit("x", f"{title} (#9)").is_revert, title)
        no_pull, _ = am.undo_text({"changes": [{"sha": sha(2), "pull": None}], "branch": LINE, "run": 1, "red": "", "green": "", "why": ""})
        self.assertTrue(Commit("x", no_pull).is_revert, no_pull)
        self.assertFalse(Commit("x", "Undo the menu's scroll on close (#9)").is_revert)
        # Where it landed is known from the pull request, so a branch still red after it is still told about.
        commits = line("a (#1)", "b (#2)", "Undo #2: the full run was red (#9)")
        seen = self.undone("merged")
        next(iter(seen.undos.values()))["landed"] = sha(3)
        self.assertEqual(self.kinds(run(1, "success"), run(2, "failure", 2), run(3, "failure", 2), commits=commits, seen=seen), ["tell"])

    def test_a_merge_commit_and_a_large_batch_are_a_persons(self) -> None:
        merge = [Commit(sha(2), "Merge the release line", 2), Commit(sha(1), "a (#1)")]
        self.assertEqual(self.kinds(run(1, "success"), run(2, "failure", 2), commits=merge), ["tell"])
        many = line(*(f"x (#{n})" for n in range(1, am.MAX_BATCH + 3)))
        last = am.MAX_BATCH + 1
        self.assertEqual(self.kinds(run(1, "success"), run(last, "failure", 2), commits=many), ["undo"])
        self.assertEqual(self.kinds(run(1, "success"), run(last + 1, "failure", 2), commits=many), ["tell"])

    def undone(self, state: str, hours: float = 0.0, of: int = 2) -> Seen:
        return Seen({am.undo_name(LINE, sha(of)): {"state": state, "hours": hours, "base": LINE, "url": "u"}})

    def test_nothing_is_undone_twice(self) -> None:
        for state in ("open", "closed", "merged"):
            self.assertEqual(self.go(run(1, "success"), run(2, "failure", 2), seen=self.undone(state)), [], state)

    def test_one_undo_at_a_time(self) -> None:
        self.assertEqual(self.go(run(1, "success"), run(3, "failure", 2), seen=self.undone("open")), [])

    def test_an_undo_that_waits_too_long_is_told_once(self) -> None:
        runs = (run(1, "success"), run(2, "failure", 2))
        got = self.go(*runs, seen=self.undone("open", am.STUCK_HOURS))
        self.assertEqual([a["key"] for a in got], [f"{LINE}@{sha(2)[:12]}-stuck"])
        # A person was told already when the pull request was opened.
        told = self.undone("open", 99)
        told.issues.add(f"{LINE}@{sha(2)[:12]}")
        self.assertEqual(self.go(*runs, seen=told), [])

    def test_still_red_after_the_undo_is_rerun_once_and_then_told(self) -> None:
        commits = line("a (#1)", "b (#2)", f"Undo #2: the full run was red (#9)\n\nThis reverts commit {sha(2)}.")
        base = (run(1, "success"), run(2, "failure", 2))
        for seen in (self.undone("merged"), Seen()):  # by this workflow, or by a person
            for last, want in ((run(3, "", status="in_progress"), []), (run(3, "failure"), ["rerun"]), (run(3, "failure", 2), ["tell"])):
                self.assertEqual(self.kinds(*base, last, commits=commits, seen=seen), want, (seen, last))
        self.assertEqual(self.kinds(*base, run(3, "success"), commits=commits, seen=self.undone("merged")), [])

    def test_a_run_outside_the_branch_is_ignored(self) -> None:
        self.assertEqual(self.go(run(1, "success"), run(99, "failure", 2)), [])

    def test_the_plan_repeats_nothing(self) -> None:
        undo = self.go(run(1, "success"), run(2, "failure", 2))
        told = am.tell("k", "t", "b")
        plan = am.plan_of([*undo, *undo, told, told, {"do": "rerun", "run": 1}, {"do": "rerun", "run": 1}], Seen())
        self.assertEqual({k: len(v) for k, v in plan.items()}, {"rerun": 1, "undo": 1, "tell": 1})
        # An issue with the key means a person has it: no second issue, and no second try at the undo.
        plan = am.plan_of([*undo, told], Seen(issues={"k", undo[0]["key"]}))
        self.assertEqual(plan, {"rerun": [], "undo": [], "tell": []})


class Faults(unittest.TestCase):
    """What a failed job says, with ci.yml's own jobs."""

    text = (FLOWS / "ci.yml").read_text(encoding="utf-8")

    def job(self, name: str, step: str = "Run the shard", attempt: int = 2, conclusion: str = "failure") -> dict:
        steps = [{"name": "Set up job", "conclusion": "success"}] + ([{"name": step, "conclusion": "failure"}] if step else [])
        return {"id": 1, "name": name, "run_attempt": attempt, "conclusion": conclusion, "steps": steps}

    def kind(self, *rows: dict, log: str = "test result: FAILED") -> str:
        return fault_of(list(rows), self.text, lambda _: log).kind

    def twice(self, name: str, step: str = "Run the shard", **kw) -> list[dict]:
        return [self.job(name, step, 1, **kw), self.job(name, step, 2, **kw)]

    def test_a_step_that_failed_twice_is_the_code(self) -> None:
        self.assertEqual(self.kind(*self.twice("Linux shard int-a")), "test")
        # A fold of it says nothing more, and does not hide it.
        self.assertEqual(self.kind(*self.twice("Linux shard int-a"), *self.twice("Tests", "Every Linux shard succeeded"),
                                   *self.twice("Merge gate", "The run that decides is green")), "test")

    def test_a_job_that_waits_for_a_failed_one_is_not_a_failure_of_its_own(self) -> None:
        lost = self.twice("Linux shard int-a", "")
        self.assertEqual(self.kind(*lost, *self.twice("Tests", "Every Linux shard succeeded"),
                                   *self.twice("Merge gate", "The run that decides is green")), "infra")

    def test_machine_and_network(self) -> None:
        self.assertEqual(self.kind(*self.twice("Format", "")), "infra")
        for step in ("Set up job", "Run actions/checkout@3d3c42e", "Run ./.github/actions/add-swap", "Post Run actions/checkout@3d3c42e"):
            self.assertEqual(self.kind(*self.twice("Format", step)), "infra", step)
        for log in ("curl: (6) Could not resolve host: github.com", "error: failed to download from `https://index.crates.io/x`",
                    "x: No space left on device (os error 28)", "The runner has received a shutdown signal."):
            self.assertEqual(self.kind(*self.twice("Format"), log=log), "infra", log)

    def test_words_a_test_of_the_gateway_prints_are_no_network_fault(self) -> None:
        for log in ("assertion failed: 503 Service Unavailable", "connection refused", "left: 429 Too Many Requests"):
            self.assertEqual(self.kind(*self.twice("Linux shard int-a"), log=log), "test", log)

    def test_the_advisory_list_changes_by_itself(self) -> None:
        self.assertEqual(self.kind(*self.twice("Dependency audit", "Audit")), "outside")

    def test_doubt(self) -> None:
        self.assertEqual(self.kind(*self.twice("Format", conclusion="timed_out")), "unclear")
        self.assertEqual(self.kind(self.job("Format")), "unclear", "red for the first time on the second attempt")
        self.assertEqual(self.kind(self.job("Format", attempt=1), self.job("Kani")), "unclear")
        self.assertEqual(fault_of([], self.text, str).kind, "unclear")

        def unreadable(_: int) -> str:
            raise subprocess.CalledProcessError(1, "gh")
        self.assertEqual(fault_of(self.twice("Format"), self.text, unreadable).kind, "unclear")

    def test_names_on_the_page_lead_back_to_the_job(self) -> None:
        jobs = yaml.safe_load(self.text)["jobs"]
        for name, key in {"Linux shard lib-a": "test-shards-lib", "Linux shard int-a": "test-shards", "Tests": "test",
                          "Linux lib test binary": "linux-lib-union", "Linux lib test binary (part 3)": "linux-lib-build",
                          "task-sdk-recovery / Task SDK recovery": "task-sdk-recovery", "Dependency audit": "audit",
                          "Merge gate": "merge-gate", "No such job": ""}.items():
            self.assertEqual(job_id(name, jobs), key, name)


class FakeHub(am.Hub):
    """Records what would be sent."""

    def __init__(self, required: str = "Merge gate", refuse: str = "") -> None:
        super().__init__("owner/repo")
        self.sent, self.required, self.refuse = [], required, refuse

    def call(self, path: str, token: str = "", **data: object) -> object:
        if data:
            self.sent.append((path, data))
        if self.refuse and path == self.refuse:
            raise subprocess.CalledProcessError(1, "gh", stderr="refused")
        if path.startswith("rules/"):
            return [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": self.required}]}}]
        return {} if path.startswith("branches/") else {"html_url": f"https://x/{path}", "number": 7}

    def issues(self) -> list[str]:
        return [str(d["body"]) for p, d in self.sent if p == "issues"]


class Undo(unittest.TestCase):
    """A bare origin, a clone, and the real git commands."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.origin, self.work = Path(folder.name, "origin.git"), Path(folder.name, "work")
        self.sh("init", "-q", "--bare", str(self.origin), cwd=folder.name)
        self.sh("init", "-q", "-b", "main", str(self.work), cwd=folder.name)
        for k, v in (("user.name", "t"), ("user.email", "t@example.invalid"), ("remote.origin.url", str(self.origin)),
                     ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")):
            self.sh("config", k, v)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.work)
        self.shas = [self.merge(a="1\n2\n3\n4\n5\n6\n7\n8\n9\n")]

    def sh(self, *args: str, cwd: str | Path | None = None) -> str:
        return subprocess.run(["git", *args], cwd=cwd or self.work, check=True, capture_output=True, text=True).stdout.strip()

    def merge(self, **files: str) -> str:
        for name, text in files.items():
            (self.work / name).write_text(text, encoding="utf-8")
        self.sh("add", "-A")
        self.sh("commit", "-q", "-m", f"change ABCD-{len(files)} (#5)")
        self.sh("push", "-q", "origin", "HEAD:refs/heads/main")
        self.sh("fetch", "-q", "origin")
        return self.sh("rev-parse", "HEAD")

    def plan(self, *changes: str, green: str = "", red: str = "") -> dict:
        return {"key": "main@x", "branch": "main", "name": "undo/main-x", "run": 1, "red": red or changes[0], "green": green or self.shas[0],
                "why": CODE.text, "changes": [{"sha": c, "pull": 5} for c in changes]}

    def act(self, hub: FakeHub, plan: dict, token: str = "") -> list[list[str]]:
        """Run the undo with `gh` replaced; returns the gh commands it would have run."""
        real, asked = subprocess.run, []

        def fake(cmd: list[str], **kw: object) -> object:
            if cmd[0] == "gh":
                asked.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return real(cmd, **kw)
        with mock.patch.object(subprocess, "run", fake), mock.patch("builtins.print"):
            am.undo(hub, plan, token)
        return asked

    def pushed(self) -> str:
        return self.sh("ls-remote", str(self.origin), "refs/heads/undo/main-x")

    def test_one_change_goes_back_to_the_green_tree(self) -> None:
        bad = self.merge(a="broken\n", b="new\n")
        hub = FakeHub()
        asked = self.act(hub, self.plan(bad), "own")
        self.assertTrue(self.pushed())
        self.sh("fetch", "-q", "origin")
        self.assertEqual(self.sh("diff", self.shas[0], "origin/undo/main-x"), "")
        self.assertEqual(self.sh("rev-parse", "origin/main"), bad, "the branch itself is not touched")
        self.assertEqual([c[:3] for c in asked], [["gh", "pr", "merge"]])
        self.assertTrue({"--auto", "--squash"} <= set(asked[0]))
        self.assertNotIn("--admin", asked[0])
        self.assertEqual(hub.issues(), [])
        # What the squash leaves on the branch is read as a revert, so it can never be undone in turn.
        text = asked[0][asked[0].index("--subject") + 1] + "\n\n" + asked[0][asked[0].index("--body") + 1]
        self.assertTrue(Commit("x", text).is_revert)
        self.assertEqual(Commit("x", text).undoes, {bad})

    def test_a_batch_goes_back_and_a_later_change_stays(self) -> None:
        two = [self.merge(a="x\n2\n3\n4\n5\n6\n7\n8\n9\n"), self.merge(a="x\n2\n3\n4\n5\n6\n7\n8\ny\n")]
        self.merge(c="later\n")
        self.act(FakeHub(), self.plan(*two[::-1]), "own")
        self.sh("fetch", "-q", "origin")
        self.assertEqual(self.sh("diff", "--name-only", self.shas[0], "origin/undo/main-x"), "c")

    def test_a_conflict_stops_with_an_issue_and_no_push(self) -> None:
        bad = self.merge(a="broken\n")
        self.merge(a="broken more\n")
        hub = FakeHub()
        self.assertEqual(self.act(hub, self.plan(bad), "own"), [])
        self.assertEqual(self.pushed(), "")
        self.assertIn("does not apply cleanly", hub.issues()[0])
        self.assertIn("<!-- after-merge: main@x -->", hub.issues()[0])

    def test_a_change_that_is_gone_already_stops(self) -> None:
        bad = self.merge(b="new\n")
        self.sh("rm", "-q", "b")
        self.sh("commit", "-q", "-m", "gone")
        self.sh("push", "-q", "origin", "HEAD:refs/heads/main")
        self.sh("fetch", "-q", "origin")
        hub = FakeHub()
        self.act(hub, self.plan(bad), "own")
        self.assertEqual((self.pushed(), len(hub.issues())), ("", 1))

    def test_a_result_that_is_not_the_green_tree_stops(self) -> None:
        first, bad = self.merge(b="1\n"), self.merge(c="1\n")
        hub = FakeHub()
        self.act(hub, self.plan(bad), "own")  # the plan forgot `first`
        self.assertTrue(first)
        self.assertEqual(self.pushed(), "")
        self.assertIn("not the last green state", hub.issues()[0])

    def test_an_undo_branch_that_exists_is_not_overwritten(self) -> None:
        bad = self.merge(b="new\n")
        self.sh("commit", "-q", "--allow-empty", "-m", "someone's own work")
        self.sh("push", "-q", "origin", "HEAD:refs/heads/undo/main-x")
        before, hub = self.pushed(), FakeHub()
        self.act(hub, self.plan(bad), "own")
        self.assertEqual(self.pushed(), before)
        self.assertEqual(len(hub.issues()), 1)

    def test_without_the_token_a_person_is_told_and_nothing_merges(self) -> None:
        hub = FakeHub()
        self.assertEqual(self.act(hub, self.plan(self.merge(b="1\n"))), [])
        self.assertTrue(self.pushed())
        self.assertIn("Approve workflows to run", hub.issues()[0])

    def test_no_merge_by_itself_where_the_gate_is_not_required(self) -> None:
        hub = FakeHub(required="Something else")
        self.assertEqual(self.act(hub, self.plan(self.merge(b="1\n")), "own"), [])
        self.assertIn("does not require `Merge gate`", hub.issues()[0])

    def test_a_refused_pull_request_ends_in_an_issue(self) -> None:
        hub = FakeHub(refuse="pulls")
        self.act(hub, self.plan(self.merge(b="1\n")), "own")
        self.assertIn("refused to open the pull request", hub.issues()[0])

    def test_what_it_writes_passes_the_projects_text_checks(self) -> None:
        plan = self.plan(self.merge(b="1\n"), self.merge(c="1\n"))
        plan["changes"].reverse()
        am.make_undo(plan)
        title, body = am.undo_text(plan)
        checks = ((["scripts/dev/check-commit-message-hygiene.sh", "origin/main..HEAD"], {}),
                  (["scripts/dev/check-pr-body-hygiene.sh"], {"PR_TITLE": title, "PR_BODY": body}))
        for cmd, env in checks:
            got = subprocess.run(["bash", str(ROOT / cmd[0]), *cmd[1:]], env={**os.environ, **env}, capture_output=True, text=True, check=False)
            self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn("ABCD", self.sh("log", "--format=%B", "origin/main..HEAD"), "an old subject is not copied")


class Marks(unittest.TestCase):
    def test_a_fork_cannot_leave_a_mark(self) -> None:
        def pull(repo: str) -> dict:
            return {"head": {"ref": "undo/main-1", "repo": {"full_name": repo}}, "created_at": "2026-12-25T00:00:00Z",
                    "merged_at": None, "state": "open", "html_url": "u", "merge_commit_sha": ""}
        hub = FakeHub()
        for repo, want in (("someone/fork", 0), ("Owner/Repo", 1)):
            with mock.patch.object(hub, "pages", lambda path, r=repo, **_: [pull(r)] if path.startswith("pulls") else []):
                self.assertEqual(len(am.read_seen(hub, am.datetime(2026, 12, 25, 4, tzinfo=am.timezone.utc)).undos), want)

    def test_the_issue_key_is_read_back(self) -> None:
        hub = FakeHub()
        with mock.patch("builtins.print"):
            am.open_issue(hub, am.tell(f"{LINE}@abc", "t", "b"))
        body = hub.issues()[0]
        with mock.patch.object(hub, "pages", lambda path, **_: [{"body": body}] if path.startswith("issues") else []):
            self.assertEqual(am.read_seen(hub, am.datetime.now(am.timezone.utc)).issues, {f"{LINE}@abc"})


class Release(unittest.TestCase):
    def ask(self, ci: list[dict], combos: list[dict], full: bool = True) -> int:
        return len(am.release_problems(sha(1), {"ci.yml": ci, "feature-combos.yml": combos}, lambda _w, _r: full))

    def row(self, conclusion: str = "success", event: str = "push", at: int = 1) -> dict:
        return {"id": 1, "head_sha": sha(at), "event": event, "conclusion": conclusion, "status": "completed"}

    def test_both_green_on_the_commit(self) -> None:
        self.assertEqual(self.ask([self.row("failure"), self.row()], [self.row(event="workflow_dispatch")]), 0)

    def test_anything_less_is_refused(self) -> None:
        good = [self.row()]
        for bad in ([], [self.row("failure")], [self.row("cancelled")], [self.row(at=2)], [self.row(event="pull_request")], [self.row("")]):
            self.assertEqual(self.ask(bad, good), 1, bad)
            self.assertEqual(self.ask(good, bad), 1, bad)
        self.assertEqual(self.ask(good, good, full=False), 2)

    def test_a_short_green_push_is_not_a_full_run(self) -> None:
        hub = FakeHub()
        names = am.FULL["ci.yml"]
        for left_out in ("", *names):
            rows = [{"name": n, "conclusion": "skipped" if n == left_out else "success"} for n in names]
            with mock.patch.object(hub, "jobs", lambda _run, r=rows: r):
                self.assertEqual(am.full_green(hub, "ci.yml", 1), not left_out)

    def test_every_name_it_asks_for_is_a_job_of_ci_yml(self) -> None:
        jobs = yaml.safe_load((FLOWS / "ci.yml").read_text(encoding="utf-8"))["jobs"]
        self.assertTrue(all(job_id(n, jobs) for n in am.FULL["ci.yml"]))

    def test_every_publishing_job_waits_for_it(self) -> None:
        jobs = yaml.safe_load((FLOWS / "release.yml").read_text(encoding="utf-8"))["jobs"]
        self.assertIn('after_merge.py release "$GITHUB_SHA"', jobs["full-run"]["steps"][-1]["run"])
        self.assertFalse({"if", "continue-on-error"} & (set(jobs["full-run"]) | set(jobs["full-run"]["steps"][-1])))
        self.assertIn("full-run", jobs["verify"]["needs"])
        for name in ("build", "release", "publish", "npm-publish", "homebrew-update", "publish-mcp-registry"):
            self.assertIn("verify", jobs[name]["needs"], name)


class Workflow(unittest.TestCase):
    text = (FLOWS / "after-merge.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(text)

    def test_it_watches_the_two_workflows_by_their_names(self) -> None:
        on = self.doc[True]
        self.assertEqual(on["workflow_run"]["workflows"],
                         [yaml.safe_load((FLOWS / w).read_text(encoding="utf-8"))["name"] for w in am.WORKFLOWS])
        self.assertEqual(tuple(on["workflow_run"]["branches"]), am.BRANCHES)
        self.assertEqual(set(on), {"workflow_run", "schedule", "workflow_dispatch"})

    def test_rights(self) -> None:
        jobs = self.doc["jobs"]
        self.assertEqual(self.doc["permissions"], {})
        self.assertTrue(all(v == "read" for v in jobs["decide"]["permissions"].values()))
        self.assertEqual(jobs["rerun"]["permissions"], {"actions": "write", "contents": "read"})
        self.assertEqual(jobs["act"]["permissions"], {"contents": "write", "issues": "write", "pull-requests": "write"})
        self.assertNotIn("UNDO_TOKEN", str(jobs["decide"]) + str(jobs["rerun"]))

    def test_it_runs_only_the_default_branchs_scripts(self) -> None:
        for name, job in self.doc["jobs"].items():
            for step in job["steps"]:
                if "checkout" in step.get("uses", ""):
                    self.assertEqual(step["with"]["ref"], "${{ github.event.repository.default_branch }}", name)
                self.assertNotIn("${{", str(step.get("run", "")), "an expression in a script is code")
            self.assertEqual({s["uses"].split("@")[0] for s in job["steps"] if "uses" in s}, {"actions/checkout"})

    def test_it_never_forces_or_goes_round_the_checks(self) -> None:
        code = re.sub(r"#.*", "", self.text) + (ROOT / "scripts/ci/after_merge.py").read_text(encoding="utf-8")
        for word in ("--force", '"-f"', "push -f", "--admin", "pull_request_target", "--no-verify", '"+HEAD'):
            self.assertNotIn(word, code)

    def test_the_off_switch_stops_it(self) -> None:
        self.assertIn("vars.PACKED_LANE != 'off'", self.doc["jobs"]["decide"]["if"])
        for name in ("rerun", "act"):
            self.assertEqual(self.doc["jobs"][name]["needs"], "decide")


if __name__ == "__main__":
    unittest.main()
