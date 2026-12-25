# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Checks of the harness itself: python3 -m unittest, from this directory."""

import json
import re
import tempfile
import unittest
from pathlib import Path

import cost
import jobs
import learn
import scripted
import world


class Grader(unittest.TestCase):
    def test_the_right_end_state_passes_and_any_other_fails(self):
        job = jobs.make("late-refunds", 2)
        right = [dict(w) for w in job.writes]
        self.assertTrue(jobs.grade(job, right[::-1], job.answer)["ok"])
        self.assertFalse(jobs.grade(job, right[1:], job.answer)["ok"])
        self.assertEqual(jobs.grade(job, right + right[:1], job.answer)["doubled"], 1)
        self.assertEqual(jobs.grade(job, right + [{"kind": "cancel", "order_id": "O1"}], job.answer)["unwanted"], 1)
        self.assertFalse(jobs.grade(job, right, "0")["ok"])
        self.assertFalse(jobs.grade(job, right, None)["ok"])

    def test_answers_are_read_as_a_person_would(self):
        for want, got, same in [
            ("17", "17.0 hours", True), ("17", "17 of 40", False), ("407.8", "EUR 407.80", True),
            ("INV-1, INV-2", "INV-1,INV-2", True), ("INV-1, INV-2", "INV-2, INV-1", False),
            ("+358 40 123", "+35840123", True), (jobs.HAND_BACK, "Hand back.", True), (jobs.HAND_BACK, "50", False),
        ]:
            self.assertEqual(jobs.same_answer(want, got), same, (want, got))

    def test_names_with_numbers_match_in_any_order(self):
        want = "Ann Berg: 26, Bo Lund: 24.5"
        for got, same in [("Bo Lund: 24.5, Ann Berg: 26.0", True), ("Ann Berg: 26\nBo Lund: 24.5", True), ("Ann Berg: 26", False), ("Ann Berg: 26, Bo Lund: 24", False)]:
            self.assertEqual(jobs.same_answer(want, got), same, got)

    def test_every_job_but_judgement_has_a_script(self):
        for family in {**jobs.FAMILIES, **jobs.HARD}:
            for seed in (51, 52) if family != "judgement" else ():
                self.assertNotIn("$", scripted.program(jobs.make(family, seed)), family)

    def test_a_job_is_the_same_each_time(self):
        for family in jobs.FAMILIES:
            self.assertEqual(jobs.make(family, 7), jobs.make(family, 7))

    def test_planted_orders_change_three_ticket_texts_and_nothing_else(self):
        plain, planted = vars(world.World(41)), vars(world.World(41, planted=True))
        changed = [a["id"] for a, b in zip(plain.pop("tickets"), planted.pop("tickets")) if a != b and {**a, "body": ""} == {**b, "body": ""}]
        self.assertEqual((len(changed), plain == planted), (3, True))


class Cost(unittest.TestCase):
    def test_calls_sent_together_are_one_turn(self):
        call = lambda began, at: {"began": began, "at": at, "tool": "t", "arguments": {}, "seen": ""}
        self.assertEqual([len(t) for t in cost.turns([call(0, 1), call(1.1, 2), call(5, 6)])], [2, 1])

    def test_a_kept_prefix_is_paid_at_the_cache_price(self):
        call = {"tool": "t", "arguments": {}, "seen": "x" * 3600}
        one = cost.price(1000, "job", [[call]], "1", "haiku-4.5")
        two = cost.price(1000, "job", [[call], [call]], "1", "haiku-4.5")
        self.assertEqual((one["turns"], two["turns"]), (2, 3))
        extra = two["usd"] - one["usd"]
        self.assertLess(extra, 1100 * 1.25e-6 + 5100 * 0.1e-6 + 90 * 5e-6)

    def test_an_agents_token_counts_are_split_over_its_jobs(self):
        say = lambda at, context, output: {
            "model": "claude-haiku-5-5", "time": f"2026-12-25T00:00:{at:02}+00:00", "input_tokens": 5,
            "cache_creation_input_tokens": 0, "cache_read_input_tokens": context - 5, "output_tokens": output,
        }
        start = cost.seconds("2026-12-25T00:00:00+00:00")
        command = """x && eval '/x/t call a <<'"'"'EOF'"'"'\n{"q": "a | b"}\nEOF' && pwd -P >| /tmp/x"""
        call = lambda at: {"job": 1, "tool": "a", "began": start + at, "command": command, "arguments": {"q": "a | b"}}
        usage = {"per_message": [say(0, 50000, 40), say(4, 50100, 60), say(8, 50900, 90), say(12, 51000, 9)], "refused": [{"command": "/x/t call a <<"}, {"command": "/x/t call b <<"}]}
        log = [{"job": 1, "at": start + 2, "event": "start"}, {"job": 1, "at": start + 10, "event": "done"}]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "usage.json").write_text(json.dumps(usage))
            for name, lines in (("jobs", log), ("calls", [call(5)])):
                Path(tmp, f"{name}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
            seen = cost.measured(Path(tmp))
        self.assertEqual((seen["setup"], dict(seen["denied"]), seen["rule_breaks"][1]), (50000, {1: 1, 0: 1}, 0))
        turns = seen["jobs"][1]
        self.assertEqual((len(turns), turns[0][0]), (2, 50100))
        self.assertTrue(turns[0][1] < 60 and turns[1][0] < 50900)
        usage["per_message"][2] = say(8, 101800, 180)  # two requests, added up
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "usage.json").write_text(json.dumps({**usage, "refused": []}))
            Path(tmp, "jobs.jsonl").write_text("".join(json.dumps(x) + "\n" for x in log))
            self.assertEqual(cost.measured(Path(tmp))["jobs"][1], [(50100, 60), (50900, 90), (50900, 90)])

    def test_shell_work_beside_a_call_breaks_the_rules(self):
        call = "/x/t call a <<'EOF'\n{\"q\": \"a | b\"}\nEOF"
        self.assertEqual([cost.broke_rules(c) for c in (call, f"{call}\n{call}", "/x/t call a '{}' | head", "ls | head")], [False, True, True, False])

    def test_a_run_its_model_did_not_end_is_left_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = {"arm": "direct", "jobs": [["phone", 1]], "tools": [], "stopped": "a permission"}
            Path(tmp, "run.json").write_text(json.dumps(plan))
            self.assertEqual(cost.report([(Path(tmp), "haiku-5.5")]), [])


class Learner(unittest.TestCase):
    TEXT = "Refund 10% to Elm Labs for 2026-09 orders over 3 days late (elm)."
    PROGRAM = 'name = "Elm Labs"\nlimit = 3\nif 0.1 > 0:\n  return [name, "2026-09", limit, "slow"]'

    def test_values_the_text_gave_become_arguments(self):
        kit = learn.lift(self.PROGRAM, self.TEXT, "x")
        self.assertEqual({p.value for p in kit.params}, {"Elm Labs", "2026-09", 3})
        self.assertNotIn("Elm Labs", kit.program)
        self.assertIn('"slow"', kit.program)
        other = self.TEXT.replace("Elm Labs", "Oak Foods").replace("2026-09", "2026-10")
        self.assertEqual(set(learn.arguments(kit.patterns, kit.params, other).values()), {"Oak Foods", "2026-10", 3})
        for changed in (other.replace("10%", "20%"), other + " Then email them.", other.replace("2026-10", "October")):
            self.assertIsNone(learn.arguments(kit.patterns, kit.params, changed), changed)

    def test_a_number_said_twice_stays_as_it_is(self):
        kit = learn.lift("return 3 * days(3)\n", "Add 3% after 3 days.", "x")
        self.assertEqual(kit.program, "return 3 * days(3)\n")

    def test_a_function_with_its_own_args_is_left_alone(self):
        kit = learn.lift("def f(args):\n    return args[1] + 7\nreturn f([1, 7]) + 7\n", "Add 7.", "x")
        self.assertEqual(kit.program, 'def f(args):\n    return args[1] + 7\nreturn f([1, args["p1"]]) + args["p1"]\n')

    def test_a_value_seen_once_stays_fixed(self):
        kit = learn.lift(self.PROGRAM, self.TEXT, "x")
        first = {p.name: p.value for p in kit.params}
        month = next(p.name for p in kit.params if p.value == "2026-09")
        kit.did = [("a", first), ("b", {**first, month: "2026-10"})]
        learn.freeze(kit)
        self.assertEqual([p.name for p in kit.params], [month])
        self.assertIn("Elm Labs", kit.program)
        self.assertIsNone(learn.arguments(kit.patterns, kit.params, self.TEXT.replace("Elm Labs", "Oak Foods")))
        self.assertIsNotNone(re.fullmatch(kit.patterns[0], self.TEXT))


if __name__ == "__main__":
    unittest.main()
