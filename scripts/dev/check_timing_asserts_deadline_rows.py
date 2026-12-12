# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for a deadline handed to a call whose success the test asserts,
for example `lock(p, Instant::now() + 2 s).expect(..)` waits for
another thread's work against a real clock and goes red on a loaded runner.
Each row asserts the rule by name, so a finding of another rule cannot
satisfy it. Row ids are the design note's (D1-D28) and the test plan's.
"""

from __future__ import annotations

import itertools
import subprocess
import sys
import unittest
from pathlib import Path

import check_timing_asserts_deadline as deadline
from check_timing_asserts_fixtures import PATH, guard, scan, wrap

# The rule's name as the checker reports it (guard.DEADLINE_SUCCESS once it exists).
RULE = "deadline handed to a success-asserted call"
UNDER_5 = "under 5 s"
HANG = {"HANG_BOUND": [("src/gateway/mod.rs", "Duration::from_secs(30)")]}

D1 = 'lock(p, Instant::now() + Duration::from_secs(2), |_| {}).expect("held");'


def rules(found):
    return [f.rule for f in found]


def new_code(body, prelude="", changed=None):
    """New-code findings for `body` in the shared fixture fn; `changed` are 1-based lines, default all."""
    text = wrap(body, prelude)
    if changed is None:
        changed = set(range(1, len(text.splitlines()) + 1))
    return guard.scan_new(PATH, text, HANG, {}, set(changed))


class DeadlineTreeWide(unittest.TestCase):
    """The 5 s / unresolvable part, judged in every mode."""

    def refused(self, body, window=None, prelude="", consts=None):
        found = [f for f in scan(body, prelude, consts) if f.rule == RULE]
        self.assertEqual(len(found), 1, scan(body, prelude, consts))
        if window is not None:
            self.assertAlmostEqual(found[0].window, window)
        return found[0]

    def clean(self, body, prelude="", consts=None):
        self.assertEqual(scan(body, prelude, consts), [])

    def test_d1_a_direct_deadline_with_expect(self):
        self.refused(D1, window=2.0)

    def test_d2_a_let_bound_deadline_with_is_ok(self):
        self.refused("let d = Instant::now() + Duration::from_millis(200);\nlet r = lock(p, d);\nassert!(r.is_ok());", window=0.2)

    def test_d3_crash_d8s_own_form(self):
        body = (
            "let held = lock::lock_config_blocking_deferred(\n    &live.path,\n"
            "    Instant::now() + Duration::from_secs(2),\n    |_| {},\n);\n"
            'assert!(held.is_ok(), "{ROW}: task eventually releases the lock");'
        )
        self.refused(body, window=2.0)

    def test_d12_inline_is_ok(self):
        self.refused("assert!(lock(p, Instant::now() + Duration::from_secs(2)).is_ok());", window=2.0)

    def test_d14_unwrap(self):
        self.refused(D1.replace('.expect("held")', ".unwrap()"), window=2.0)

    def test_d15_question_mark_after_await(self):
        self.refused("lock_async(p, Instant::now() + Duration::from_secs(2)).await?;", window=2.0)

    def test_d16_bool_success(self):
        self.refused("assert!(ended_by(r, Instant::now() + Duration::from_secs(2)));", window=2.0)

    def test_d20_let_mut(self):
        self.refused("let mut d = Instant::now() + Duration::from_millis(200);\nlet r = lock(p, d);\nassert!(r.is_ok());", window=0.2)

    def test_d20b_the_later_let_wins(self):
        body = (
            "let d = Instant::now() + Duration::from_secs(30);\n"
            "let d = Instant::now() + Duration::from_secs(2);\n"
            "let r = lock(p, d);\nassert!(r.is_ok());"
        )
        self.refused(body, window=2.0)

    def test_d20c_the_binding_visible_at_the_call(self):
        body = (
            "let d = Instant::now() + Duration::from_secs(2);\n"
            "{ let d = Instant::now() + Duration::from_secs(30); drop(d); }\n"
            'lock(p, d).expect("held");'
        )
        self.refused(body, window=2.0)

    # Code review half A round 2 (gpt): the same two holes in other spellings, each red before its fix.
    def test_d33_a_spaced_field_or_a_path_of_that_name_is_not_the_result(self):
        failed = "let r = lock(p, Instant::now() + Duration::from_secs(2));\nassert!(r.is_err());\n"
        self.clean(failed + "holder . r.unwrap();")
        self.clean(failed + "module::r.unwrap();")
        self.clean(failed + "holder.\n    r.unwrap();")

    def test_d34_a_macro_receiver_through_a_let(self):
        self.refused("let r = factory!().lock(p, Instant::now() + Duration::from_secs(2));\nr.unwrap();", window=2.0)

    def test_d34b_a_parenthesized_receiver_in_an_assert(self):
        self.refused("assert!((factory()).lock(p, Instant::now() + Duration::from_secs(2)).is_ok());", window=2.0)

    # The space the review rounds found holes in one by one, swept whole (gpt A3): every receiver shape with every
    # success form is found, and no look-alike of a success is.
    RECEIVERS = (
        "lock", "lock::lock_config", "self.store.lock", "self . store . lock", "self.store.get(k).lock",
        "factory!().lock", "(factory()).lock", "holders[0].lock", "self.holders[i + 1].get(k).lock",
        "self\n    .store\n    .lock", "pick(|x| { x + 1 })\n    .lock", "Store::<T>::open(p).lock",
    )
    FORMS = (
        '{call}.expect("held");', "{call}.unwrap();", "{call}?;", "{call}.await?;", "assert!({call}.is_ok());",
        "assert!({call});", "let r = {call};\nr.unwrap();", 'let r = {call};\nother();\nr.expect("held");',
        "let r = {call};\nassert!(r.is_ok());", "let ok = {call};\nassert!(ok);",
    )

    def test_d36_every_receiver_with_every_success_form(self):
        for receiver, form in itertools.product(self.RECEIVERS, self.FORMS):
            with self.subTest(receiver=receiver, form=form):
                self.refused(form.format(call=f"{receiver}(p, Instant::now() + Duration::from_secs(2))"), window=2.0)

    def test_d36b_no_look_alike_is_a_success(self):
        failed = "let r = lock(p, Instant::now() + Duration::from_secs(2));\nassert!(r.is_err());\n"
        for tail in ("holder.r.unwrap();", "holder . r.unwrap();", "module::r.unwrap();", "holder.\n    r.unwrap();",
                     "holder.r#r.unwrap();", "rr.unwrap();", "x.r().unwrap();"):
            with self.subTest(tail=tail):
                self.clean(failed + tail)

    def test_d21_beside_a_closure(self):
        self.refused('wait(|| ready(), Instant::now() + Duration::from_secs(2)).expect("ready");', window=2.0)

    def test_d21b_inside_a_closure(self):
        self.refused("run(|| lock(p, Instant::now() + Duration::from_secs(2)).unwrap());", window=2.0)

    def test_d22_a_const_window(self):
        self.refused('lock(p, Instant::now() + W).expect("held");', window=2.0,
                     prelude="const W: Duration = Duration::from_secs(2);")

    def test_d22b_a_let_window(self):
        self.refused('let w = Duration::from_millis(500);\nlock(p, Instant::now() + w).expect("held");', window=0.5)

    def test_d27_a_later_expect_on_a_bound_result(self):
        self.refused('let r = lock(p, Instant::now() + Duration::from_secs(2));\nr.expect("held");', window=2.0)

    def test_d28_a_later_bool_assert_on_a_bound_result(self):
        self.refused("let ok = ended_by(r, Instant::now() + Duration::from_secs(2));\nassert!(ok);", window=2.0)

    def test_d9_an_unresolvable_window(self):
        self.assertIsNone(self.refused('lock(p, Instant::now() + given).expect("held");').window)

    def test_d8_a_std_instant_on_a_paused_clock_is_real_time(self):
        self.refused('let d = std::time::Instant::now() + Duration::from_secs(2);\nlock(p, d).expect("held");',
                     window=2.0, prelude="#[tokio::test(start_paused = true)]")

    # Not flagged.
    def test_d4_a_failure_asserted_deadline(self):
        self.clean("let r = lock(p, Instant::now() + Duration::from_millis(30));\nassert!(matches!(r, Err(Busy)));")

    def test_d4b_failure_asserted_let_bound(self):
        self.clean("let d = Instant::now() + Duration::from_millis(30);\nlet r = lock(p, d);\nassert!(matches!(r, Err(Busy)));")

    def test_d29_a_macro_other_than_an_assert_is_a_call(self):
        self.refused('wait_held!(p, Instant::now() + Duration::from_secs(2)).expect("held");', window=2.0)

    # Code review half A (register: the three gpt findings), each red before its fix.
    def test_d30_a_field_of_that_name_is_not_the_result(self):
        self.clean("let r = lock(p, Instant::now() + Duration::from_secs(2));\nassert!(r.is_err());\nholder.r.unwrap();")

    def test_d31_a_method_call_in_an_assert(self):
        self.refused("assert!(store.lock(p, Instant::now() + Duration::from_secs(2)).is_ok());", window=2.0)

    def test_d31b_a_method_call_through_a_let(self):
        self.refused("let r = self.store.lock(p, Instant::now() + Duration::from_secs(2));\nr.unwrap();", window=2.0)

    def test_d32_the_window_is_read_where_the_deadline_is_bound(self):
        body = (
            "let w = Duration::from_secs(2);\nlet d = Instant::now() + w;\n"
            'let w = Duration::from_secs(30);\nlock(p, d).expect("held");'
        )
        self.refused(body, window=2.0)

    def test_d5_at_the_hang_bound(self):
        self.clean(D1.replace("from_secs(2)", "from_secs(10)"))

    def test_d6_five_seconds_is_not_under_five(self):
        self.clean(D1.replace("from_secs(2)", "from_secs(5)"))

    def test_d7_a_tokio_instant_on_a_paused_clock(self):
        self.clean('let d = tokio::time::Instant::now() + Duration::from_secs(2);\nlock(p, d).expect("held");',
                   prelude="#[tokio::test(start_paused = true)]")

    def test_d10_the_five_second_rules_own_deadline_is_judged_once(self):
        found = scan("let deadline = Instant::now() + Duration::from_secs(1);\nassert!(Instant::now() < deadline);")
        self.assertEqual(rules(found), [UNDER_5], found)

    def test_d10a_an_assert_macro_is_not_a_call(self):
        self.clean("assert!(Instant::now() < Instant::now() + Duration::from_secs(1));")

    def test_d13_a_comparison_is_not_a_deadline(self):
        self.clean("validate(Instant::now() + Duration::from_secs(2) > other).unwrap();")

    def test_d13b_a_let_bound_comparison_is_not_a_deadline(self):
        self.clean("let d = Instant::now() + Duration::from_secs(2) > other;\nassert!(check(d));")

    def test_d11_product_code_is_not_judged(self):
        product = f"fn product() {{\n{D1}\n}}\n#[cfg(test)]\nmod tests {{\nfn t() {{\n{D1}\n}}\n}}\n"
        found = guard.scan_text("src/backend/era.rs", product, {})
        self.assertEqual([(f.fn, f.rule) for f in found], [("t", RULE)], found)

    # The five sites once fixed, by their two shapes: an event wait under a named hang bound (f1), or one attempt now
    # (f2-f4, which is also the fifth site's shape, a lock on the test's own fresh config).
    def test_f1_an_event_wait_under_the_hang_bound(self):
        body = (
            "let held = lock::lock_config_blocking_deferred(\n    &live.path,\n"
            "    Instant::now() + HANG_BOUND,\n    |_| {},\n);\n"
            'assert!(held.is_ok(), "{ROW}: hung: the detached repair still held the lock at the hang bound");'
        )
        self.clean(body, consts=HANG)

    def test_f2_to_f4_one_attempt_now_is_no_window(self):
        self.clean('let again = lock::lock_config_blocking_deferred(&config, Instant::now(), |_| {});\n'
                   'assert!(again.is_ok(), "the refusal left the lock held");')
        self.clean('lock::lock_config_blocking_deferred(path, Instant::now(), |_| {}).expect("fixture raw lock");')


BODY = 4  # wrap(): line 1 prelude, 2 the fn, 3 its `let start`; the body starts here


class DeadlineNewCode(unittest.TestCase):
    """The 10 s floor, judged only when a line of the shape's statements changed."""

    def refused(self, body, changed=None, prelude="", window=5.0):
        found = [f for f in new_code(body, prelude, changed) if f.rule == RULE]
        self.assertEqual(len(found), 1, new_code(body, prelude, changed))
        # The resolved window, so a wrong or unresolved one cannot satisfy the row (half B review).
        self.assertAlmostEqual(found[0].window, window)
        self.assertEqual(scan(body, prelude), [], "no tree-wide finding at 5 s")

    def clean(self, body, changed=None, prelude=""):
        self.assertEqual(new_code(body, prelude, changed), [])

    LET5 = 'let d = Instant::now() + Duration::from_secs(5);\nlet r = lock(p, d);\nassert!(r.is_ok());'
    CALL5 = D1.replace("from_secs(2)", "from_secs(5)")

    def test_d6_five_seconds_in_new_code(self):
        self.refused(self.CALL5)

    def test_d5n_ten_seconds_is_not_under_the_floor(self):
        self.clean(D1.replace("from_secs(2)", "from_secs(10)"))

    def test_d17_a_timing_tag_exempts_the_floor(self):
        self.clean(self.CALL5 + " // timing: fixture")

    def test_d18_new_code_by_the_let_line(self):
        self.refused(self.LET5, changed={BODY})

    def test_d23_new_code_by_the_assertion_line(self):
        self.refused(self.LET5, changed={BODY + 2})

    def test_d24_new_code_by_the_call_line(self):
        self.refused(self.LET5, changed={BODY + 1})

    def test_d25_a_let_deadline_shortened(self):
        self.refused(self.LET5, changed={BODY})

    def test_d37_an_unchanged_deadline_beside_a_changed_line(self):
        # Half B review: the floor judges only a shape whose own statements changed.
        self.clean("other();\n" + self.LET5, changed={BODY})

    def test_d35_a_receiver_line_above_a_block_is_the_calls_own(self):
        body = (
            "let r = pick(|x| {\n    x + 1\n})\n"
            ".lock(p, Instant::now() + Duration::from_secs(5));\nr.unwrap();"
        )
        self.refused(body, changed={BODY})

    MULTI = 'let held = lock(\n    p,\n    Instant::now()\n        + Duration::from_secs(5),\n    |_| {},\n);\nassert!(held.is_ok());'

    def test_d19_a_multiline_call_judged_by_its_duration_line(self):
        self.refused(self.MULTI, changed={BODY + 3})

    def test_d19b_a_let_deadline_judged_by_its_continuation_line(self):
        body = 'let d = Instant::now()\n    + Duration::from_secs(5);\nlet r = lock(p, d);\nassert!(r.is_ok());'
        self.refused(body, changed={BODY + 1})

    def test_d19c_an_assertion_judged_by_its_continuation_line(self):
        body = 'let r = lock(p, Instant::now() + Duration::from_secs(5));\nassert!(\n    r.is_ok(),\n    "held"\n);'
        self.refused(body, changed={BODY + 2})

    def test_d7n_a_paused_tokio_deadline_at_the_floor(self):
        self.clean('let d = tokio::time::Instant::now() + Duration::from_secs(5);\nlock(p, d).expect("held");',
                   prelude="#[tokio::test(start_paused = true)]")

    def test_d8n_a_std_deadline_on_a_paused_clock_at_the_floor(self):
        self.refused('let d = std::time::Instant::now() + Duration::from_secs(5);\nlock(p, d).expect("held");',
                     prelude="#[tokio::test(start_paused = true)]")

    def test_d17b_a_tag_does_not_silence_the_tree_wide_part(self):
        found = [f for f in scan(D1 + " // timing: fixture") if f.rule == RULE]
        self.assertEqual(len(found), 1, found)

    def test_d17c_an_oracle_exempts_only_the_floor(self):
        oracle = " // timing-oracle: vs 5 s (why: the lock is the product's own wait)"
        self.clean(self.CALL5 + oracle)
        found = [f for f in scan(D1 + oracle) if f.rule == RULE]
        self.assertEqual(len(found), 1, found)


def _large_file(calls):
    """A test file of `calls` ordinary calls, each with a comment line, and one D1 site at the very end."""
    lines = [f"    let v{i} = helper(a{i}, b).len();\n    // an ordinary line between calls\n" for i in range(calls)]
    return wrap("".join(lines) + D1)


class DeadlineScanCost(unittest.TestCase):
    """The rule's cost grows with the file, not with calls times file size: pre-push runs it on every test
    file twice (tree-wide and new code), so a per-call walk over the whole file made that step take minutes.
    Counted, not timed: a wall-clock bound would flake on a loaded runner."""

    def test_d29_only_a_deadline_shaped_call_walks_back_to_its_receiver(self):
        text = _large_file(2_000)
        seen = []
        real = deadline._receiver_start
        deadline._receiver_start = lambda code, at: seen.append(at) or real(code, at)
        try:
            found = [f for f in guard.scan_text(PATH, text, {}) if f.rule == RULE]
        finally:
            deadline._receiver_start = real
        self.assertEqual(len(found), 1, found)
        self.assertEqual(len(seen), 1, f"{len(seen)} receiver walks for one deadline-shaped call")


class DeadlineCalleeWalk(unittest.TestCase):
    """Where a method call's receiver starts when the receiver is a call: its callee, with any path, turbofish or
    macro `!`. Each row reaches the callee walk through a `.lock(` method call on that receiver."""

    def starts_at(self, code, word):
        self.assertEqual(deadline._receiver_start(code, code.rindex("lock")), code.index(word), code)

    def test_r1_a_turbofish_run_before_a_bare_group_ends_in_time(self):
        # A regex reading turbofish paths backwards tried every split of this run (2^40), so the scan never ended.
        code = "0::<" + ">::0::<" * 40 + " = (x).lock("
        probe = (
            f"import sys; sys.path.insert(0, {str(Path(__file__).resolve().parent)!r}); "
            "import check_timing_asserts_deadline as d; "
            f"c = {code!r}; print(d._receiver_start(c, c.rindex('lock')))"
        )
        try:
            run = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            self.fail("the receiver walk ran past 30 s on a turbofish run")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(int(run.stdout), code.index("("))

    def test_r2_a_nested_turbofish_callee_starts_at_its_type(self):
        self.starts_at("let s = Store::<HashMap<String, Vec<u8>>>::open(p, Instant::now() + d).lock(", "Store")

    def test_r2b_whitespace_and_newlines_inside_the_path(self):
        self.starts_at("let s = Store ::< T >\n:: open (p)\n.lock(", "Store")

    def test_r3_paths_macros_and_chains_keep_their_starts(self):
        self.starts_at("let s = a::<b>::c(x).lock(", "a::")
        self.starts_at("let s = factory!(x).lock(", "factory")
        self.starts_at("let s = factory ! (x).lock(", "factory")
        self.starts_at("let s = self.store.get(k).lock(", "self")

    def test_r4_a_bare_group_and_a_comparison_before_a_path(self):
        self.starts_at("let r = (x).lock(", "(")
        self.starts_at("let r = x >= y::z(a).lock(", "y::")

    def test_r5_a_turbofish_flush_against_the_call(self):
        self.starts_at("let s = factory::<T>(p).lock(", "factory")
        self.starts_at("let s = a::b::<Vec<T>> (p).lock(", "a::")

    def test_r6_a_question_mark_before_the_method(self):
        self.starts_at("let s = store.get(p)?.lock(", "store")
        self.starts_at("let s = open(p) ? .lock(", "open")

    def test_r7_a_flush_turbofish_then_a_question_mark(self):
        self.starts_at("let s = factory::<T>(p)?.lock(", "factory")
        self.starts_at("let s = a::b::<Vec<T>>(p)?.get(k)?.lock(", "a::")
