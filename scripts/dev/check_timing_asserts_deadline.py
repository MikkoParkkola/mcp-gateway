# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A real-clock deadline handed to a call whose success the test asserts.

`lock(p, Instant::now() + 2 s).expect(..)` asks another thread to finish
before a wall-clock instant and fails the test when it does not: on a
loaded runner the other thread is late and the test goes red. The 5 s rule
reads only asserts on a measured time, and the poll rule only loops in the
test, so this shape had no rule.

A deadline is `Instant::now() + W` (std or tokio) written whole as one
argument of a call, or a `let` of that form whose name is the argument (the
binding visible at the call; its W is read where it is bound). An argument whose W holds a top-level
comparison or logical operator is a bool, not a deadline. The call is a
function, method (read with its receiver) or macro call, never an assert macro or an `if`/`while` header. Its success is
asserted when its result, directly or through one `let`, is followed by
`.expect(`, `.unwrap(` or `?` (after an optional `.await`), or is the first
argument of `assert!` as `<r>.is_ok()` or as a bool. A result asserted to
fail is not this shape.

Tree-wide (every mode): W under 5 s, or a W that does not resolve, is a
finding. New code: W under the 10 s floor, when any line of the three
statements changed (the deadline's `let`, the call, the success assertion,
each over its whole span); a `// timing:` tag or a `timing-oracle:` exempts
that part only. A paused tokio clock exempts a `tokio::time::Instant`
deadline in both parts; a `std::time::Instant` reads real time there too.
Test code only (`test_lines`).
"""

from __future__ import annotations

import bisect
import re
from typing import NamedTuple

from check_timing_asserts_core import (
    ASSERT,
    DEADLINE,
    THRESHOLD_S,
    Finding,
    blank_strings_and_comments,
    call_args,
    paused_clock,
    resolve,
    split_top,
    test_lines,
    tokio_measured,
)
from check_timing_asserts_newcode import (
    FLOOR_S,
    ORACLE_LINE,
    REASONS,
    TAG_LINE,
    _scope_at,
    comment_on,
    fn_spans,
    oracle_malformed,
    right_side,
    statement_end,
    visible_binding,
)

DEADLINE_SUCCESS = "deadline handed to a success-asserted call"

# A call, method call or macro call: a name (or path), an optional `!`, then `(`. An assert
# macro is never the call (its operand is the 5 s rule's); any other macro is, as a function is.
CALL = re.compile(r"(?<![\w!])((?:\w+\s*::\s*)*\w+)\s*(!?)\s*\(")
NOT_A_CALL = frozenset({"if", "while", "match", "for", "return", "loop", "in", "as", "let", "move", "fn"})
ASSERT_MACROS = frozenset({"assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne"})
# What a top-level operator in W makes the argument: a bool, not a deadline.
OPERATORS = ("<=", ">=", "==", "!=", "&&", "||", "<", ">")
# The call's own result consumed so that a failure fails the test.
CHAINED = re.compile(r"\s*(?:\.\s*await\s*)?(?:\.\s*(?:expect|unwrap)\s*\(|\?)")
LET_HEAD = re.compile(r"let\s+(?:mut\s+)?(\w+)\s*(?::[^=;]+)?=\s*$")
ENDS_STATEMENT = re.compile(r"\s*(?:\.\s*await\s*)?;")
AS_ASSERTED = r"\s*(?:\.\s*await\s*)?(?:\.\s*is_ok\s*\(\s*\))?\s*"
# Every deadline DEADLINE accepts holds this text, and so does the right side of every let or const bound to one.
NOW_TEXT = "Instant::now()"
# A binding's name where visible_binding() can find it: `let [mut] name` or `const name`.
BINDING_HEAD = re.compile(r"\b(?:let\s+(?:mut\s+)?|const\s+)(\w+)")


class Site(NamedTuple):
    """One deadline handed to a success-asserted call: its finding (rule unset) and every line of
    its three statements, which is what makes it new."""

    finding: Finding
    lines: frozenset[int]


def _line(code: str, at: int) -> int:
    return code.count("\n", 0, at) + 1


def _statement(code: str, at: int) -> frozenset[int]:
    """Every line of the statement holding offset `at`, from its start to its closing `;`."""
    start = max(code.rfind(c, 0, at) for c in ";{}") + 1
    start += len(code[start:at]) - len(code[start:at].lstrip())
    first = _line(code, start)
    return frozenset(range(first, statement_end(code, first) + 1))


def _a_deadline(expr: str) -> str | None:
    """W when `expr` is wholly `Instant::now() + W` with no top-level comparison or logic in W."""
    m = DEADLINE.match(expr.strip())
    if not m or len(split_top(m.group(1), OPERATORS)) > 1:
        return None
    return m.group(1).strip()


def _asserts(code: str) -> list[tuple[int, int, str]]:
    """(start, end, first argument) of every `assert!`/`debug_assert!` (not the _eq/_ne forms)."""
    found = []
    for m in ASSERT.finditer(code):
        if m.group(1):
            continue
        args, end = call_args(code, m.end() - 1)
        first = split_top(args, (",",))[0][1] if args.strip() else ""
        found.append((m.start(), end, first.strip()))
    return found


def _skip_space_back(code: str, j: int) -> int:
    while j and code[j - 1].isspace():
        j -= 1
    return j


def _ident_back(code: str, j: int) -> int:
    """Where the identifier ending at `j` starts (`j` itself when there is none)."""
    while j and (code[j - 1].isalnum() or code[j - 1] == "_"):
        j -= 1
    return j


def _turbofish_back(code: str, k: int) -> int | None:
    """With `code[k - 1]` a `>`: the offset before the `::` ahead of its matching `<` (spaces skipped), or None when
    the `<..>` is not a turbofish or holds `;{}()` (a block or call is never read as a generic argument)."""
    depth = 0
    while True:
        if not k or code[k - 1] in ";{}()":
            return None
        k -= 1
        depth += {">": 1, "<": -1}.get(code[k], 0)
        if depth == 0:
            break
    k = _skip_space_back(code, k)
    if k < 2 or code[k - 2 : k] != "::":
        return None
    return _skip_space_back(code, k - 2)


def _callee_start(code: str, i: int) -> int | None:
    """Where the callee ending just before offset `i` starts: a name, a path with turbofish segments
    (`Store::<T>::open`) or a macro (`factory!`); None when there is no name (a bare `(x)`).
    A single backwards walk: a regex reading the same paths backtracked exponentially on a long run of `::<`."""
    j = _skip_space_back(code, i)
    if j and code[j - 1] == "!":
        j = _skip_space_back(code, j - 1)
    elif j and code[j - 1] == ">":
        # A turbofish flush against the call (`factory::<T>(`): the path goes on before it.
        j = _turbofish_back(code, j)
        if j is None:
            return None
    start = _ident_back(code, j)
    if start == j:
        return None
    while True:
        k = _skip_space_back(code, start)
        if k < 2 or code[k - 2 : k] != "::":
            return start
        k = _skip_space_back(code, k - 2)
        if k and code[k - 1] == ">":
            k = _turbofish_back(code, k)
            if k is None:
                return start
        name = _ident_back(code, k)
        if name == k:
            return start
        start = name


def _receiver_start(code: str, at: int) -> int:
    """Where the receiver of a method call named at `at` starts (`self.store.get(k).lock(`), or `at`
    for a plain call, so that an assert or a `let` over the whole chain is read as over the call."""
    start = at
    while True:
        # Whitespace is skipped in place: copying the file's prefix at each step made a long chain quadratic.
        i = _skip_space_back(code, start)
        if i == 0 or code[i - 1] != ".":
            return start
        i = _skip_space_back(code, i - 1)
        # `expr?.lock(`: the `?` belongs to the receiver, which goes on before it.
        while i and code[i - 1] == "?":
            i = _skip_space_back(code, i - 1)
        close = code[i - 1] if i else ""
        grouped = close in (")", "]")
        if grouped:
            opener, depth = {")": "(", "]": "["}[close], 0
            while i:
                i -= 1
                depth += {close: 1, opener: -1}.get(code[i], 0)
                if depth == 0:
                    break
        # The group's callee or the indexed value: a name, a path with its turbofish (`Store::<T>::open`) or a macro
        # (`factory!()`); none for a bare `(x)`.
        name = _callee_start(code, i)
        if name is None:
            if not grouped:
                return start
            start = i
            continue
        start = name


def _asserted_at(code: str, call_text: str, start: int, end: int, asserts, fn_end: int) -> int | None:
    """Where the call spanning [start, end) has its success asserted, or None."""
    if CHAINED.match(code, end):
        return start
    for a_start, a_end, first in asserts:
        if a_start < start < a_end and re.fullmatch(re.escape(call_text) + AS_ASSERTED, first, re.S):
            return a_start
    head = code[max(code.rfind(c, 0, start) for c in ";{}") + 1 : start]
    bound = LET_HEAD.search(head)
    if not bound or not ENDS_STATEMENT.match(code, end):
        return None
    name, after = bound.group(1), ENDS_STATEMENT.match(code, end).end()
    used = re.compile(rf"\b{name}\s*" + CHAINED.pattern.removeprefix(r"\s*"))
    for m in used.finditer(code, after, fn_end):
        # A field or path item of that name (`holder . r`, `module::r`, `holder.r#r`) is another value.
        if code[: m.start()].rstrip()[-1:] not in (".", ":", "#"):
            return m.start()
    for a_start, _, first in asserts:
        if after <= a_start < fn_end and re.fullmatch(rf"{name}" + AS_ASSERTED, first, re.S):
            return a_start
    return None


def sites(path: str, text: str, tree_consts: dict[str, list[tuple[str, str]]], threshold: float) -> list[Site]:
    """Every deadline in test code under `threshold`, or unresolvable, handed to a success-asserted call."""
    code = blank_strings_and_comments(text)
    # DEADLINE needs `Instant::now()` written out, so a call is looked at only when an argument holds it or names
    # a let/const whose right side does. The walks below read the whole file; done for every call, they made
    # the cost calls times file size (pre-push's scan step went from ~4 to ~15 minutes).
    if NOW_TEXT not in code:
        return []
    tested = test_lines(path, text)
    if not tested:
        return []
    newlines = [m.start() for m in re.finditer("\n", code)]
    deadline_names = {m.group(1) for m in BINDING_HEAD.finditer(code)
                      if (rhs := right_side(code, m.start())) is not None and NOW_TEXT in rhs[0]}
    spans = fn_spans(code)
    asserts = _asserts(code)
    found = []
    for m in CALL.finditer(code):
        if m.group(1) in NOT_A_CALL or (m.group(2) and m.group(1) in ASSERT_MACROS) or bisect.bisect_left(newlines, m.start()) + 1 not in tested:
            continue
        open_paren = m.end() - 1
        args, end = call_args(code, open_paren)
        parts = [arg.strip() for _, arg in split_top(args, (",",))]
        if not any(NOW_TEXT in arg or arg in deadline_names for arg in parts):
            continue
        fn_at, fn, _, fn_end = next((s for s in spans if s[2] < m.start() < s[3]), (0, "<file>", 0, len(code)))
        call_at = _receiver_start(code, m.start())
        for arg in parts:
            lines, read_at = set(), m.start()
            window = _a_deadline(arg)
            if window is None and re.fullmatch(r"\w+", arg) and (bound := visible_binding(code, arg, open_paren)) is not None:
                rhs = right_side(code, bound)
                if rhs is not None and (window := _a_deadline(rhs[0])) is not None:
                    lines |= _statement(code, bound)
                    arg, read_at = rhs[0].strip(), bound
            if window is None:
                continue
            success = _asserted_at(code, code[call_at:end], call_at, end, asserts, fn_end)
            if success is None:
                continue
            # A bound deadline's W is the one visible at its `let`, not at the call.
            scope = _scope_at(path, code, read_at, tree_consts)
            if paused_clock(code, fn_at, fn_end) and tokio_measured(arg, scope.lets, code):
                continue
            value = resolve(window, scope)
            seconds = value[0] if value is not None and value[1] else None
            if seconds is not None and seconds >= threshold:
                continue
            # From the receiver's start: a block inside the receiver must not cut the statement's first lines off.
            lines |= _statement(code, call_at) | _statement(code, success)
            call = " ".join(code[m.start() : end].split())
            found.append(Site(Finding(path, fn, call, _line(code, m.start()), seconds, DEADLINE_SUCCESS), frozenset(lines)))
    return found


def tree_findings(path: str, text: str, tree_consts: dict[str, list[tuple[str, str]]], threshold: float = THRESHOLD_S) -> list[Finding]:
    """The every-mode part: a deadline under 5 s, or unresolvable."""
    return [s.finding for s in sites(path, text, tree_consts, threshold)]


def new_findings(path: str, text: str, tree_consts: dict[str, list[tuple[str, str]]], added: set[int], carried=frozenset()) -> list[Finding]:
    """The new-code part: a resolved deadline under the 10 s floor whose statements touch `added`,
    unless a `// timing:` tag or a `timing-oracle:` on one of them exempts it. An unresolvable one
    is the every-mode part's alone, so it is not reported twice."""
    raw = text.splitlines()
    kept = []
    for site in sites(path, text, tree_consts, FLOOR_S):
        f = site.finding
        if f.window is None or not site.lines & added or (f.path, f.fn, f.assertion) in carried:
            continue
        tagged = any((t := comment_on(raw, n, TAG_LINE)) and t.group(1).strip() in REASONS for n in site.lines)
        oracled = any((o := comment_on(raw, n, ORACLE_LINE)) and not oracle_malformed(o) for n in site.lines)
        if not tagged and not oracled:
            kept.append(f)
    return kept
