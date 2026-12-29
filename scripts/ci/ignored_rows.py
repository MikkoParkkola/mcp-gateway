#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests that are ignored by default and that a lib test part's step (shard_tests.py) starts by name. The rows for the
login keychain run are in test_macos_parts.py --self-test."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[2])
ANSI = re.compile(r"\x1b\[[0-9;]*m")

# libtest's per-test result line; a #[should_panic] test reads `test <name> - should panic ... ok`. Anchored at the line
# start, with any number of unfinished `test <name> ... ` before the result: a test that re-runs the binary as a child
# shares stdout, and the child's unfinished line can precede the parent's result (E1, run 44460056220). Text that is
# not a libtest prefix (`diagnostic: test x ... ok`) never counts.
RESULT_LINE = re.compile(r"^(?:test \S+(?: - should panic)? \.\.\. )*test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)\b")


def echo_results(p: subprocess.Popen) -> dict[str, list[str]]:
    """Pass P's output through to the job log as it comes and gather every libtest result, by test name, in order."""
    assert p.stdout is not None
    seen: dict[str, list[str]] = {}
    for chunk in p.stdout:
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        if hit := RESULT_LINE.match(ANSI.sub("", chunk.decode("utf-8", "replace").rstrip("\r\n"))):
            seen.setdefault(hit.group(1), []).append(hit.group(2))
    return seen


def not_ok(what: str, names: list[str], p: subprocess.Popen) -> list[str]:
    """P's problems: a non-zero exit, and each of NAMES whose results are anything but a single `ok`."""
    results = echo_results(p)
    rc = p.wait()
    out = [f"{what}s exited {rc}"] * (rc != 0)
    out += [f"{what} {name}: {', '.join(results.get(name, [])) or 'not reported'}"
            for name in names if results.get(name) != ["ok"]]
    return out


# The macOS rows that use the login keychain. They are ignored, and refuse to run without the switch or off a hosted
# runner, so LOGIN_PART runs them by name from its binary, also after a red run of its own.
LOGIN_PART = 3
LOGIN_ROWS = ["config::keychain_update_tests::" + x for x in (
    "an_updated_build_reads_and_deletes_the_old_builds_entry",
    "security_names_the_default_keychain_and_deletes_from_it",
    "a_default_keychain_with_a_non_ascii_path_works")]


def run_login_rows(binary: str, env: dict[str, str]) -> list[str]:
    """LOGIN_ROWS from BINARY with the switch on; every one must report a single `ok`."""
    p = subprocess.Popen([binary, *LOGIN_ROWS, "--exact", "--ignored", "--show-output", "--test-threads=1"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env={**env, "MCP_GW_TEST_LOGIN_KEYCHAIN": "1"}, cwd=ROOT)
    return not_ok("login keychain row", LOGIN_ROWS, p)
