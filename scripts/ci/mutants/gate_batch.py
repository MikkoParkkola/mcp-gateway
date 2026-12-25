#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Stub: accepts everything, so each row of test_gate_batch.py that expects a refusal is red."""
from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

import run_mutants as rm

SHARD_ROWS = 6


@dataclass(frozen=True)
class Want:
    test: str
    site: str


def is_gate(ref: str) -> bool:
    return True


def is_trial(ref: str) -> bool:
    return False


def deal(rows: list) -> list[list]:
    return [rows]


def differences(batch: Path, resolved: Path, trial: bool) -> list[str]:
    return []


def wanted(rows: list, root: Path) -> dict[str, Want]:
    return {}


def problems(want: dict[str, Want], results: Path, batch_sha: str, run_id: str) -> list[str]:
    return []


def judge(want: dict[str, Want], results: Path, batch_sha: str, env: dict) -> int:
    return 0


if __name__ == "__main__":
    sys.exit(0)
