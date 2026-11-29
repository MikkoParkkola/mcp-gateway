#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fail when a version site disagrees with Cargo.toml, or a stale pre-release literal is left in the tree.

Placeholder: the rows in test_check_version_sites.py come first and must fail against it.
"""

import pathlib
import sys


def run(root: pathlib.Path, files, history=(), quoting=(), quoted_lines=(), counted=()):
    """Exit code and findings for the tree at root, sweeping the repo-relative paths in files."""
    return 0, []


if __name__ == "__main__":
    sys.exit(run(pathlib.Path.cwd(), [])[0])
