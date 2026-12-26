#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Pin gate-env-python.sh: it names the pinned interpreter, or refuses with
the command that builds the environment, and never installs anything."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import required_mode  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "gate-env-python.sh"
REPAIR = "UV_MALWARE_CHECK=1 uv sync --locked --project scripts/gate-env"


def run(env_overrides: dict[str, str]) -> subprocess.CompletedProcess:
    env = {**os.environ, **env_overrides}
    bash = shutil.which("bash") or "/bin/bash"
    return subprocess.run([bash, str(SCRIPT)], capture_output=True, text=True, env=env, cwd=SCRIPT.parent)


class GateEnvPython(unittest.TestCase):
    def test_without_uv_it_refuses_with_the_repair_command(self):
        # An empty PATH: no uv anywhere. GATE_ENV_DIR spares the script git.
        with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryDirectory() as project:
            done = run({"PATH": empty, "GATE_ENV_DIR": project})
        self.assertEqual(done.returncode, 1, done)
        self.assertIn(REPAIR, done.stderr)
        self.assertEqual(done.stdout, "")

    def test_a_refusal_shows_what_uv_said(self):
        with tempfile.TemporaryDirectory() as td:
            uv = Path(td) / "uv"
            uv.write_text('#!/bin/sh\necho "error: Required uv version does not match: uv $*" >&2\nexit 2\n')
            uv.chmod(0o755)
            done = run({"PATH": f"{td}{os.pathsep}{os.environ['PATH']}", "GATE_ENV_DIR": td})
        self.assertEqual(done.returncode, 1, done)
        self.assertIn("error: Required uv version does not match: uv sync --locked --check ", done.stderr)
        self.assertIn(REPAIR, done.stderr)
        self.assertEqual(done.stdout, "")

    def test_a_project_that_is_not_synced_is_refused_and_left_alone(self):
        if shutil.which("uv") is None:
            required_mode.skip_or_fail(self, "uv, to exercise the --check path")
        with tempfile.TemporaryDirectory() as td:
            project = Path(td)
            (project / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "0"\n[tool.uv]\npackage = false\n')
            done = run({"GATE_ENV_DIR": td})
            self.assertEqual(done.returncode, 1, done)
            self.assertIn(REPAIR, done.stderr)
            self.assertFalse((project / ".venv").exists(), "the check installed an environment")
            self.assertFalse((project / "uv.lock").exists(), "the check wrote a lock")


    def test_a_synced_environment_names_its_own_interpreter(self):
        env = SCRIPT.parent.parent / "gate-env"
        if not (env / ".venv/bin/python").exists():
            required_mode.skip_or_fail(self, "the synced gate environment")
        done = run({})
        self.assertEqual(done.returncode, 0, done)
        self.assertEqual(done.stdout.strip(), str(env / ".venv/bin/python"))


if __name__ == "__main__":
    unittest.main()
