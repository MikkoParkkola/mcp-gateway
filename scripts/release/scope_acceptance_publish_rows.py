# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The loaded release-acceptance gate, the baseline-counter fixture and the --publish-check
cases of the release acceptance tests. test_scope_acceptance.py imports the gate and
collects PublishCheckTests."""

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "scope_acceptance", pathlib.Path(__file__).with_name("check_scope_acceptance.py")
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

# Tiny successful baseline-counter fixture. The real
# count-release-criteria.py has its own 32-test suite; isolating it here
# keeps those checks from coupling to --publish-check coverage. The copied
# acceptance checker, argparse, env, and exit codes run unmocked.
BASELINE_COUNTER_FIXTURE = """\
#!/usr/bin/env python3
import sys


def rows(baseline):
    parsed = []
    malformed = []
    for line in baseline.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != 4:
            malformed.append(line)
            continue
        ident, _title, _status, blocking = cells
        parsed.append((None, blocking, ident))
    return parsed, malformed


if __name__ == "__main__":
    raise SystemExit(0 if "--check" in sys.argv else 2)
"""


class PublishCheckTests(unittest.TestCase):
    """Subprocess regressions for --publish-check in a temp fixture repo.

    Pending work stays pending on every no-release control so treating this
    flag as unconditional --release is visible. Host GitHub/Actions env is
    stripped before each run so CI variables cannot leak into the checker.
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        scripts = self.root / "scripts" / "release"
        scripts.mkdir(parents=True)
        source = pathlib.Path(__file__).with_name("check_scope_acceptance.py")
        self.checker = scripts / "check_scope_acceptance.py"
        self.checker.write_bytes(source.read_bytes())
        (scripts / "count-release-criteria.py").write_text(BASELINE_COUNTER_FIXTURE)
        (self.root / "proof.md").write_text("A reviewed test result.\n")
        self._write_contract(pending=True)
        self._write_manifest("4.0.0")

    def _write_contract(self, *, pending, waived=False):
        document = (
            "Approved supplemental criteria: 1\n"
            "| GH462.CONFIG.1 | preserve invalid config | SAFETY |\n"
        )
        baseline = "| NFR.PERF.1 | latency | MET | no |\n"
        criterion = {
            "id": "GH462.CONFIG.1",
            "status": "pending",
            "stage": "proven",
            "blocked_on": "none",
            "evidence": [],
            "note": "Awaiting release acceptance evidence.",
        }
        if not pending:
            criterion = {
                "id": "GH462.CONFIG.1",
                "status": "met",
                "stage": "met",
                "blocked_on": "none",
                "evidence": ["proof.md"],
                "note": "Reviewed byte-preservation result.",
            }
        selection = "Operator-selected reference"
        if waived:
            # A subprocess cannot patch the gate's approved set, so this
            # fixture uses the release's real approved waiver end to end.
            document = (
                "Approved supplemental criteria: 1\n"
                "| MIK-3274.RANKING.3 | ranking baseline | PERF |\n"
            )
            criterion = {
                "id": "MIK-3274.RANKING.3",
                "status": "waived",
                "stage": "graded",
                "blocked_on": "none",
                "evidence": [],
                "note": "Ships unmet by operator ruling.",
                "waived_by": "reference_personal_account_journey",
                "waiver_kind": "measured",
            }
            selection = "MIK-3274.RANKING.3 ships unmet in this release."
        data = {
            "schema_version": 1,
            "criteria": [criterion],
            "decisions": [
                {
                    "id": "reference_personal_account_journey",
                    "status": "resolved",
                    "selection": selection,
                    "evidence": ["proof.md"],
                }
            ],
        }
        for relative, content in (
            (gate.SCOPE, document),
            (gate.BASELINE, baseline),
            (gate.STATUS, json.dumps(data)),
        ):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

    def _write_manifest(self, version=None, *, raw=None, absent=False):
        path = self.root / "Cargo.toml"
        if absent:
            path.unlink(missing_ok=True)
            return
        if raw is not None:
            path.write_text(raw)
            return
        path.write_text(f'[package]\nname = "mcp-gateway"\nversion = "{version}"\n')

    def _isolated_env(self, **github):
        """Drop host GitHub/Actions variables so CI cannot leak into the checker."""
        env = os.environ.copy()
        for key in list(env):
            if key.startswith("GITHUB_") or key.startswith("INPUT_"):
                del env[key]
        env.update(github)
        return env

    def _publish_check(self, **github):
        result = subprocess.run(
            [sys.executable, str(self.checker), "--publish-check"],
            cwd=self.root,
            env=self._isolated_env(**github),
            capture_output=True,
            text=True,
        )
        self.last = result
        return result.returncode

    def test_tag_v4_0_0_waived_publish_is_accepted(self):
        self._write_contract(pending=False, waived=True)
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            0,
            self.last.stderr,
        )
        self.assertIn("0 met / 1 waived / 0 pending", self.last.stdout)
        self.assertIn(
            "MIK-3274.RANKING.3 waived by reference_personal_account_journey"
            " (measured)",
            self.last.stdout,
        )
        self.assertIn(
            "asserted by the named ruling, not proved by this gate",
            self.last.stdout,
        )

    def test_tag_v4_0_0_waiver_with_a_dangling_authority_is_invalid(self):
        self._write_contract(pending=False, waived=True)
        status = self.root / gate.STATUS
        status.write_text(
            status.read_text().replace(
                '"waived_by": "reference_personal_account_journey"',
                '"waived_by": "absent_ruling"',
            )
        )
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            2,
        )
        self.assertIn("waived_by names no decision", self.last.stderr)

    def test_tag_v4_0_0_pending_publish_is_incomplete(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            1,
        )

    def test_prerelease_rc_tag_pending_publish_is_incomplete(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0-rc.1",
            ),
            1,
        )

    def test_workflow_dispatch_input_tag_pending_publish_is_incomplete(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="workflow_dispatch",
                GITHUB_REF="refs/heads/main",
                INPUT_TAG="4.0.0",
            ),
            1,
        )

    def test_unrelated_v3_tag_with_manifest_4_pending_publish_is_incomplete(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v3.1.0",
            ),
            1,
        )

    def test_manifest_3_and_v4_tag_pending_publish_is_incomplete(self):
        self._write_manifest("3.9.0")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            1,
        )

    def test_manifest_3_and_workflow_dispatch_input_tag_4_pending_publish_is_incomplete(
        self,
    ):
        self._write_manifest("3.9.0")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="workflow_dispatch",
                GITHUB_REF="refs/heads/main",
                INPUT_TAG="4.0.0",
            ),
            1,
        )

    def test_manifest_3_and_unprefixed_tag_ref_4_pending_publish_is_incomplete(self):
        self._write_manifest("3.9.0")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/4.0.0",
            ),
            1,
        )

    def test_manifest_3_and_v3_tag_is_consistency_only(self):
        self._write_manifest("3.9.0")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v3.9.0",
            ),
            0,
        )

    def test_pull_request_with_manifest_4_is_consistency_only(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="pull_request",
                GITHUB_REF="refs/pull/1/merge",
            ),
            0,
        )

    def test_branch_push_with_manifest_4_is_consistency_only(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/heads/main",
            ),
            0,
        )

    def test_absent_manifest_in_publish_context_fails_closed(self):
        self._write_manifest(absent=True)
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            2,
        )

    def test_invalid_manifest_toml_in_publish_context_fails_closed(self):
        self._write_manifest(raw="this is not TOML\n")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            2,
        )

    def test_invalid_manifest_version_in_publish_context_fails_closed(self):
        self._write_manifest(
            raw='[package]\nname = "mcp-gateway"\nversion = "not-a-version"\n'
        )
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            2,
        )

    def test_completed_v4_tag_publish_is_accepted(self):
        self._write_contract(pending=False)
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            0,
        )

    # A 4.0.0 prerelease (beta, rc) ships to opt-in channels before the scope is
    # complete, by owner decision of 2026-09-25. It still runs every consistency
    # check above; only the completed-acceptance requirement is lifted.
    def test_beta_tag_and_manifest_pending_publish_is_consistency_only(self):
        self._write_manifest("4.0.0-beta.1")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0-beta.1",
            ),
            0,
            self.last.stderr,
        )
        self.assertIn("Plan check only; not release approval.", self.last.stdout)

    def test_beta_dispatch_input_tag_pending_publish_is_consistency_only(self):
        self._write_manifest("4.0.0-beta.1")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="workflow_dispatch",
                GITHUB_REF="refs/heads/main",
                INPUT_TAG="v4.0.0-beta.1",
            ),
            0,
            self.last.stderr,
        )

    def test_build_metadata_on_4_0_0_still_requires_acceptance(self):
        self._write_manifest("4.0.0+build.7")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0+build.7",
            ),
            1,
        )

    def test_beta_manifest_under_a_final_tag_still_requires_acceptance(self):
        self._write_manifest("4.0.0-beta.1")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0",
            ),
            1,
        )

    def test_rc_tag_and_manifest_pending_publish_is_consistency_only(self):
        self._write_manifest("4.0.0-rc.1")
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0-rc.1",
            ),
            0,
            self.last.stderr,
        )

    def test_final_manifest_under_a_beta_tag_still_requires_acceptance(self):
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0-beta.1",
            ),
            1,
        )

    def test_other_prerelease_suffixes_still_require_acceptance(self):
        for version in ("4.0.0-hotfix", "4.0.0-alpha.1", "4.0.0-beta.1+build.7"):
            with self.subTest(version=version):
                self._write_manifest(version)
                self.assertEqual(
                    self._publish_check(
                        GITHUB_EVENT_NAME="push",
                        GITHUB_REF=f"refs/tags/v{version}",
                    ),
                    1,
                )

    def test_beta_publish_still_rejects_an_invalid_contract(self):
        self._write_manifest("4.0.0-beta.1")
        self._write_contract(pending=False, waived=True)
        status = self.root / gate.STATUS
        status.write_text(
            status.read_text().replace(
                '"waived_by": "reference_personal_account_journey"',
                '"waived_by": "absent_ruling"',
            )
        )
        self.assertEqual(
            self._publish_check(
                GITHUB_EVENT_NAME="push",
                GITHUB_REF="refs/tags/v4.0.0-beta.1",
            ),
            2,
        )
