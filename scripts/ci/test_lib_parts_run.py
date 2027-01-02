#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for scripts/ci/lib-parts.sh run (J2 R1-R7c) and clippy (C1-C8): a fake `cargo` first on PATH records each
call's exact argv, its working directory and MCP_GATEWAY_TEST_PART, and fails the phases named in FAKE_FAIL, so no
real build runs."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts" / "ci" / "lib-parts.sh"

# The phase is read from the selector: a part call has --lib, the doc call --doc, the rest call --bins.
FAKE_CARGO = """#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
part = os.environ.get("MCP_GATEWAY_TEST_PART", "unset")
home = os.environ.get("MCP_GATEWAY_TEST_HOME_DIR", "")
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"argv": argv, "cwd": os.getcwd(), "part": part, "home": home,
                          "home_exists": os.path.isdir(home)}) + "\\n")
phase = "part:" + part if "--lib" in argv else "doc" if "--doc" in argv else "rest" if "--bins" in argv else "other"
sys.exit(1 if phase in os.environ.get("FAKE_FAIL", "").split(",") else 0)
"""


def crate(root: Path, n: int | None) -> Path:
    """A crate directory whose build script declares `n` parts (none when n is None)."""
    (root / "scripts" / "dev").mkdir(parents=True)
    body = "fn main() {}\n" if n is None else f"const N: u32 = {n};\nfn main() {{}}\n"
    (root / "scripts" / "dev" / "test-parts-build.rs").write_text(body)
    return root


def expected(n: int, flags: list[str], args: list[str]) -> list[dict]:
    """The exact call sequence of a run: parts 1..n, then the other targets, then the doctests."""
    parts = [{"argv": ["test", *flags, "--no-fail-fast", "--lib", "--", *args], "part": str(k)} for k in range(1, n + 1)]
    rest = {"argv": ["test", *flags, "--no-fail-fast", "--bins", "--test", "*", "--examples", "--", *args],
            "part": "unset"}
    doc = {"argv": ["test", *flags, "--no-fail-fast", "--doc", "--", *args], "part": "unset"}
    return [*parts, rest, doc]


class Run(unittest.TestCase):
    def run_helper(self, n: int | None, cli: list[str], fail: str = "", inherited: str | None = None,
                   home: str | None = None):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = Path(tmp.name)
        (t / "bin").mkdir()
        cargo = t / "bin" / "cargo"
        cargo.write_text(FAKE_CARGO)
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
        work = crate(t / "crate", n)
        env = {**os.environ, "PATH": f"{t / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(t / "log"), "FAKE_FAIL": fail}
        env.pop("MCP_GATEWAY_TEST_PART", None)
        if inherited is not None:
            env["MCP_GATEWAY_TEST_PART"] = inherited
        env.pop("MCP_GATEWAY_TEST_HOME_DIR", None)
        if home is not None:
            env["MCP_GATEWAY_TEST_HOME_DIR"] = home
        done = subprocess.run(["bash", str(HELPER), "run", *cli], cwd=work, env=env, capture_output=True, text=True)
        calls = [json.loads(line) for line in (t / "log").read_text().splitlines()] if (t / "log").exists() else []
        return done, calls, work

    def assert_sequence(self, calls: list[dict], want: list[dict], work: Path):
        self.assertEqual([{"argv": c["argv"], "part": c["part"]} for c in calls], want)
        self.assertEqual({c["cwd"] for c in calls}, {str(work.resolve())}, "every call runs in the crate it tests")

    def test_r1_all_phases_pass_in_order_with_exact_argv(self):
        done, calls, work = self.run_helper(3, ["--all-features", "--", "--skip", "x"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, expected(3, ["--all-features"], ["--skip", "x"]), work)

    def test_r2_flags_and_test_args_reach_every_call_unchanged(self):
        args = ["--skip", "a b", "--exact"]
        done, calls, work = self.run_helper(2, ["--all-features", "--locked", "--", *args])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, expected(2, ["--all-features", "--locked"], args), work)

    def test_r2b_a_bare_run_adds_nothing(self):
        done, calls, work = self.run_helper(2, ["--"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, expected(2, [], []), work)

    def test_r3_a_failed_part_runs_every_later_phase_and_fails_the_run(self):
        done, calls, work = self.run_helper(4, ["--"], fail="part:2")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assert_sequence(calls, expected(4, [], []), work)

    def test_r4_a_failed_rest_phase_still_runs_the_doctests_and_fails_the_run(self):
        done, calls, work = self.run_helper(2, ["--"], fail="rest")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assert_sequence(calls, expected(2, [], []), work)

    def test_r4b_a_failed_doc_phase_fails_the_run(self):
        done, calls, work = self.run_helper(2, ["--"], fail="doc")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assert_sequence(calls, expected(2, [], []), work)

    def test_r5_an_inherited_part_variable_reaches_no_rest_or_doc_call(self):
        done, calls, work = self.run_helper(3, ["--"], inherited="9")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, expected(3, [], []), work)

    def test_r6_n_and_the_working_directory_come_from_the_crate_not_the_helper(self):
        # The helper's own tree declares its real N; the crate under test declares 3.
        own = (ROOT / "scripts" / "dev" / "test-parts-build.rs").read_text()
        self.assertNotIn("const N: u32 = 3;", own, "the fixture must differ from the helper's own tree")
        done, calls, work = self.run_helper(3, ["--"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, expected(3, [], []), work)

    def test_r7a_a_run_without_the_separator_is_a_usage_error(self):
        done, calls, _ = self.run_helper(3, ["--all-features"])
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(calls, [])

    def test_r7b_a_crate_whose_build_script_declares_no_n_is_refused(self):
        done, calls, _ = self.run_helper(None, ["--"])
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("declares no const N", done.stderr)
        self.assertEqual(calls, [])

    def test_r7c_zero_parts_is_refused(self):
        done, calls, _ = self.run_helper(0, ["--"])
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual(calls, [])

    def test_r9_every_call_shares_one_private_home_that_the_run_removes(self):
        # Integration tests that resolve the gateway home refuse to run without a private one.
        for fail, rc in (("", 0), ("rest", 1)):
            with self.subTest(fail=fail or "none"):
                done, calls, work = self.run_helper(2, ["--"], fail=fail)
                self.assertEqual(done.returncode, rc, done.stderr)
                self.assert_sequence(calls, expected(2, [], []), work)
                homes = {c["home"] for c in calls}
                self.assertEqual(len(homes), 1, f"one home for the whole run, got {homes}")
                home = homes.pop()
                self.assertTrue(home and all(c["home_exists"] for c in calls), "every call sees an existing home")
                self.assertFalse(os.path.exists(home), "the run removes its home")

    def test_r10_a_home_the_caller_set_is_used_and_kept(self):
        given = TemporaryDirectory()
        self.addCleanup(given.cleanup)
        done, calls, work = self.run_helper(2, ["--"], home=given.name)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, expected(2, [], []), work)
        self.assertEqual({c["home"] for c in calls}, {given.name})
        self.assertTrue(os.path.isdir(given.name), "a home the caller set is not removed")


# The clippy mode's phase is the part each call carries: "part:K" for 1..N, "part:0" for the other targets at the
# shared floor, "part:unset" for the production lint.
FAKE_CLIPPY_CARGO = """#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
part = os.environ.get("MCP_GATEWAY_TEST_PART", "unset")
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"argv": argv, "cwd": os.getcwd(), "part": part}) + "\\n")
sys.exit(1 if "part:" + part in os.environ.get("FAKE_FAIL", "").split(",") else 0)
"""

# Flags that pick targets or a profile: the helper decides those, so a caller's are refused before cargo runs.
REFUSED = ["--all-targets", "--lib", "--bins", "--bin", "--bin=x", "--tests", "--test", "--test=x", "--benches",
           "--bench", "--bench=x", "--examples", "--example", "--example=x", "--profile", "--profile=test",
           "--release", "-r"]


def clippy_expected(n: int, flags: list[str], args: list[str]) -> list[dict]:
    """The exact call sequence of the clippy mode: the lib test target per part, every other target at part 0, then
    the production code with the part unset."""
    parts = [{"argv": ["clippy", *flags, "--lib", "--profile", "test", "--", *args], "part": str(k)}
             for k in range(1, n + 1)]
    floor = {"argv": ["clippy", *flags, "--all-targets", "--", *args], "part": "0"}
    production = {"argv": ["clippy", *flags, "--lib", "--bins", "--", *args], "part": "unset"}
    return [*parts, floor, production]


# GNU time's two uses in the helper: `-V` answers that it is GNU time, `-v -o FILE CMD...` runs CMD and writes its
# report, whose maximum resident set the helper logs. The fake reports 4242 kB and exits with CMD's status.
FAKE_GNU_TIME = """#!/usr/bin/env python3
import subprocess, sys
if sys.argv[1:] == ["-V"]:
    sys.exit(0)
assert sys.argv[1:3] == ["-v", "-o"], sys.argv
rc = subprocess.run(sys.argv[4:]).returncode
with open(sys.argv[3], "w") as report:
    report.write("\\tMaximum resident set size (kbytes): 4242\\n")
sys.exit(rc)
"""


class Clippy(unittest.TestCase):
    def run_clippy(self, n: int | None, cli: list[str], fail: str = "", inherited: str | None = None,
                   via_cargo_var: bool = False, gnu_time: bool = False, mktemp_fails: bool = False):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = Path(tmp.name)
        (t / "bin").mkdir()
        # Through CARGO the fake has another name, so a call that ignored CARGO would not reach it.
        cargo = t / "bin" / ("fake-cargo" if via_cargo_var else "cargo")
        cargo.write_text(FAKE_CLIPPY_CARGO)
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
        # A `time` first on PATH: the fake GNU time when a row asks for it, else one that fails `-V` as BSD time
        # does, so the helper finds no GNU time and every row runs the same on Linux and macOS.
        timer = t / "bin" / "time"
        timer.write_text(FAKE_GNU_TIME if gnu_time else "#!/bin/sh\nexit 1\n")
        timer.chmod(timer.stat().st_mode | stat.S_IEXEC)
        work = crate(t / "crate", n)
        env = {**os.environ, "PATH": f"{t / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(t / "log"), "FAKE_FAIL": fail}
        if mktemp_fails:
            # First on PATH, so the helper's mktemp is this one.
            (t / "bin" / "mktemp").write_text("#!/bin/sh\nexit 1\n")
            (t / "bin" / "mktemp").chmod(0o755)
        env.pop("MCP_GATEWAY_TEST_PART", None)
        env.pop("CARGO", None)
        if via_cargo_var:
            env["CARGO"] = str(cargo)
        if inherited is not None:
            env["MCP_GATEWAY_TEST_PART"] = inherited
        done = subprocess.run(["bash", str(HELPER), "clippy", *cli], cwd=work, env=env, capture_output=True, text=True)
        calls = [json.loads(line) for line in (t / "log").read_text().splitlines()] if (t / "log").exists() else []
        return done, calls, work

    def assert_sequence(self, calls: list[dict], want: list[dict], work: Path):
        self.assertEqual([{"argv": c["argv"], "part": c["part"]} for c in calls], want)
        self.assertEqual({c["cwd"] for c in calls}, {str(work.resolve())}, "every call lints the crate it was run in")

    def test_c1_every_phase_in_order_with_exact_argv_and_part(self):
        done, calls, work = self.run_clippy(3, ["--all-features", "--", "-D", "warnings"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, clippy_expected(3, ["--all-features"], ["-D", "warnings"]), work)

    def test_c2_flags_and_lint_args_reach_every_call_unchanged(self):
        flags = ["--no-default-features", "--features", "a b", "--target", "x86_64-pc-windows-gnu",
                 "--message-format=json"]
        args = ["-D", "warnings", "-W", "clippy::disallowed_methods", "--cap-lints", "warn"]
        done, calls, work = self.run_clippy(2, [*flags, "--", *args])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, clippy_expected(2, flags, args), work)

    def test_c3_a_failed_phase_runs_every_later_one_and_fails_the_run(self):
        for fail in ("part:1", "part:3", "part:0", "part:unset"):
            with self.subTest(fail=fail):
                done, calls, work = self.run_clippy(3, ["--"], fail=fail)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assert_sequence(calls, clippy_expected(3, [], []), work)

    def test_c4_an_inherited_part_reaches_no_call_the_helper_did_not_set(self):
        done, calls, work = self.run_clippy(3, ["--"], inherited="2")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, clippy_expected(3, [], []), work)

    def test_c5_a_target_or_profile_selector_is_refused_before_cargo(self):
        for flag in REFUSED:
            with self.subTest(flag=flag):
                done, calls, _ = self.run_clippy(3, ["--all-features", flag, "--", "-D", "warnings"])
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIn(flag.split("=")[0], done.stderr)
                self.assertEqual(calls, [])

    def test_c5b_a_refused_word_after_the_separator_is_a_lint_argument(self):
        done, calls, work = self.run_clippy(2, ["--", "--release"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, clippy_expected(2, [], ["--release"]), work)

    def test_c6_cargo_is_taken_from_the_cargo_variable(self):
        done, calls, work = self.run_clippy(2, ["--"], via_cargo_var=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_sequence(calls, clippy_expected(2, [], []), work)

    def test_c7_usage_and_n_errors_run_nothing(self):
        for n, cli, rc in ((3, ["--all-features"], 2), (None, ["--"], 1), (0, ["--"], 1)):
            with self.subTest(n=n, cli=cli):
                done, calls, _ = self.run_clippy(n, cli)
                self.assertEqual(done.returncode, rc, done.stderr)
                self.assertEqual(calls, [])

    def test_c8_each_phase_peak_is_logged_only_when_gnu_time_exists(self):
        for gnu_time in (True, False):
            for fail, rc in (("", 0), ("part:2", 1)):
                with self.subTest(gnu_time=gnu_time, fail=fail or "none"):
                    done, calls, work = self.run_clippy(3, ["--all-features", "--", "-D", "warnings"], fail=fail,
                                                        gnu_time=gnu_time)
                    self.assertEqual(done.returncode, rc, done.stderr)
                    self.assert_sequence(calls, clippy_expected(3, ["--all-features"], ["-D", "warnings"]), work)
                    self.assertNotIn("max_rss_kb", done.stdout, "stdout stays the lint's own")
                    logged = [line for line in done.stderr.splitlines() if line.startswith("lib-parts: clippy phase")]
                    want = [f"lib-parts: clippy phase {label} max_rss_kb=4242 rc={int(f'part:{label}' == fail)}"
                            for label in ("1", "2", "3", "0", "unset")] if gnu_time else []
                    self.assertEqual(logged, want)

    def test_c8b_no_report_file_runs_each_phase_untimed_with_its_status(self):
        # With no report file the phases run as without GNU time.
        for fail, rc in (("", 0), ("part:2", 1)):
            with self.subTest(fail=fail or "none"):
                done, calls, work = self.run_clippy(3, ["--"], fail=fail, gnu_time=True, mktemp_fails=True)
                self.assertEqual(done.returncode, rc, done.stderr)
                self.assert_sequence(calls, clippy_expected(3, [], []), work)
                self.assertNotIn("max_rss_kb", done.stderr)

    def test_c9_count_prints_the_crates_n_and_refuses_what_every_mode_refuses(self):
        # The clock self-test counts its builds with this; it must agree with the phases the clippy mode runs.
        for n, rc, out in ((3, 0, "3\n"), (None, 1, ""), (0, 1, "")):
            with self.subTest(n=n):
                tmp = TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                work = crate(Path(tmp.name) / "crate", n)
                done = subprocess.run(["bash", str(HELPER), "count"], cwd=work, capture_output=True,
                                      text=True)
                self.assertEqual((done.returncode, done.stdout), (rc, out), done.stderr)


PACKAGED = ROOT / "scripts" / "ci" / "packaged-tests.sh"
SKIPS = ["--skip", "a_real_sdk_job_outlives_the_gateway_and_its_owner_reads_the_result", "--skip", "mik_7479_full_burst"]

# The packaged script also asks cargo to package the crate and for its version: `package` writes a crate whose build
# script declares N=2, `metadata` names its version; every `test` call is recorded and judged as FAKE_CARGO does.
FAKE_PACKAGING_CARGO = FAKE_CARGO.replace('argv = sys.argv[1:]\n', '''argv = sys.argv[1:]
if argv[:1] == ["package"]:
    import io, tarfile
    out = os.path.join(os.environ["CARGO_TARGET_DIR"], "package")
    os.makedirs(out, exist_ok=True)
    data = b"const N: u32 = 2;\\nfn main() {}\\n"
    with tarfile.open(os.path.join(out, "mcp-gateway-1.2.3.crate"), "w:gz") as tar:
        info = tarfile.TarInfo("mcp-gateway-1.2.3/scripts/dev/test-parts-build.rs")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    sys.exit(0)
if argv[:1] == ["metadata"]:
    print(json.dumps({"packages": [{"name": "mcp-gateway", "version": "1.2.3"}]}))
    sys.exit(0)
''')


class PackagedRun(unittest.TestCase):
    def run_packaged(self, fail: str = ""):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = Path(tmp.name)
        (t / "bin").mkdir()
        cargo = t / "bin" / "cargo"
        cargo.write_text(FAKE_PACKAGING_CARGO)
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
        env = {**os.environ, "PATH": f"{t / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(t / "log"),
               "FAKE_FAIL": fail, "CARGO_TARGET_DIR": str(t / "target")}
        env.pop("MCP_GATEWAY_TEST_PART", None)
        done = subprocess.run(["bash", str(PACKAGED), "run"], cwd=ROOT, env=env, capture_output=True, text=True)
        calls = [json.loads(line) for line in (t / "log").read_text().splitlines()] if (t / "log").exists() else []
        return done, [c for c in calls if c["argv"][:1] == ["test"]]

    def test_r8_the_packaged_run_goes_through_the_helper_from_the_checkout(self):
        # The crate ships no tests, so the suite after a merge runs where they are: this checkout, with its N parts.
        done, calls = self.run_packaged()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([{"argv": c["argv"], "part": c["part"]} for c in calls],
                         expected(self.checkout_parts(), ["--all-features", "--locked"], SKIPS))
        self.assertEqual({Path(c["cwd"]).resolve() for c in calls}, {ROOT.resolve()})

    def checkout_parts(self) -> int:
        done = subprocess.run(["bash", str(HELPER), "count"], cwd=ROOT, capture_output=True, text=True, check=True)
        return int(done.stdout)

    def test_r8b_a_failed_packaged_part_runs_every_later_phase_and_fails_the_job(self):
        done, calls = self.run_packaged(fail="part:1")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertEqual([{"argv": c["argv"], "part": c["part"]} for c in calls],
                         expected(self.checkout_parts(), ["--all-features", "--locked"], SKIPS))


if __name__ == "__main__":
    unittest.main()
