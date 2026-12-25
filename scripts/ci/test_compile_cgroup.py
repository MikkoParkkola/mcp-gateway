#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Section C, G1-G15 (G10 is split into a-d): RED rows for compile-cgroup.sh.

Plain temporary files model cgroupfs. PATH wrappers supply files at mkdir,
observe external reads, and remove the pseudo-files at rmdir as cgroupfs would.
They also redirect the two report-only /proc paths, without adding gate knobs.
The child really execs, receives signals, and records its pid and arguments.
No real cgroup or sudo is used. Kernel movement/killing remains runner-level.
"""

from __future__ import annotations

import faulthandler
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
from compile_cgroup_fixtures import CHILD, WRAPPER

SCRIPT = Path(__file__).resolve().with_name("compile-cgroup.sh")


# Bash cannot trap a signal that was ignored when it started, and a shell starts an `&` job with SIGINT ignored (nohup
# does the same to SIGHUP). Without this reset every signal row's result depends on how the suite was launched: all
# four copies run as background jobs failed the SIGINT rows, the same rows passed in the foreground.
def default_signals():
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, signal.SIG_DFL)


MIB = 1024 * 1024
# How long a row waits for something that must happen. A hang guard, never the property under test: one gate run takes
# about a second and starts some twenty processes, which a busy runner has stretched past ten seconds.
HANG_S = 120
KEYS = (
    "cgroup", "page_size", "swap_out_mib", "swap_in_mib", "peak_mib",
    "leftovers", "cmd_status", "verdict", "swap_free_mib", "psi_some_avg10",
    "psi_full_avg10", "memstat_pswpin", "memstat_pswpout",
)


def vmstat(pswpin=101, pswpout=211):
    return "nr_free_pages 123\n" + "".join(
        f"{key} {value}\n" for key, value in (("pswpin", pswpin), ("pswpout", pswpout))
        if value is not None
    )


def kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # macOS answers EPERM, not ESRCH, for a group whose members have all ended but are not reaped yet.
        if sys.platform != "darwin":
            raise
        listed = subprocess.run(["ps", "-A", "-o", "pgid=", "-o", "stat="],
                                capture_output=True, text=True, check=True).stdout
        members = [line.split() for line in listed.splitlines()]
        if any(int(group) == pgid and not stat.startswith("Z") for group, stat in members):
            raise


class Fixture:
    def __init__(self, directory, row, note_wait, **overrides):
        self.row = row
        self.note_wait = note_wait
        self.base = Path(directory)
        self.root = self.base / "cgroups"
        self.root.mkdir()
        self.cfg = dict(before=vmstat(), after=vmstat(), peak=7000 * MIB,
                        page_size="4096", getconf="4096", controllers="cpu memory io\n",
                        kill_exists=True, peak_exists=True, move_fails=False, create_fails=False,
                        setup_delay=False, subtree=None, subtree_fails=False,
                        kill_fails=False, procs_fails=False,
                        remove_fails=False, leftovers=2, empty_after=1, status=0,
                        mode="normal", signal_status=None,
                        memstat="anon 4096\nfile 8192\npswpin 17\npswpout 23\n",
                        meminfo="SwapTotal: 8388608 kB\nSwapFree: 4194304 kB\n",
                        pressure="some avg10=0.25 avg60=0.00 avg300=0.00 total=1\n"
                                 "full avg10=0.10 avg60=0.00 avg300=0.00 total=1\n")
        self.cfg.update(overrides)
        if self.cfg["setup_delay"]:
            self.cfg["setup_poll"] = note_wait("setup release poll sleep", 0.01)
            # Past the hang budget, which ends the suite without its cleanups: the held setup then ends by itself.
            self.cfg["setup_limit"] = note_wait("setup release limit", 5 * HANG_S)
        if self.cfg["mode"] in ("signal", "descendant"):
            self.cfg["child_poll"] = note_wait("child poll sleep", 0.01)
        if self.cfg["mode"] == "descendant":
            # Outlives every bound of its row: a grandchild that ended by itself would look like one the gate stopped.
            self.cfg["grandchild_sleep"] = note_wait("grandchild sleep", 3 * HANG_S)
        names = ("mkdir", "rmdir", "tee", "cat", "awk", "sed", "grep", "wc", "head", "tail", "cut", "getconf")
        self.cfg["real"] = {name: shutil.which(name) for name in names}
        (self.base / "config.json").write_text(json.dumps(self.cfg))
        (self.base / "vmstat").write_text(self.cfg["before"])
        (self.base / "events").write_text("")
        for name in ("meminfo", "pressure"):
            if self.cfg[name] is not None:
                (self.base / name).write_text(self.cfg[name])
        (self.root / "cgroup.controllers").write_text("cpu memory io\n")
        (self.root / "memory.peak").write_text(str(7000 * MIB))
        if self.cfg["subtree"] is not None:
            (self.root / "cgroup.subtree_control").write_text(self.cfg["subtree"])
        if self.cfg["create_fails"]:
            self.root.chmod(0o500)
        bin_dir = self.base / "bin"
        bin_dir.mkdir()
        for name in (*names, "sudo"):
            path = bin_dir / name
            path.write_text(f"#!{sys.executable}\n" + WRAPPER)
            path.chmod(0o755)
        (self.base / "child.py").write_text(CHILD)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("MEM_")}
        self.env.update(PATH=str(bin_dir) + os.pathsep + os.environ["PATH"], CG_FIXTURE=str(self.base),
                        MEM_VMSTAT=str(self.base / "vmstat"), MEM_CGROUP_ROOT=str(self.root),
                        MEM_SUDO="")
        self.set_wait("MEM_KILL_WAIT_S", "1")
        self.set_wait("MEM_POLL_S", "0.02")
        if self.cfg["page_size"] is not None:
            self.env["MEM_PAGESIZE"] = str(self.cfg["page_size"])
        self.proc = None
        self.timed_out = False

    def set_wait(self, name, value):
        self.env[name] = self.note_wait(name, value)

    def start(self, script=SCRIPT, args=(), no_command=False):
        command = [] if no_command else [sys.executable, str(self.base / "child.py"), *args]
        self.started = time.monotonic()
        self.proc = subprocess.Popen(["bash", str(script), *command], env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, start_new_session=True, preexec_fn=default_signals)

    # A hang guard only, never the property under test: a gate that never returns still fails it, a slow runner does not.
    def finish(self, timeout=HANG_S):
        timeout = self.note_wait("subprocess timeout", timeout)
        try:
            stdout, stderr = self.proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.timed_out = True
            print(f"compile-cgroup timeout {self.row}: command {shlex.join(self.proc.args)}; "
                  f"bound {timeout:.2f}s", file=sys.stderr, flush=True)
            self.stop()
            stdout, stderr = self.proc.communicate()
        self.elapsed = time.monotonic() - self.started
        return subprocess.CompletedProcess(self.proc.args, self.proc.returncode, stdout, stderr)

    def run(self, **kwargs):
        self.start(**kwargs)
        return self.finish()

    def stop(self):
        # Job control puts CMD in a separate group from the gate. Always reap
        # that group too, including when a deliberately broken gate times out.
        marker = self.base / "command.json"
        if marker.exists():
            kill_group(json.loads(marker.read_text())["pid"])
        if self.proc is not None:
            kill_group(self.proc.pid)
            self.proc.communicate()
        self.root.chmod(0o700)

    def events(self):
        return (self.base / "events").read_text().splitlines()


class KillGroup(unittest.TestCase):
    def test_a_group_that_ended_unreaped_is_gone(self):
        ended = subprocess.Popen(["true"], start_new_session=True)
        self.addCleanup(ended.wait)
        os.waitid(os.P_PID, ended.pid, os.WEXITED | os.WNOWAIT)
        kill_group(ended.pid)

    def test_a_refusal_for_a_live_group_is_raised(self):
        live = subprocess.Popen(["sleep", str(HANG_S)], start_new_session=True)
        self.addCleanup(live.wait)
        self.addCleanup(live.kill)
        with mock.patch.object(os, "killpg", side_effect=PermissionError), self.assertRaises(PermissionError):
            kill_group(live.pid)


class CompileCgroup(unittest.TestCase):
    def setUp(self):
        self.row_started = time.monotonic()
        self.waits = []
        # A row that never returns (one pre-fix run sat 57 minutes in a signal row, its cleanup never reached) prints
        # every thread's stack and ends the suite instead of holding the runner until the job timeout. Registered
        # first, so it is cancelled last and still covers the fixture cleanups. Every fixture starts it afresh, so a
        # row of many gate runs (fourteen in G6) is not ended for being long on a busy runner.
        self.arm_hang_budget()
        self.addCleanup(faulthandler.cancel_dump_traceback_later)
        # Cleanups run in reverse order, so report after fixture cleanup, even
        # when the test or a later cleanup fails.
        self.addCleanup(self.report_timing)

    def arm_hang_budget(self):
        faulthandler.dump_traceback_later(self.note_wait("hang budget per gate run", 4 * HANG_S), exit=True)

    def note_wait(self, name, value):
        entry = f"{name}={value!r}s"
        if entry not in self.waits:
            self.waits.append(entry)
        return value

    def report_timing(self):
        elapsed = time.monotonic() - self.row_started
        print(f"compile-cgroup row {self._testMethodName}: {elapsed:.2f}s; "
              f"waits: {', '.join(self.waits) or 'none'}", file=sys.stderr, flush=True)

    def fixture(self, **kwargs):
        self.arm_hang_budget()
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        fixture = Fixture(temporary.name, self._testMethodName, self.note_wait, **kwargs)
        self.addCleanup(fixture.stop)
        return fixture

    def record(self, fixture, done):
        self.assertFalse(fixture.timed_out, "gate exceeded the fixture timeout")
        lines = [line for line in (done.stdout + done.stderr).splitlines()
                 if line.startswith("compile-cgroup:")]
        self.assertEqual(len(lines), 1, "expected exactly one compile-cgroup: record")
        fields = lines[0].split()[1:]
        self.assertTrue(all(re.fullmatch(r"[a-z0-9_]+=[^\s=]+", field) for field in fields),
                        "record fields must be key=value")
        self.assertEqual(tuple(field.split("=", 1)[0] for field in fields), KEYS,
                         "record keys must match D2 exactly, in order")
        return dict(field.split("=", 1) for field in fields)

    def outcome(self, fixture, done, status=0, rule=None):
        self.assertEqual(done.returncode, status, f"expected gate exit {status}: {done.stdout}{done.stderr}")
        record = self.record(fixture, done)
        self.assertEqual(record["cgroup"], "own")
        self.assertEqual(record["cmd_status"], str(fixture.cfg["status"]))
        if rule is None:
            self.assertEqual(record["verdict"], "pass")
        else:
            self.assertNotEqual(record["verdict"], "pass")
            self.assertIn(rule, record["verdict"], f"verdict must identify {rule}")
        return record

    def assert_cleanup_order(self, fixture):
        events = fixture.events()
        self.assertIn("cmd:return", events, "CMD did not run to completion")
        events = events[events.index("cmd:return") + 1:]
        for expected in ("read:procs:before-kill", "kill:1", "empty",
                         "read:vmstat:after-kill", "read:peak:after-kill", "rmdir"):
            self.assertIn(expected, events, f"cleanup did not record {expected}")
        count, kill, empty, counters, peak, remove = (
            events.index(event) for event in ("read:procs:before-kill", "kill:1", "empty",
                                             "read:vmstat:after-kill", "read:peak:after-kill", "rmdir")
        )
        self.assertLess(count, kill)
        self.assertLess(kill, empty)
        self.assertLess(empty, min(counters, peak))
        self.assertLess(max(counters, peak), remove)
        self.assertNotIn("read:vmstat:before-kill", events, "final counters were read before killing leftovers")
        self.assertNotIn("read:peak:before-kill", events, "peak was read before killing leftovers")
        self.assertFalse(list(fixture.root.glob("covpart-*")), "cgroup was not removed")

    def test_G1_swap_out_one_page_boundary(self):
        for growth, status in ((65535, 0), (65536, 1)):
            with self.subTest(pages=growth):
                fixture = self.fixture(after=vmstat(pswpout=211 + growth))
                record = self.outcome(fixture, fixture.run(), status, "swap_out" if status else None)
                self.assertEqual(record["swap_out_mib"], str(growth * 4096 // MIB))
                self.assertEqual(record["swap_in_mib"], "0")

    def test_G2_swap_in_one_page_boundary(self):
        for growth, status in ((65535, 0), (65536, 1)):
            with self.subTest(pages=growth):
                fixture = self.fixture(after=vmstat(pswpin=101 + growth))
                record = self.outcome(fixture, fixture.run(), status, "swap_in" if status else None)
                self.assertEqual(record["swap_in_mib"], str(growth * 4096 // MIB))
                self.assertEqual(record["swap_out_mib"], "0")

    def test_G3_eight_kib_pages(self):
        for counter in ("pswpout", "pswpin"):
            for growth, status in ((32767, 0), (32768, 1)):
                with self.subTest(counter=counter, pages=growth):
                    values = dict(pswpout=211, pswpin=101)
                    values[counter] += growth
                    fixture = self.fixture(page_size="8192", after=vmstat(**values))
                    rule = "swap_out" if counter == "pswpout" else "swap_in"
                    record = self.outcome(fixture, fixture.run(), status, rule if status else None)
                    self.assertEqual(record["page_size"], "8192")
                    self.assertEqual(record[rule + "_mib"], str(growth * 8192 // MIB))

    def test_G4_peak_one_byte_boundary(self):
        for peak, status in ((14000 * MIB, 0), (14000 * MIB + 1, 1)):
            with self.subTest(bytes=peak):
                fixture = self.fixture(peak=peak)
                record = self.outcome(fixture, fixture.run(), status, "peak" if status else None)
                self.assertEqual(record["peak_mib"], "14000")

    def test_G5_zero_counters_and_growth_pass(self):
        fixture = self.fixture(before=vmstat(0, 0), after=vmstat(0, 0))
        record = self.outcome(fixture, fixture.run())
        self.assertEqual((record["swap_out_mib"], record["swap_in_mib"]), ("0", "0"))

    def test_G6_invalid_deciding_readings_fail_closed(self):
        cases = []
        for counter, field in (("pswpout", "swap_out_mib"), ("pswpin", "swap_in_mib")):
            for phase in ("before", "after"):
                for label, value in (("absent", None), ("non-numeric", "invalid")):
                    cases.append((f"{counter} {phase} {label}", {phase: vmstat(**{counter: value})},
                                  field, counter))
        cases.extend((
            ("page size absent", dict(page_size=None, getconf=None), "page_size", "page_size"),
            ("page size non-numeric", dict(page_size="invalid"), "page_size", "page_size"),
            ("page size zero", dict(page_size="0"), "page_size", "page_size"),
            ("peak absent", dict(peak=None), "peak_mib", "peak"),
            ("peak non-numeric", dict(peak="invalid"), "peak_mib", "peak"),
            ("peak zero", dict(peak=0), "peak_mib", "peak"),
        ))
        for label, changes, field, rule in cases:
            with self.subTest(reading=label):
                fixture = self.fixture(**changes)
                done = fixture.run()
                self.assertNotEqual(done.returncode, 0, f"{label} must fail closed")
                record = self.record(fixture, done)
                self.assertEqual(record[field], "na")
                self.assertIn(rule, record["verdict"], f"verdict must name {rule}")

    def test_G7_unusable_cgroup_never_runs_command(self):
        for label, changes in (
            ("creation", dict(create_fails=True)),
            ("memory controller", dict(controllers="cpu io\n")),
            ("kill file", dict(kill_exists=False)),
            ("child move", dict(move_fails=True)),
        ):
            with self.subTest(failure=label):
                fixture = self.fixture(**changes)
                done = fixture.run()
                self.assertFalse((fixture.base / "command.json").exists(), "unmeasured CMD ran")
                self.assertNotEqual(done.returncode, 0, f"{label} failure must reject the cgroup")
                record = self.record(fixture, done)
                self.assertEqual(record["cgroup"], "inconclusive")
                self.assertNotEqual(record["verdict"], "pass")

    def test_G8_child_moves_itself_then_execs(self):
        fixture = self.fixture()
        done = fixture.run()
        marker = fixture.base / "command.json"
        self.assertTrue(marker.exists(), "CMD did not report its pid")
        command = json.loads(marker.read_text())
        self.assertEqual(command["moved"].split(), [str(command["pid"])])
        self.assertNotEqual(command["pid"], fixture.proc.pid)
        self.assertNotIn(str(fixture.proc.pid), command["moved"].split())
        self.assertTrue(any(re.fullmatch(rf"create:covpart-{fixture.proc.pid}(?:-[0-9a-f]{{8}})?", event)
                            for event in fixture.events()))
        self.outcome(fixture, done)

    def test_G9_command_status_is_preserved(self):
        fixture = self.fixture(status=7)
        done = fixture.run()
        self.assertEqual(done.returncode, 7, "CMD exit 7 must be returned unchanged")
        record = self.record(fixture, done)
        self.assertEqual(record["cmd_status"], "7")
        self.assertNotEqual(record["verdict"], "pass")
        self.assert_cleanup_order(fixture)

    def test_G10a_kill_drain_read_remove_order(self):
        fixture = self.fixture(after=vmstat(pswpin=357, pswpout=723), peak=8123 * MIB)
        done = fixture.run()
        self.assert_cleanup_order(fixture)
        record = self.outcome(fixture, done)
        self.assertEqual((record["swap_in_mib"], record["swap_out_mib"], record["peak_mib"]),
                         ("1", "2", "8123"))
        self.assertEqual(record["leftovers"], "2")

    def test_G10b_never_empty_has_bounded_wait(self):
        fixture = self.fixture(empty_after=None)
        fixture.start()
        done = fixture.finish()
        # The bound is the hang guard: this row proves on the real clock that the gate gives up. That it gives up at
        # MEM_KILL_WAIT_S and not at its own default is R11's, on a clock the row owns: a busy runner can spend the
        # few seconds between the two on starting processes alone.
        self.assertFalse(fixture.timed_out, "gate never gave up on a cgroup that never empties")
        self.assertNotEqual(done.returncode, 0, "a cgroup that never empties must fail")
        self.assertIn("could not be emptied within 1 seconds", done.stdout + done.stderr)
        record = self.record(fixture, done)
        self.assertNotEqual(record["verdict"], "pass")
        self.assertEqual(record["leftovers"], "2")
        self.assertIn("kill:1", fixture.events())

    def test_G10c_removal_failure_is_reported(self):
        fixture = self.fixture(remove_fails=True)
        done = fixture.run()
        self.assertNotEqual(done.returncode, 0, "cgroup removal failure must fail the gate")
        self.assertRegex(done.stdout + done.stderr, r"(?i)(remov[^\n]*(fail|cannot|could not)|"
                         r"(fail|cannot|could not)[^\n]*remov)")
        record = self.record(fixture, done)
        self.assertNotEqual(record["verdict"], "pass")
        self.assertIn("rmdir", fixture.events())
        self.assertTrue(list(fixture.root.glob("covpart-*/child")))

    def test_G10d_waits_for_third_poll(self):
        fixture = self.fixture(empty_after=3, leftovers=3)
        # Counts polls, not seconds: with the fixture's 1 s a busy runner fits only two polls before the deadline.
        fixture.set_wait("MEM_KILL_WAIT_S", str(HANG_S))
        done = fixture.run()
        self.assertIn("poll:3", fixture.events(), "gate did not wait for the third process-list poll")
        self.assert_cleanup_order(fixture)
        record = self.outcome(fixture, done)
        self.assertEqual(record["leftovers"], "3")

    def test_G11_exact_record_and_unreadable_fields(self):
        cases = [("all readable", {}, None)]
        for field, changes in (
            ("swap_free_mib", dict(meminfo=None)),
            ("psi_some_avg10", dict(pressure="full avg10=0.10 avg60=0 avg300=0 total=1\n")),
            ("psi_full_avg10", dict(pressure="some avg10=0.25 avg60=0 avg300=0 total=1\n")),
            ("memstat_pswpin", dict(memstat="pswpout 23\n")),
            ("memstat_pswpout", dict(memstat="pswpin 17\n")),
        ):
            cases.append((field, changes, field))
        cases.append(("deciding peak", dict(peak=None), "peak_mib"))
        expected = dict(zip(KEYS[-5:], ("4096", "0.25", "0.10", "17", "23")))
        for label, changes, missing in cases:
            with self.subTest(reading=label):
                fixture = self.fixture(**changes)
                deciding = missing == "peak_mib"
                record = self.outcome(fixture, fixture.run(), 1 if deciding else 0,
                                      "peak" if deciding else None)
                self.assertEqual(record["leftovers"], "2")
                for field, value in expected.items():
                    if field == missing:
                        self.assertEqual(record[field], "na")
                    elif field.startswith("psi_"):
                        self.assertRegex(record[field], r"^[0-9]+(?:\.[0-9]+)?$")
                        self.assertEqual(float(record[field]), float(value))
                    else:
                        self.assertEqual(record[field], value)
                if missing:
                    self.assertEqual(record[missing], "na")

    def test_G12_term_and_int_reach_child_and_report(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=sig.name):
                fixture = self.fixture(mode="signal")
                fixture.start()
                self.wait_for(fixture, "ready")
                os.kill(fixture.proc.pid, sig)  # Only the gate; never broadcast to the child.
                done = fixture.finish()
                marker = fixture.base / "signal"
                self.assertTrue(marker.exists(), f"child did not receive {sig.name}")
                self.assertEqual(marker.read_text(), sig.name)
                self.assertEqual(done.returncode, 128 + sig)
                record = self.record(fixture, done)
                self.assertEqual(record["cmd_status"], str(128 + sig))
                self.assert_cleanup_order(fixture)

    def test_G13_sigkill_still_reports_and_cleans(self):
        fixture = self.fixture(mode="kill")
        done = fixture.run()
        self.assertNotEqual(done.returncode, 0, "SIGKILL of CMD must not pass")
        self.assertEqual(done.returncode, 128 + signal.SIGKILL)
        record = self.record(fixture, done)
        self.assertEqual(record["cmd_status"], str(128 + signal.SIGKILL))
        self.assert_cleanup_order(fixture)

    def test_G14_threshold_constants_control_decisions(self):
        for name, original, replacement, changes, rule in (
            ("SWAP_LIMIT_MIB", 256, 128, dict(after=vmstat(pswpout=211 + 200 * MIB // 4096)), "swap_out"),
            ("PEAK_LIMIT_MIB", 14000, 13000, dict(peak=13500 * MIB), "peak"),
        ):
            with self.subTest(constant=name):
                fixture = self.fixture(**changes)
                source = SCRIPT.read_text()
                pattern = rf"(?m)^(\s*(?:(?:readonly|declare -r)\s+)?{name}=)[\"']?{original}[\"']?(?=\s|$)"
                patched, count = re.subn(pattern, rf"\g<1>{replacement}", source)
                self.assertEqual(count, 1, f"expected one {name}={original} shell constant assignment")
                copy = fixture.base / "patched-gate.sh"
                copy.write_text(patched)
                self.outcome(fixture, fixture.run(script=copy), 1, rule)

    def test_G15_arguments_and_usage(self):
        with self.subTest(case="no CMD"):
            fixture = self.fixture()
            done = fixture.run(no_command=True)
            self.assertEqual(done.returncode, 2, "no CMD must exit 2")
            self.assertRegex(done.stdout + done.stderr, r"(?i)usage:")
        with self.subTest(case="literal argv"):
            fixture = self.fixture()
            done = fixture.run(args=("argument with spaces", ""))
            marker = fixture.base / "command.json"
            self.assertTrue(marker.exists(), "CMD did not receive its arguments")
            self.assertEqual(json.loads(marker.read_text())["argv"], ["argument with spaces", ""])
            self.outcome(fixture, done)

    def sudo_calls(self, fixture):
        return [json.loads(line) for line in (fixture.base / "sudo.jsonl").read_text().splitlines()]

    def wait_for(self, fixture, marker):
        self.wait_until(fixture, marker, (fixture.base / marker).exists)

    def wait_until(self, fixture, what, reached):
        deadline = time.monotonic() + self.note_wait(f"{what} wait", HANG_S)
        poll = self.note_wait(f"{what} poll sleep", 0.01)
        while not (done := reached()) and time.monotonic() < deadline:
            if fixture.proc.poll() is not None:
                done = reached()
                break
            time.sleep(poll)
        self.assertTrue(done, f"fixture never reached {what}")

    def gate_sleeps(self, fixture):
        """Whether the kernel shows the gate asleep: blocked in a system call, not running or waiting for a core."""
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(fixture.proc.pid)], capture_output=True, text=True)
        return state.stdout.strip().startswith("S")

    def shell_hook(self, fixture, source, poll=None):
        if poll is not None:
            fixture.env["CG_HOOK_POLL_S"] = self.note_wait("shell hook poll sleep", poll)
        hook = fixture.base / "hook.sh"
        # Old privileged bash invocations also inherit BASH_ENV. Only the
        # initial gate should run the scheduling hook.
        hook.write_text('if [[ ${CG_HOOK_DONE:-} != 1 ]]; then\n'
                        'export CG_HOOK_DONE=1\n' + source + '\nfi\n')
        fixture.env["BASH_ENV"] = str(hook)

    def test_R1_sudo_only_fixed_commands(self):
        fixture = self.fixture()
        fixture.env["MEM_SUDO"] = "sudo"
        self.outcome(fixture, fixture.run())
        calls = self.sudo_calls(fixture)
        self.assertEqual({call[0] for call in calls}, {"mkdir", "tee", "rmdir"})
        for call in calls:
            self.assertEqual(len(call), 2, f"privileged argv must be a fixed command and path: {call}")
            self.assertIn(call[0], ("mkdir", "tee", "rmdir"))
            self.assertTrue(Path(call[1]).is_relative_to(fixture.root))

    def test_R2_enable_memory_through_sudo_tee(self):
        fixture = self.fixture(subtree="cpu io\n")
        fixture.env["MEM_SUDO"] = "sudo"
        self.outcome(fixture, fixture.run())
        target = fixture.root / "cgroup.subtree_control"
        self.assertEqual(target.read_text(), "+memory\n")
        self.assertIn(["tee", str(target)], self.sudo_calls(fixture))

    def test_R3_failed_delegation_never_runs_command(self):
        fixture = self.fixture(subtree="cpu io\n", subtree_fails=True)
        fixture.env["MEM_SUDO"] = "sudo"
        done = fixture.run()
        self.assertFalse((fixture.base / "command.json").exists(), "CMD ran after delegation write failure")
        self.assertNotEqual(done.returncode, 0)
        record = self.record(fixture, done)
        self.assertEqual(record["cgroup"], "inconclusive")
        self.assertEqual(record["cmd_status"], "na")
        self.assertIn(["tee", str(fixture.root / "cgroup.subtree_control")], self.sudo_calls(fixture))

    def test_R4_stale_pid_group_does_not_collide(self):
        fixture = self.fixture()
        fixture.env["CG_REAL_MKDIR"] = fixture.cfg["real"]["mkdir"]
        self.shell_hook(fixture, '"$CG_REAL_MKDIR" "$MEM_CGROUP_ROOT/covpart-$$"')
        self.outcome(fixture, fixture.run())
        self.assertTrue((fixture.root / f"covpart-{fixture.proc.pid}").is_dir())
        self.assertTrue(any(re.fullmatch(rf"create:covpart-{fixture.proc.pid}-[0-9a-f]{{8}}", event)
                            for event in fixture.events()), "group lacks its per-run eight-hex suffix")

    def test_R5_signal_during_setup_never_starts_command(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(signal=sig.name):
                fixture = self.fixture(setup_delay=True)
                fixture.start()
                # Setup stands still in mkdir until the signal is sent, however long this process waits for a core.
                self.wait_for(fixture, "setup-ready")
                os.kill(fixture.proc.pid, sig)
                (fixture.base / "setup-release").touch()
                done = fixture.finish()
                self.assertFalse((fixture.base / "command.json").exists(), "CMD ran after setup was interrupted")
                record = self.record(fixture, done)
                self.assertEqual(record["cmd_status"], "na")
                self.assertEqual(done.returncode, 128 + sig)
                self.assertFalse(list(fixture.root.glob("covpart-*")), "interrupted setup leaked its cgroup")

    def test_R6_signal_at_reap_keeps_status_seven(self):
        fixture = self.fixture(mode="signal", signal_status=7)
        self.shell_hook(fixture, r'''
wait() {
  if [[ ${reap_hook_done:-} != 1 ]]; then
    reap_hook_done=1
    while [[ ! -e $CG_FIXTURE/ready ]]; do sleep "$CG_HOOK_POLL_S"; done
    kill -TERM "$$"
    builtin wait "$@"
    local status=$?
    # Deliver a second TERM precisely at the reap/return boundary. This
    # makes the race deterministic without substituting a fake child status.
    kill -TERM "$$"
    return "$status"
  fi
  printf 'wait:repeated\n' >> "$CG_FIXTURE/events"
  builtin wait "$@"
}
''', poll="0.01")
        done = fixture.run()
        self.assertEqual((fixture.base / "signal").read_text(), "SIGTERM")
        self.assertEqual(done.returncode, 7, "a TERM at reap must preserve CMD exit 7")
        self.assertEqual(self.record(fixture, done)["cmd_status"], "7")
        self.assertIn("wait:repeated", fixture.events(), "a trapped signal must retry the cached child status")

    def test_R7_term_reaches_grandchild(self):
        fixture = self.fixture(mode="descendant")
        # The kill wait and the grandchild's own life are both far past the bound: a cleanup that waits out either one
        # fails, and a correct one, about a second long, has a minute.
        bound = HANG_S / 2
        fixture.set_wait("MEM_KILL_WAIT_S", str(3 * HANG_S))
        fixture.start()
        self.wait_for(fixture, "ready")
        grandchild = int((fixture.base / "grandchild").read_text())
        started = time.monotonic()
        os.kill(fixture.proc.pid, signal.SIGTERM)
        done = fixture.finish()
        self.assertFalse(fixture.timed_out, "gate hung on the unsignalled grandchild")
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, bound,
                        f"signal cleanup waited on the kill wait: took {elapsed:.2f}s, bound {bound:.2f}s")
        with self.assertRaises(ProcessLookupError, msg="grandchild survived TERM to the gate"):
            os.kill(grandchild, 0)
        self.assertEqual(done.returncode, 128 + signal.SIGTERM)
        self.assertEqual(self.record(fixture, done)["cmd_status"], str(128 + signal.SIGTERM))

    def test_R8_peak_required_before_command(self):
        fixture = self.fixture(peak_exists=False)
        done = fixture.run()
        self.assertFalse((fixture.base / "command.json").exists(), "CMD ran without memory.peak")
        self.assertNotEqual(done.returncode, 0)
        record = self.record(fixture, done)
        self.assertEqual(record["cgroup"], "inconclusive")
        self.assertEqual(record["cmd_status"], "na")

    def assert_invalid_duration(self, name):
        for value in ("invalid", "0", "-0.1", ""):
            with self.subTest(value=value):
                fixture = self.fixture()
                fixture.set_wait(name, value)
                done = fixture.run()
                self.assertEqual(done.returncode, 2, f"{name}={value!r} must be a usage error")
                self.assertFalse((fixture.base / "command.json").exists(), "CMD ran with an invalid duration")
                self.assertIn(name, done.stderr)
                self.assertIn("usage:", done.stderr)

    def test_R9_invalid_kill_wait_is_usage_error(self):
        self.assert_invalid_duration("MEM_KILL_WAIT_S")

    def test_R10_invalid_poll_is_usage_error(self):
        self.assert_invalid_duration("MEM_POLL_S")

    def test_R11_sleep_capped_at_remaining_deadline(self):
        fixture = self.fixture(empty_after=None)
        fixture.set_wait("MEM_KILL_WAIT_S", "0.1")
        fixture.set_wait("MEM_POLL_S", "20")
        # The row owns the gate's clock. On the real clock, a loaded runner reached the
        # first drain check after the 0.1 s deadline, the loop stopped without sleeping, and the row had nothing to
        # read (train 69b). Unset, EPOCHREALTIME is an ordinary variable; the gate reads the clock only through it, so
        # time here moves only when the gate sleeps, and the recorded sleep does not wait. The clock starts at 0 so
        # the gate's arithmetic is exact: one check with 0.1 s left, one capped sleep, one check with none left.
        self.shell_hook(fixture, r'''
unset EPOCHREALTIME
EPOCHREALTIME=0
sleep() {
  printf '%s\n' "$1" >> "$CG_FIXTURE/sleeps"
  EPOCHREALTIME=$(awk -v now="$EPOCHREALTIME" -v by="$1" 'BEGIN { printf "%.6f", now + by }')
}
''')
        # An empty record: a gate that never sleeps then fails the equality below, not a file read.
        (fixture.base / "sleeps").write_text("")
        fixture.start()
        done = fixture.finish()
        self.assertFalse(fixture.timed_out, "the gate did not finish under the row's clock")
        sleeps = [float(value) for value in (fixture.base / "sleeps").read_text().splitlines()]
        self.assertEqual(sleeps, [0.1], "the one poll sleep must be the 0.1 s left of the deadline, not the 20 s poll")
        self.assertEqual(self.record(fixture, done)["verdict"], "cgroup_drain")

    def test_R12_failed_kill_write_is_reported(self):
        fixture = self.fixture(kill_fails=True)
        fixture.env["MEM_SUDO"] = "sudo"
        done = fixture.run()
        self.assertNotEqual(done.returncode, 0, "failed cgroup.kill write passed")
        self.assertEqual(self.record(fixture, done)["verdict"], "cgroup_kill")
        self.assertIn("could not kill", done.stderr)

    def test_R13_unreadable_process_list_after_command_is_reported(self):
        fixture = self.fixture(procs_fails=True)
        done = fixture.run()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("cmd:return", fixture.events())
        self.assertIn("unreadable:procs", fixture.events())
        self.assertEqual(self.record(fixture, done)["verdict"], "cgroup_procs")

    def test_R14_signal_before_child_pid_assignment_is_forwarded(self):
        fixture = self.fixture(mode="signal", signal_status=7)
        # DEBUG stops the gate after launch but before assignment. Waiting for
        # the child's handler isolates lost forwarding from early exec signals.
        self.shell_hook(fixture, r'''
trap 'if [[ $BASH_COMMAND == '\''child_pid=$!'\'' ]]; then
  while [[ ! -e $CG_FIXTURE/ready ]]; do sleep "$CG_HOOK_POLL_S"; done
  printf "pending:child_pid=%s\n" "$child_pid" >> "$CG_FIXTURE/events"
  kill -TERM "$$"
  trap - DEBUG
fi' DEBUG
''', poll="0.01")
        done = fixture.run()
        self.assertIn("pending:child_pid=", fixture.events())
        marker = fixture.base / "signal"
        self.assertTrue(marker.exists(), "child did not receive TERM pending at child_pid assignment")
        self.assertEqual(marker.read_text(), "SIGTERM")
        self.assertEqual(done.returncode, 7, "pending TERM must preserve the child's exit 7")
        self.assertEqual(self.record(fixture, done)["cmd_status"], "7")
        self.assert_cleanup_order(fixture)

    def test_R15_interrupted_wait_keeps_immediate_child_exit(self):
        # Twenty runs were for a race the row could miss. Now every run reaches it, so a few show it is no accident.
        for repetition in range(3):
            with self.subTest(repetition=repetition):
                fixture = self.fixture(mode="signal", signal_status=7)
                # Hold the forwarding trap until the child has exited. The
                # interrupted builtin wait still returns 143, but a subsequent
                # liveness probe must now fail, on every repetition.
                self.shell_hook(fixture, r'''
kill() {
  builtin kill "$@"
  local status=$?
  if [[ $1 == -s && $2 == TERM ]]; then
    while builtin kill -0 "$child_pid" 2>/dev/null; do sleep "$CG_HOOK_POLL_S"; done
    printf 'child:exited\n' >> "$CG_FIXTURE/events"
  fi
  return "$status"
}
wait() {
  printf 'waiting\n' > "$CG_FIXTURE/waiting"
  builtin wait "$@"
  local status=$?
  printf 'wait:status=%s\n' "$status" >> "$CG_FIXTURE/events"
  return "$status"
}
''', poll="0.01")
                fixture.start()
                self.wait_for(fixture, "ready")
                self.wait_for(fixture, "waiting")
                # The marker comes just before the builtin wait. On a busy runner the signal overtook the gate there:
                # the trap ran first and the wait was never interrupted. Asleep after the marker is inside the wait.
                self.wait_until(fixture, "gate asleep in wait", lambda: self.gate_sleeps(fixture))
                os.kill(fixture.proc.pid, signal.SIGTERM)
                done = fixture.finish()
                self.assertEqual((fixture.base / "signal").read_text(), "SIGTERM")
                self.assertIn("child:exited", fixture.events())
                self.assertIn("wait:status=143", fixture.events(), "fixture did not interrupt wait")
                self.assertEqual(done.returncode, 7, "interrupted wait lost the child's exit 7")
                self.assertEqual(self.record(fixture, done)["cmd_status"], "7")
                self.assert_cleanup_order(fixture)


if __name__ == "__main__":
    unittest.main()
