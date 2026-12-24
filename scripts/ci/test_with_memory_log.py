#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for scripts/ci/with-memory-log.sh, run under stubs: a fake `free` on PATH and fake /proc and cgroup
files (MEM_LOG_PROC, MEM_LOG_CGROUP), sampling every second. Standard library only; Linux or macOS with bash 5.

The wrapper runs a command, prints memory samples to stderr while it runs, and exits with the command's own
status. It never limits time (the step's timeout-minutes does) and never prints the command or its arguments.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
# The W4 hang record and its classes (rows W16 and W17 judge them) live in their own file.
from memlog_hang_record import (LINUX, Clock, W4Files, _ps, classifier_rows, classify_hang,  # noqa: E402
                                hang_record, orphan_adopter, real_load)

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / "scripts" / "ci" / "with-memory-log.sh"
FREE = """#!/bin/sh
echo '               total        used        free      shared  buff/cache   available'
echo 'Mem:           15983        1502        6800          10        7680       14200'
echo 'Swap:          11263          12       11251'
"""


def stubs(tmp: Path, with_free: bool = True, with_proc: bool = True) -> dict[str, str]:
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    # Without free: a stub that fails as a missing command would (the real one is in /usr/bin on Linux).
    (bin_dir / "free").write_text(FREE if with_free else "#!/bin/sh\nexit 127\n")
    (bin_dir / "free").chmod(0o755)
    proc, cg = tmp / "proc", tmp / "cgroup"
    (proc / "pressure").mkdir(parents=True)
    cg.mkdir()
    if with_proc:
        (proc / "pressure" / "memory").write_text(
            "some avg10=1.50 avg60=0.40 avg300=0.10 total=1\nfull avg10=0.75 avg60=0.20 avg300=0.05 total=1\n")
        (proc / "pressure" / "io").write_text("some avg10=2.25 avg60=0.00 avg300=0.00 total=1\n")
        (proc / "loadavg").write_text("3.99 2.00 1.00 5/300 4242\n")
        (cg / "memory.current").write_text(str(9 * 1024 * 1024 * 1024) + "\n")
        (cg / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 1\noom_kill 2\n")
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env.update(MEM_LOG_EVERY="1", MEM_LOG_PROC=str(proc), MEM_LOG_CGROUP=str(cg))
    return env


# No row asserts "finished within N s" for a success: the machine's load decides how long a start-up takes (a train was refused
# at load 26 by exactly such a bound). A row separates its outcomes by what the wrapper did (a status, a line, a signal that
# arrived) and, where the failure is a wait on a timer or a hang, by a timeout set well under that timer: the wrapper must
# end before it, and a load stretch cannot bring a correct run near it. A hang is rc -1 from run().
def run(cmd: str, env: dict[str, str], timeout: float = 60) -> tuple[int, str, str, float]:
    start = time.monotonic()
    try:
        p = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, timeout=timeout, cwd=ROOT)
    except subprocess.TimeoutExpired:
        # A hang is a failed row with its own message, not a crash that hides every later row.
        return -1, "", f"HUNG past {timeout} s", time.monotonic() - start
    return p.returncode, p.stdout, p.stderr, time.monotonic() - start


def wait_for(path: Path, limit: float = 30) -> bool:
    """True once `path` exists; False at `limit` seconds (then the row's own check fails)."""
    end = time.monotonic() + limit
    while not path.exists():
        if time.monotonic() > end:
            return False
        time.sleep(0.05)
    return True


def run_session(argv: list[str], env: dict[str, str], during=None,
                timeout: float = 30) -> tuple[int, str, str, bool | None, object]:
    """(rc, stdout, stderr, left, seen) for argv started in a session of its own. `during(proc)` runs while it runs
    and its return value comes back as `seen`. rc -1 is a hang at `timeout`. left: True if a process of the session
    is still there once the wrapper has ended (matched by group, names only, as W7), None if the process listing
    itself failed, which a row must count as a failure, never as an empty listing. However the row goes, the whole
    group is killed and the wrapper reaped at the end, so nothing is left holding the captured pipes."""
    p = subprocess.Popen(argv, env=env, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True)
    rc, so, se, left, seen = -1, "", "", None, None
    try:
        seen = during(p) if during else None
        try:
            so, se = p.communicate(timeout=timeout)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            pass
        table = _ps()  # pid, ppid, pgid, ...: matched by group
        if table and table.strip():
            left = any(len(f) >= 3 and f[2] == str(p.pid) for f in map(str.split, table.splitlines()))
    finally:
        # EPERM as well: macOS has answered it for a group that was going away.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(p.pid, signal.SIGKILL)
        if rc == -1:
            # The group is gone, so the pipes close; bounded all the same, for a holder outside the group.
            with contextlib.suppress(subprocess.TimeoutExpired):
                so, se = p.communicate(timeout=10)
            se += f"\nHUNG past {timeout} s"
    return rc, so, se, left, seen


def run_w4(cmd: str, env: dict[str, str], sig: str, files: W4Files,
           timeout: float = 60) -> tuple[int, str, str, float, dict | None]:
    """run() for W4, holding the outer shell itself: on a hang the record is taken before anything is killed (the
    outer shell's state at the limit needs the process; run() cannot give it). Then, as run() does, only the outer
    shell is killed: nothing the row did not start is signalled, and the leftovers end with the command's sleep."""
    clock = Clock()
    load_start = real_load()
    start = time.monotonic()
    p = subprocess.Popen(["bash", "-c", cmd], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
    try:
        so, se = p.communicate(timeout=timeout)
        return p.returncode, so.decode(errors="replace"), se.decode(errors="replace"), time.monotonic() - start, None
    except subprocess.TimeoutExpired as e:
        record = hang_record(sig, files, p, clock, load_start, e.stdout, e.stderr)
        # Printed at once, above the summary, so a later crash or a cancelled run still keeps it.
        print(f"W4 hang record, class {classify_hang(record)}: {json.dumps(record, sort_keys=True)}", flush=True)
        p.kill()
        p.wait()
        for pipe in (p.stdout, p.stderr):
            pipe.close()
        return -1, "", f"HUNG past {timeout} s", time.monotonic() - start, record


def rows() -> list[tuple[str, bool, str]]:
    out = []
    w = str(WRAPPER)
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        env = stubs(tmp)
        # W1: start line, >= 2 samples, end line. 8 s: under heavy load one sample took about 2 s, and a 3 s command then
        # ended before its second sample. A wrapper that never ends is the hang (rc -1 at the run timeout). W7 is the
        # no-trailing-sampler check.
        rc, so, se, t = run(f"{w} sleep 8", env)
        lines = [l for l in se.splitlines() if l.startswith("memory ")]
        ok = (rc == 0 and len(lines) >= 4 and "start" in lines[0] and "end, exit 0:" in lines[-1]
              and "Mem total 15983 used 1502 available 14200" in lines[0] and "Swap total 11263 used 12" in lines[0]
              and "pressure mem some 1.50 full 0.75" in lines[0] and "io some 2.25" in lines[0]
              and "load 3.99" in lines[0] and "cgroup MB 9216 oom_kill 2" in lines[0])
        out.append(("W1 an 8 s command: start, 2+ samples, end exit 0, numbers parsed", ok, f"rc {rc}, {se[-400:]}"))
        # W2: the command's own failure status.
        rc, so, se, t = run(f"{w} bash -c 'exit 3'", env)
        out.append(("W2 exit 3 passes through", rc == 3 and "end, exit 3:" in se.splitlines()[-1], f"rc {rc}, {se[-200:]}"))
        # W3: a signal death is reported as a status, never as a limit.
        rc, so, se, t = run(f"{w} bash -c 'kill -9 $$'", env)
        out.append(("W3 SIGKILL: exit 137, no 'limit' wording", rc == 137 and "end, exit 137" in se and "limit" not in se,
                    f"rc {rc}, {se[-200:]}"))
        # W4: TERM, INT and HUP sent to the wrapper reach the command as TERM; it cleans up its child and exits 42.
        # `set -m` gives the backgrounded wrapper a normal INT (without job control, & ignores INT). The command sets its
        # trap, then writes its marker; the signal is sent when the marker exists (the command's own "ready" event, not a
        # sleep that load can overtake). A signal that is not forwarded leaves the command in its 120 s wait: a hang at the
        # 60 s timeout, far from a correct run's seconds. The trap waits for the child, so "child gone" holds at exit.
        # The marker holds the sleeper's pid and the command's own. For a hang's record (hang_record) the shells also
        # write four small files, by redirection only (no process): the wrapper's pid and /proc stat line just after
        # the launch (R5), one file just before the kill and one after it holding kill's status (R2), and one as the
        # command's trap starts (R3).
        for sig in ("TERM", "INT", "HUP"):
            marker = tmp / f"child-{sig}"
            files = W4Files(marker, *(tmp / f"w4-{sig}-{n}" for n in ("wrapper", "pre", "post", "trap")))
            cmd = (f"set -m; {w} bash -c 'sleep 120 & c=$!; trap \": > {files.trap}; kill $c; wait $c; exit 42\" TERM; "
                   f"echo $c $$ > {marker}; wait $c' "
                   f"& wp=$!; st=; read -r st 2>/dev/null < /proc/$wp/stat; echo \"$wp $st\" > {files.wrapper}; "
                   f"while [ ! -s {marker} ]; do kill -0 $wp 2>/dev/null || break; sleep 0.1; done; "
                   f": > {files.pre}; kill -{sig} $wp; echo $? > {files.post}; wait $wp")
            rc, so, se, t, record = run_w4(cmd, env, sig, files)
            child = marker.read_text().split()[0] if marker.exists() and marker.read_text().split() else ""
            gone = bool(child) and subprocess.run(["kill", "-0", child], capture_output=True).returncode != 0
            hung = f", class {classify_hang(record)}" if record else ""
            out.append((f"W4 {sig} reaches the command as TERM: exit 42, child gone", rc == 42 and gone,
                        f"rc {rc}, {t:.1f}s, child {'gone' if gone else 'still there or never written'}{hung}, "
                        f"{se[-200:]}"))
        # W11: the forwarded TERM need not end the command; then the wrapper waits on and reports whatever status the
        # command exits with later. Here the command's trap just notes the TERM, the command loops until that note
        # exists and then exits 7, so a forward that never happens shows as a hang (rc -1) instead of a pass. The TERM
        # goes to the wrapper only after the command has written its ready file, which comes after its trap line.
        ready, got = tmp / "w11-ready", tmp / "w11-got"
        body = f"trap ': > {got}' TERM; : > {ready}; until [ -e {got} ]; do sleep 0.1; done; exit 7"

        def term_when_ready(p: subprocess.Popen, ready: Path = ready) -> bool:
            if not wait_for(ready):
                return False
            os.kill(p.pid, signal.SIGTERM)
            return True

        rc, so, se, left, sent = run_session([w, "bash", "-c", body], env, term_when_ready)
        out.append(("W11 TERM survived by the command: it sees it, runs on, rc 7",
                    sent is True and rc == 7 and "end, exit 7:" in se and left is False,
                    f"rc {rc}, sent {sent}, left {left}, {se[-200:]}"))
        # W12: a bad interval falls back to the default (30 s) instead of sampling in a tight loop.
        for bad in ("abc", "00"):
            rc, so, se, t = run(f"{w} sleep 2", dict(env, MEM_LOG_EVERY=bad))
            n = sum(l.startswith("memory ") for l in se.splitlines())
            out.append((f"W12 MEM_LOG_EVERY={bad} falls back to 30 s: start and end lines only", rc == 0 and n == 2,
                        f"rc {rc}, {n} lines"))
        # W6: the command's arguments never reach the wrapper's own output.
        rc, so, se, t = run(f"{w} true sk-SECRET-not-printed", env)
        out.append(("W6 no argv in the wrapper's output", "SECRET" not in se and "SECRET" not in so, se[-200:]))
        # W7: nothing holds the pipe after the command ends, even with a long interval. A sampler left behind holds the
        # pipe for its 60 s interval: the row must end at half of that. The command ends only once the wrapper's sampler
        # nap exists (a `sleep` whose parent is the wrapper, found with ps), so the nap is running when the command ends
        # however slowly the wrapper got there; a command that ends at once never gets a nap started and proves nothing.
        env60 = dict(env, MEM_LOG_EVERY="60")
        waiter = tmp / "w7-waiter.sh"
        waiter.write_text("until ps -A -o ppid=,comm= | awk -v p=$PPID '$1 == p && $2 ~ /sleep$/ { f = 1 } END { exit !f }'; do sleep 0.1; done\n")
        rc, so, se, t = run(f"{w} bash {waiter} 2>&1 | cat", env60, timeout=30)
        out.append(("W7 returns before the 60 s interval ends (no sampler left)", rc == 0, f"rc {rc}, {t:.1f}s"))
        # W8, W9: the caller shapes keep the failure status.
        rc, so, se, t = run(f"set -o pipefail; {w} false 2>&1 | tee {tmp}/x.log >/dev/null", env)
        out.append(("W8 tee pipeline under pipefail keeps rc 1", rc == 1, f"rc {rc}"))
        rc, so, se, t = run(f"bash -euo pipefail -c '{w} false'", env)
        out.append(("W9 bash -euo pipefail -c keeps rc 1", rc == 1, f"rc {rc}"))
        # W10: the command's stdout is byte-identical; samples go to stderr only.
        rc, so, se, t = run(f"{w} printf 'a\\nb c\\n'", env)
        out.append(("W10 stdout byte-identical, samples on stderr", so == "a\nb c\n" and "memory " in se, repr(so)))
    with tempfile.TemporaryDirectory() as d:
        env = stubs(Path(d), with_free=False, with_proc=False)
        # W5: missing sources print n/a and never change the status.
        rc, so, se, t = run(f"{w} bash -c 'exit 5'", env)
        out.append(("W5 no free, no /proc files: n/a, rc unchanged", rc == 5 and "n/a" in se and "end, exit 5" in se,
                    f"rc {rc}, {se[-300:]}"))
    with tempfile.TemporaryDirectory() as d:
        env = stubs(Path(d))
        # W13: a command a signal kills before the wrapper first waits (a BASH_ENV hook, as W14's, holds the wrapper
        # just before it launches the start sample until the command is gone, so the death always comes first).
        # bash 5.1 and 5.2 drop such a job from the job table, so `wait -n` never names it; the wrapper must
        # still end with 137, not loop on its sampling timer until the step limit (a hang: rc -1 at the timeout). (bash 5.3
        # keeps the job, so this row turns red on the old wrapper only under bash 5.1 or 5.2.)
        hook = Path(d) / "hold.sh"
        said = "hook: command gone before the first wait"
        hook.write_text("case $0 in *with-memory-log.sh) trap 'case $BASH_COMMAND in \"sample start\") trap - DEBUG; "
                        "while kill -0 \"$cmd\" 2>/dev/null; do sleep 0.05; done; echo \"" + said + "\" >&2 ;; esac' "
                        "DEBUG ;; esac\n")
        rc, so, se, t = run(f"{w} bash -c 'kill -9 $$'", dict(env, BASH_ENV=str(hook)), timeout=60)
        out.append(("W13 a command killed before the first wait: exit 137, no hang",
                    rc == 137 and "end, exit 137" in se and se.count(said) == 1, f"rc {rc}, {t:.1f}s, {se[-200:]}"))
    # W18: TERM, INT or HUP sent while the start sample is inside `$(date ...)` must still end the command. The date
    # stub touches a file on entry and then blocks until the command's trap has run, so an old-style wrapper (one that
    # samples in its own shell) hangs here on 5.2.37, which dropped the signal, and on 5.3.9, which held it until the
    # stub returned. This stub only returns after the forward.
    real_date = subprocess.run(["sh", "-c", "command -v date"], capture_output=True, text=True).stdout.strip()
    for sig in ("TERM", "INT", "HUP"):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            env = stubs(tmp)
            entered, seen, ready = tmp / "entered", tmp / "seen", tmp / "ready"
            slow = tmp / "bin" / "date"
            slow.write_text(f"#!/bin/sh\n: > {entered}\nuntil [ -e {seen} ]; do sleep 0.05; done\n"
                            f"exec {real_date} \"$@\"\n")
            slow.chmod(0o755)
            # The ready file comes after the command's trap line, so the TERM it gets always finds the trap set.
            body = f"sleep 40 & c=$!; trap ': > {seen}; kill $c; wait $c; exit 42' TERM; : > {ready}; wait $c"

            def send(p: subprocess.Popen, sig: str = sig, entered: Path = entered, ready: Path = ready) -> bool:
                if not (wait_for(entered) and wait_for(ready)):
                    return False
                os.kill(p.pid, signal.Signals["SIG" + sig])
                return True

            rc, so, se, left, sent = run_session([w, "bash", "-c", body], env, send)
            out.append((f"W18 {sig} while a sample sits in date: the command gets TERM, exit 42",
                        sent is True and rc == 42 and left is False, f"rc {rc}, sent {sent}, left {left}, {se[-200:]}"))
    # W19: once the command has ended, a signal that arrives while the wrapper still waits for a sample changes
    # nothing: the wrapper stays up until the sample is done, the start line comes before the end line, the end line is
    # last, and no process of the run outlives the wrapper. The date stub holds only its first caller, the start
    # sample, until released; a later call (the end sample's) passes at once, so an end line written too early lands
    # above the start line. The command exits 3 as soon as the stub is entered; a hook marks the start of the final
    # drain from inside the wrapper, and from then the signal is sent every 0.1 s for 1.5 s, so it lands in that last
    # wait. (A wrapper that samples in its own shell has no such drain line, and on bash 5.2 it aborts earlier: the
    # trap's action fails to parse inside the held `$(date)`.)
    for sig in ("TERM", "INT", "HUP"):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            env = stubs(tmp)
            entered, released = tmp / "entered", tmp / "released"
            slow = tmp / "bin" / "date"
            slow.write_text(f"#!/bin/sh\n[ -e {entered} ] && exec {real_date} \"$@\"\n: > {entered}\n"
                            f"until [ -e {released} ]; do sleep 0.05; done\nexec {real_date} \"$@\"\n")
            slow.chmod(0o755)
            body = f"until [ -e {entered} ]; do sleep 0.05; done; exit 3"
            # The final drain's start, marked from inside the wrapper (a BASH_ENV hook, as W14's): the line after the
            # loop that decides between stopping a nap and waiting for a sample.
            draining = tmp / "draining"
            hook = tmp / "drain-hook.sh"
            hook.write_text("case $0 in *with-memory-log.sh)\n"
                            "  drain_mark() { case $BASH_COMMAND in '[ \"$kind\" = sample ]'*) trap - DEBUG; "
                            f": > {draining} ;; esac; }}\n"
                            "  trap drain_mark DEBUG ;;\nesac\n")

            def drain(p: subprocess.Popen, sig: str = sig, draining: Path = draining,
                      released: Path = released) -> tuple[int, bool]:
                """(signals delivered, wrapper still up after them); (0, False) if the drain never started."""
                try:
                    if not wait_for(draining):
                        return 0, False
                    sent = 0
                    for _ in range(15):
                        with contextlib.suppress(ProcessLookupError):
                            os.kill(p.pid, signal.Signals["SIG" + sig])
                            sent += 1
                        time.sleep(0.1)
                    return sent, p.poll() is None
                finally:
                    released.touch()

            rc, so, se, left, (sent, up) = run_session([w, "bash", "-c", body], dict(env, BASH_ENV=str(hook)), drain)
            lines = [l for l in se.splitlines() if l.startswith("memory ")]
            starts = [i for i, l in enumerate(lines) if " start: " in l]
            ordered = bool(starts) and bool(lines) and "end, exit 3" in lines[-1] and starts[0] < len(lines) - 1
            out.append((f"W19 {sig} while the last sample drains: the wrapper waits, start then end line, none left",
                        rc == 3 and sent >= 1 and up and ordered and left is False,
                        f"rc {rc}, sent {sent}, up {up}, left {left}, {se[-300:]}"))
    out.extend(text_rule_rows())
    out.extend(gap_rows())
    out.extend(classifier_rows())
    out.extend(adopter_rows())
    return out


def adopter_rows() -> list[tuple[str, bool, str]]:
    """W17: the measured adopter of orphans is never a pid the run itself started (D3). Linux only: read from /proc.
    The same measurement is taken twice, the second time with the first answer excluded; it must then give None."""
    label = "W17 the measured orphan adopter is refused when it is one of the run's own pids"
    if not LINUX:
        return [(label, True, "skipped: not Linux")]
    seen = orphan_adopter(set())
    refused = orphan_adopter({seen})
    out = [(label, seen is not None and refused is None, f"measured {seen}, with it excluded {refused}")]
    # This Python is never the adopter, unasked: a child Python that makes itself the adopter of its orphans (Linux
    # prctl 36, the child subreaper flag) must still get None. It prints prctl's status, then the measurement.
    # The child loads this very file by its path, so a changed copy of it is the code the row judges.
    code = ("import ctypes, importlib.util as u, sys; s = u.spec_from_file_location('rows', sys.argv[1]); "
            "t = u.module_from_spec(s); s.loader.exec_module(t); "
            "print(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), t.orphan_adopter(set()))")
    own = subprocess.run([sys.executable, "-c", code, str(Path(__file__).resolve())],
                         capture_output=True, text=True, timeout=30)
    out.append(("W17 this Python, made the adopter of its own orphans, is refused too", own.stdout.split() == ["0", "None"],
                f"rc {own.returncode}, {own.stdout.strip()!r}, {own.stderr[-200:]}"))
    return out


# Shell forms that make bash read a nested command, and so must not run in the wrapper's own shell while its trap can
# fire. "$((" is covered by "$("; the two "${" forms exist from bash 5.3 on.
SUBSHELL_FORMS = ("$(", "`", "<(", ">(", "$[", "${ ", "${|")
SUBSHELL_WORDS = re.compile(r"\b(eval|coproc)\b")


def trap_window_hits(text: str) -> list[str]:
    """Lines of a script, from its first forwarding trap line to the line that sets traps to ignore, that hold one
    of the forms above, or that call in the foreground a function of the script whose body holds one (the original
    wrapper's `sample start` was such a call). A call counts at any command position: line start, after `;`, `&&`,
    `||` or `|`, and after `if`, `then`, `do` and the like; only a call ended by a lone `&` runs in a child. Comment
    lines are skipped: they run nothing. A text check of these scripts, not a parser."""
    lines = text.splitlines()

    def nested(line: str) -> bool:
        return any(form in line for form in SUBSHELL_FORMS) or bool(SUBSHELL_WORDS.search(line))

    risky, name = set(), None
    for line in lines:
        start = re.match(r"^(\w+)\(\) \{", line)
        if start:
            name = start.group(1)
        if name and not line.lstrip().startswith("#") and nested(line):
            risky.add(name)
        if line == "}":
            name = None
    forwarded = {"TERM", "INT", "HUP"}
    first = next((i for i, l in enumerate(lines) if l.startswith("trap '") and not l.startswith("trap ''")
                  and forwarded & set(l.split())), None)
    last = next((i for i, l in enumerate(lines) if l.strip().startswith("trap '' ")
                 and forwarded & set(l.split())), None)
    if first is None or last is None or last < first:
        return ["the forwarding trap line or the ignore line is missing"]
    keywords = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "(", "time"}
    hits = []
    for i in range(first, last):
        code = lines[i].strip()
        if code.startswith("#"):
            continue
        # An `&` inside a redirection (`2>&1`, `>&2`, `&>`) does not start a background job.
        parts = re.split(r"(&&|\|\||;|\||(?<![<>&0-9])&(?![>&]))", code)
        foreground_call = False
        for k in range(0, len(parts), 2):
            words = [w for w in parts[k].split()]
            while words and words[0] in keywords:
                words.pop(0)
            ender = parts[k + 1] if k + 1 < len(parts) else ""
            if words and words[0] in risky and ender != "&":
                foreground_call = True
        if nested(code) or foreground_call:
            hits.append(f":{i + 1} {code}")
    return hits


def text_rule_rows() -> list[tuple[str, bool, str]]:
    """W20: while the trap can fire, the wrapper's own shell runs no command substitution or other nested command
    (on bash 5.2 a signal handled inside one broke the trap's parse; W18 holds only the samples' `date`, so a `$(...)`
    added to the loop itself would pass it). The second row puts each form into the loop and checks it is caught."""
    text = WRAPPER.read_text()
    hits = trap_window_hits(text)
    out = [("W20 no nested command in the wrapper's shell from the trap line to the ignore line", not hits,
            "; ".join(hits))]
    planted = ("x=$(date)", "x=`date`", "read -r x < <(date)", "echo x > >(cat)", "x=$[1+1]", "x=${ date; }",
               "x=${| REPLY=1; }", "x=$((1+1))", "eval x", "coproc cat", "sample running",
               "if sample running; then :; fi", "true && sample running", "sample running | cat",
               "sample running 2>&1")
    lines = text.splitlines()
    loop = next((i for i, l in enumerate(lines) if l == "while :; do"), None)

    def planted_hits(form: str) -> list[str]:
        return trap_window_hits("\n".join(lines[:loop + 1] + ["  " + form] + lines[loop + 1:]))

    missed = [form for form in planted if loop is None or not any(hit.endswith(" " + form)
                                                                   for hit in planted_hits(form))]
    # A lone `&` launches a child: that is the fix, not a hit. A trap line for another signal does not end the window.
    if loop is not None and any(hit.endswith(" sample running &") for hit in planted_hits("sample running &")):
        missed.append("flagged: sample running &")
    if loop is not None and not any(hit.endswith(" x=$(date)") for hit in planted_hits("trap '' PIPE\n  x=$(date)")):
        missed.append("trap '' PIPE ended the window")
    out.append(("W20 each nested form planted in the loop is caught", not missed, f"missed: {missed}"))
    return out


def gap_rows() -> list[tuple[str, bool, str]]:
    """W14, W15: a signal that reaches the wrapper before it has the command's pid is still passed on.

    A BASH_ENV hook places the signal at one exact point from inside the wrapper: a DEBUG trap fires before each
    command, and the hook's $0 guard leaves every other bash alone. W14 sends it just before `cmd=$!` (once per signal
    kind), W15 just after the wrapper's trap line, before the launch. A dropped signal leaves `sleep 120` running and
    the run hits its 30 s timeout; a forwarded one ends the command with TERM at once (exit 143). A hang is the
    expected red only when the hook's own line is in stderr; without it the hook never fired and the row is broken."""
    out = []
    w = str(WRAPPER)
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        env = stubs(tmp)
        ver = subprocess.run(["bash", "-c", "echo ${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"], env=env,
                             capture_output=True, text=True).stdout.split()
        # Below 5.1 the wrapper execs the command and never reaches the gap.
        old = len(ver) < 2 or (int(ver[0]), int(ver[1])) < (5, 1)
        cases = []
        for sig in ("TERM", "INT", "HUP"):
            said = "hook: " + sig + " now, next is cmd=$!"
            body = ('case $BASH_COMMAND in "cmd=\\$!") trap - DEBUG; echo "hook: ' + sig
                    + ' now, next is $BASH_COMMAND" >&2; kill -' + sig + ' $$ ;; esac')
            cases.append(("W14 " + sig + " between the launch and cmd=$! reaches the command: exit 143", said, body))
        said = "hook: HUP now, the trap is set"
        body = ('if [ -n "${hook_armed-}" ]; then trap - DEBUG; echo "' + said + '" >&2; kill -HUP $$; '
                'else case $BASH_COMMAND in "trap "*" TERM INT HUP") hook_armed=1 ;; esac; fi')
        cases.append(("W15 HUP between the trap line and the launch reaches the command: exit 143", said, body))
        for n, (label, said, body) in enumerate(cases):
            if old:
                out.append((label, True, "skipped: bash older than 5.1"))
                continue
            hook = tmp / f"hook-{n}.sh"
            hook.write_text("case $0 in *with-memory-log.sh) trap '" + body + "' DEBUG ;; esac\n")
            # In a session of its own (run_session), so a `sleep 120` the signal never reached is killed with the
            # group and cannot hold the captured pipes.
            rc, so, se, left, _ = run_session([w, "sleep", "120"], dict(env, BASH_ENV=str(hook)))
            lines = se.splitlines()
            ok = (rc == 143 and se.count(said) == 1 and bool(lines) and "end, exit 143" in lines[-1] and left is False)
            out.append((label, ok, f"rc {rc}, hook line {se.count(said)}x, left {left}, {se[-200:]}"))
    return out


def summary(results: list[tuple[str, bool, str]]) -> str:
    """The script's last line: the count of wrong rows, then each one's label and detail (cut to 200 characters, ending
    "..." when cut). A caller that keeps only the tail of the output (the kit's cheap stage keeps 12 lines) still learns
    which row failed and what it saw."""
    wrong = []
    for label, ok, detail in results:
        if not ok:
            flat = " ".join(detail.split())
            seen = flat if len(flat) <= 200 else flat[:197] + "..."
            wrong.append(f"{label} [{seen}]" if seen else label)
    return f"with-memory-log rows: {len(wrong)} wrong" + (": " + " | ".join(wrong) if wrong else "")


def main() -> int:
    if not WRAPPER.is_file():
        print(f"WRONG {WRAPPER.relative_to(ROOT)} is missing")
        return 1
    results = rows()
    for label, ok, detail in results:
        print(f"{'ok   ' if ok else 'WRONG'} {label}" + ("" if ok else f"\n      {detail!r}"))
    print(summary(results))
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
