#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rows for scripts/ci/os_sensitive_diff.py: which diffs need the os-int label.

A lane pull request whose diff adds or removes a line, in a Rust or TOML file, that names the secret store,
the keychain or a file lock is OS-sensitive: macOS behaves differently there, and only a merge train ran
macOS (train 46u: the keychain change to `init` passed its own CI and broke the macOS int shard).
Docs, a file's name alone, and platform cfg lines do not count.

windows_rows covers the script's other mode, --windows-shards, where names and cfg lines do count
(docs/design/lane-windows-shards.md).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import os_sensitive_diff as osd  # noqa: E402


def diff(path: str, *lines: str) -> str:
    """A unified diff with zero context for one file: each line is '+...' or '-...'."""
    adds = [x for x in lines if x.startswith("+")]
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -10,{len(lines) - len(adds)} +10,{len(adds)} @@\n" + "\n".join(lines) + "\n")


def windows_rows(row, make_pr) -> None:
    """--windows-shards: which pull requests keep the Windows shards. `false` only when nothing matched."""
    asks = osd.windows_reasons

    def changed(path: str, line: str) -> bool:
        return bool(asks(diff(path, line), [path], []))

    def by_path(*paths: str) -> list[str]:
        return [p for p in paths if asks("", [p], [])]

    # Rule 1: the macOS rule's three scans.
    row("each macOS scan keeps the Windows shards",
        [changed("src/a.rs", "+    secret_store::open();"), changed("src/a.rs", "+    child.start_kill();"),
         changed("src/preview_sandbox/npm.rs", "+    let n = 1;")], [True] * 3)
    row("a bare Mutex lock does not", changed("src/a.rs", "+    let g = state.lock();"), False)
    # Rule 2: platform code, an attribute line included, added or removed, in Rust or TOML.
    platform = ["#[cfg(windows)]", "#[cfg(not(unix))]", "#[cfg(all(test, windows))]", "if cfg!(windows) {",
                "#[cfg_attr(unix, allow(dead_code))]", '#[cfg(target_os = "linux")]', '#[cfg(target_family = "wasm")]',
                '#[cfg(target_env = "msvc")]', "use std::os::fd::AsFd;", "use windows_sys::Win32;", "win_acl::owner_only(p)?;",
                "private_fs::create(p)?;"]
    row("each platform word keeps them", [w for w in platform if not changed("src/a.rs", f"+{w}")], [])
    row("a removed platform line does too", changed("src/a.rs", "-#[cfg(windows)]"), True)
    row("so does a TOML target table", changed("deny.toml", "+[target.'cfg(windows)'.x]"), True)
    row("a platform near miss does not",
        [w for w in ('#[cfg(feature = "webui")]', "let unix_time = now();", "// on windows this differs", "use std::ops::Add;")
         if changed("src/a.rs", f"+{w}")], [])
    row("nor does the same line in markdown", changed("README.md", "+#[cfg(windows)]"), False)
    # Rule 3: a word in a Rust file's path, bounded.
    named = ["src/lock/mod.rs", "src/decisions_lock_tests.rs", "src/locks.rs", "src/reload_retry.rs", "tests/a-windows.rs",
             "src/win_acl.rs", "src/private_fs/io.rs", "lock.rs"]
    row("each path word keeps them", by_path(*named), named)
    row("a path near miss does not", by_path("src/clock.rs", "src/blocks.rs", "src/reloaded.rs", "src/windowsill.rs",
                                               "docs/lock.md", "src/lock/data.json"), [])
    # Rule 4: what builds or runs the shards.
    builds = ["Cargo.toml", "crates/x/Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml", ".cargo/config.toml",
              ".github/workflows/ci.yml", "scripts/ci/shard_tests.py", "scripts/ci/check_needs.py",
              "scripts/ci/os_sensitive_diff.py", "scripts/ci/windows-privileged-rows.ps1"]
    row("each build or runner file keeps them", by_path(*builds), builds)
    row("a build near miss does not", by_path("src/rebuild.rs", "docs/Cargo.toml.md", ".github/workflows/feature-combos.yml",
                                                "scripts/ci/test_shard_tests.py", "scripts/dev/windows-x.ps1",
                                                "scripts/ci/check_x.py"), [])
    # Rule 5: by hand.
    row("each of three labels keeps them", [bool(asks("", [], [x])) for x in ("windows-shards", "os-sensitive", "os-int")], [True] * 3)
    row("another label does not", asks("", [], ["windows-shards-x", "os-int-not", "no-changelog"]), [])

    # The command, over the merge commit as CI has it.
    def decide(repo: str, second: str, labels: str = "[]", base: str = "HEAD^1", env: dict | None = None) -> tuple[bool, str]:
        """(exit 0, what lands in the job's output file)."""
        r = subprocess.run([sys.executable, str(Path(osd.__file__)), "--windows-shards", "--repo", repo, "--base", base,
                            "--head", "HEAD", "--labels", labels, "--expect-second-parent", second],
                           capture_output=True, text=True, env={**os.environ, **(env or {})})
        return r.returncode == 0, r.stdout

    yes, no = (True, "windows_shards=true\n"), (True, "windows_shards=false\n")
    fn = b"fn f() {}\n"
    plain = make_pr({"b.rs": fn, "README.md": b"windows\n"})
    row("a plain change prints false", decide(*plain), no)
    # As scope's actions/checkout does it: the merge ref alone, fetched into an empty repository at the workflow's depth
    # (0 is everything, none given is 1). Two commits deep holds both parents; one deep gives no answer.
    ci = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    scope = re.search(r"^  scope:\n(.*?)(?=^  [\w-]+:\n)", ci, re.S | re.M)
    block = scope.group(1) if scope else ""
    depths = re.findall(r"^          fetch-depth: (\d+)$", block, re.M)
    row("scope's one checkout is 2 deep, or whole (0)",
        (block.count("actions/checkout@"), depths) in ((1, ["2"]), (1, ["0"])), True)
    subprocess.run(["git", "-C", plain[0], "update-ref", "refs/pull/12/merge", "HEAD"], check=True)
    for name, depth, want in (("scope's own depth", (depths or ["1"])[0], no), ("a planted depth", "1", (False, ""))):
        with tempfile.TemporaryDirectory() as tmp:
            for args in (["init", "-q"], ["fetch", "-q", "--no-tags", *([] if depth == "0" else [f"--depth={depth}"]),
                                          f"file://{plain[0]}", "+refs/pull/12/merge:refs/remotes/pull/12/merge"],
                         ["checkout", "-q", "--detach", "refs/remotes/pull/12/merge"]):
                subprocess.run(["git", "-C", tmp, *args], check=True)
            row(f"the merge ref fetched at {name} ({depth})", decide(tmp, plain[1]), want)
    row("a label prints true", decide(*plain, labels='["windows-shards"]'), yes)
    row("a removed line counts", decide(*make_pr({"b.rs": fn}, base={"b.rs": b"#[cfg(unix)]\n" + fn})), yes)
    # What only the name list sees: git shows no changed line for the first three.
    row("a pure rename counts under its old path", decide(*make_pr({"b.rs": fn, "lock.rs": None}, base={"lock.rs": fn})), yes)
    row("and under its new path", decide(*make_pr({"lock.rs": fn, "b.rs": None}, base={"b.rs": fn})), yes)
    row("a mode-only change counts", decide(*make_pr({}, base={"reload.rs": fn}, executable=("reload.rs",))), yes)
    row("an emptied file counts", decide(*make_pr({"build.rs": b""}, base={"build.rs": fn})), yes)
    # The two faults only a Windows shard showed in ten days, as small diffs: d561fbe2c and 05e2c78a7.
    faults = {"d561fbe2c": "src/capability/backend_reload_roots.rs", "05e2c78a7": "src/gateway/ui/decisions_lock_tests.rs"}
    for commit, path in faults.items():
        row(f"{commit} keeps the shards", decide(*make_pr({path: fn})), yes)
    # Rule 3 alone catches them: planted without it, neither diff asks for the shards, so each row above would fail.
    rule3, osd.WINDOWS_NAMES = osd.WINDOWS_NAMES, re.compile(r"(?!)")
    try:
        row("without rule 3 neither fault keeps the shards",
            {commit: asks(diff(path, "+fn f() {}"), [path], []) for commit, path in faults.items()}, dict.fromkeys(faults, []))
    finally:
        osd.WINDOWS_NAMES = rule3
    # No answer is never `false`: exit non-zero, nothing printed.
    row("an unreadable base gives no answer", decide(*plain, base="no-such-ref"), (False, ""))
    row("a checkout that is not the merge gives no answer", decide(plain[0], "0" * 40), (False, ""))
    for failing in ("--unified=0", "--name-only"):
        with tempfile.TemporaryDirectory() as shim:
            git = Path(shim, "git")
            git.write_text(f'#!/bin/sh\ncase " $* " in *" {failing} "*) exit 128;; esac\nexec "{shutil.which("git")}" "$@"\n')
            git.chmod(0o755)
            row(f"a failed git diff {failing} gives no answer",
                decide(*plain, env={"PATH": f"{shim}:{os.environ['PATH']}"}), (False, ""))


def main() -> int:
    errors = []

    def row(name: str, got, want) -> None:
        if got != want:
            errors.append(f"{name}: got {got!r}, want {want!r}")

    # Rows the lead named.
    init = diff("src/cli_support/init.rs", "+    let token = secret_store::write_admin(&home)?;")
    row("init.rs with a secret-store line triggers", [(p, n) for p, n, _ in osd.scan(init)],
        [("src/cli_support/init.rs", 10)])
    adr = diff("docs/adr/ADR-028-secret-store-keychain-or-files.md", "+The keychain holds the admin token.")
    row("an ADR that mentions the keychain does not trigger", osd.scan(adr), [])
    cfg = diff("src/process.rs", "+#[cfg(unix)]", "+fn reap() {}", "-#[cfg(windows)]")
    row("a cfg-only change does not trigger", osd.scan(cfg), [])

    # Content, not names.
    named = diff("src/secret_store/keychain.rs", "+fn unrelated() {}")
    row("a file named for the keychain with no keychain line does not trigger", osd.scan(named), [])
    row("a removed line triggers", len(osd.scan(diff("src/config/save.rs", "-    flock(fd, LOCK_EX)?;"))), 1)
    row("a TOML dependency triggers", len(osd.scan(diff("Cargo.toml", '+keyring = "3"'))), 1)
    row("the same line in markdown does not trigger", osd.scan(diff("README.md", '+keyring = "3"')), [])
    row("a test file counts", len(osd.scan(diff("tests/e2e_first_run_journey.rs", "+    // Keychain is empty"))), 1)
    row("each of the named words triggers", [bool(osd.scan(diff("src/a.rs", f"+use {w};"))) for w in
        ("secret_store", "SecretStore", "keychain", "Keychain", "security_framework", "fs_lock", "flock", "fcntl",
         "O_EXLOCK", "keyring")], [True] * 10)

    # Review findings (two seats, 2026-11-12): the parser, the lock APIs, the crate names.
    deleted = ("diff --git a/src/x.rs b/src/x.rs\ndeleted file mode 100644\n--- a/src/x.rs\n+++ /dev/null\n"
               "@@ -1,2 +0,0 @@\n-fn a() {}\n-    secret_store::drop_all();\n")
    row("a removed line of a deleted file triggers, numbered in the old file",
        [(p, n) for p, n, _ in osd.scan(deleted)], [("src/x.rs", 2)])
    for shown in ('+++ "b/src/m\\303\\251.rs"', "+++ b/src/my file.rs\t"):
        quoted = ("diff --git a/x b/x\n--- a/x\n" + shown + "\n@@ -1,0 +1,1 @@\n+    keychain::get();\n")
        row(f"a quoted or spaced path is read ({shown.strip()!r})", len(osd.scan(quoted)), 1)
    tricky = ("diff --git a/src/y.rs b/src/y.rs\n--- a/src/y.rs\n+++ b/src/y.rs\n@@ -5,1 +5,3 @@\n"
              "-- flock note\n+++ added line that starts with plus plus\n+    flock(fd);\n+    after();\n")
    row("a body line starting with '++ ' or '-- ' is content, not a header; numbers stay right",
        [(p, n) for p, n, _ in osd.scan(tricky)], [("src/y.rs", 5), ("src/y.rs", 6)])
    row("hyphenated crate names in Cargo.toml trigger",
        [bool(osd.scan(diff("Cargo.toml", f'+{w} = "1"'))) for w in ("security-framework", "fd-lock", "secret-store", "fs2")],
        [True] * 4)
    row("std file locks trigger by their names",
        [bool(osd.scan(diff("src/a.rs", f"+    {c}"))) for c in ("f.lock_shared()?;", "f.try_lock_exclusive()?;", "File::lock(&f)?;",
                                                                   "use std::os::unix::fs::FileExt;")],
        [True] * 4)
    row("a bare Mutex lock does not trigger", osd.scan(diff("src/a.rs", "+    let g = state.lock();")), [])

    # Round 2 (kimi, muse): case, unlock, renames.
    row("constants and type names count in any case",
        [bool(osd.scan(diff("src/a.rs", f"+{c}"))) for c in ('const KEYCHAIN_SERVICE: &str = "x";', "struct FileLock;", "use crate::KeyRing;")],
        [True] * 3)
    row("an unlock-only change triggers", len(osd.scan(diff("src/a.rs", "+    File::unlock(&f)?;"))), 1)
    renamed = ("diff --git a/src/a.rs b/docs/b.md\nsimilarity index 50%\nrename from src/a.rs\nrename to docs/b.md\n"
               "--- a/src/a.rs\n+++ b/docs/b.md\n@@ -3,1 +3,1 @@\n-    flock(fd);\n+prose\n")
    row("a removed line of a renamed file is read by its old path", [(p, n) for p, n, _ in osd.scan(renamed)], [("src/a.rs", 3)])

    # The check: exit status, message and label.
    msg = osd.verdict(osd.scan(init), labels=[], pr=4839)
    row("unlabelled hit fails", msg is not None, True)
    text = msg or ""
    row("the message names the file and line", "src/cli_support/init.rs:10" in text, True)
    row("the message names the matched line", "secret_store::write_admin" in text, True)
    row("the message gives the exact command", "gh pr edit 4839 --add-label os-int" in text, True)
    row("the message says how to create the label when it is gone", "gh label create os-int" in text, True)
    row("labelled hit passes", osd.verdict(osd.scan(init), labels=["os-int"], pr=4839), None)
    row("the other label does not satisfy it", osd.verdict(osd.scan(init), labels=["os-sensitive"], pr=7) is not None, True)
    row("no hit passes unlabelled", osd.verdict([], labels=[], pr=7), None)
    many = osd.scan(diff("src/a.rs", *[f"+secret_store::x{i}();" for i in range(30)]))
    row("a long list is cut with a count", "20 more" in (osd.verdict(many, labels=[], pr=7) or ""), True)

    # The macOS preview: its fetch rows run in the int job alone, so any code change to it, or to a file its fetch
    # shares with Linux, asks for os-int whatever words it holds.
    preview = [f"src/preview_sandbox/{f}" for f in ("macos/fetch.rs", "npm.rs", "proxy/front.rs", "fetch_registry_tests.rs")]
    row("a preview change triggers in each of its files", [len(osd.scan_preview(diff(f, "+    let n = 1;"))) for f in preview], [1] * 4)
    row("a Linux-only preview file does not", osd.scan_preview(diff("src/preview_sandbox/linux/seccomp.rs", "+    let n = 1;")), [])
    row("a comment or an empty line in it does not", osd.scan_preview(diff(preview[0], "+// why", "+")), [])
    asked = osd.verdict(osd.scan_preview(diff(preview[0], "+    let n = 1;")), labels=[], pr=12, kind="preview") or ""
    row("the message asks for os-int and says what for", ("--add-label os-int" in asked, "macOS preview" in asked), (True, True))

    # The command line, against real repositories shaped like GitHub's pull request merge ref: the base moves on, the
    # pull request's commits are merged into it with --no-ff, HEAD is that merge and HEAD^1 the base it was cut from.
    def make_pr(pr_files: dict[str, bytes | None], base_moves: dict[str, bytes] | None = None,
                base: dict[str, bytes] | None = None, executable: tuple = ()) -> tuple[str, str]:
        """(repo dir, the pull request's head sha) with HEAD checked out at the merge commit. `base` is there before
        the pull request; a None in `pr_files` deletes a file, `executable` changes only a file's mode."""
        tmp = tempfile.mkdtemp()
        def git(*a: str) -> str:
            return subprocess.run(["git", "-C", tmp, "-c", "user.email=t@t", "-c", "user.name=t", *a],
                                  check=True, capture_output=True, text=True).stdout.strip()
        git("init", "-q", "-b", "base")
        (Path(tmp) / "a.rs").write_text("fn a() {}\n")
        for name, data in (base or {}).items():
            (Path(tmp) / name).write_bytes(data)
        git("add", "."); git("commit", "-q", "-m", "base")
        git("checkout", "-q", "-b", "pr")
        for name, data in pr_files.items():
            path = Path(tmp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.unlink() if data is None else path.write_bytes(data)
        for name in executable:
            (Path(tmp) / name).chmod(0o755)
        git("add", "."); git("commit", "-q", "-m", "pr")
        head = git("rev-parse", "HEAD")
        git("checkout", "-q", "base")
        for name, data in (base_moves or {"moved.txt": b"x\n"}).items():
            (Path(tmp) / name).write_bytes(data)
        git("add", "."); git("commit", "-q", "-m", "base moves")
        git("merge", "-q", "--no-ff", "-m", "merge", "pr")
        return tmp, head

    def run_cli(repo: str, second: str, labels: str = "[]", base: str = "HEAD^1", head: str = "HEAD"):
        return subprocess.run([sys.executable, str(Path(osd.__file__)), "--repo", repo, "--base", base, "--head", head,
                               "--pr", "12", "--labels", labels, "--expect-second-parent", second],
                              capture_output=True, text=True)

    repo, pr_head = make_pr({"b.rs": b"fn b() { secret_store::open(); }\n"})
    r = run_cli(repo, pr_head)
    row("the command exits 1 on an unlabelled hit", r.returncode, 1)
    row("and prints the add-label command", "gh pr edit 12 --add-label os-int" in r.stdout + r.stderr, True)
    row("the command exits 0 when labelled", run_cli(repo, pr_head, '["os-int"]').returncode, 0)

    # The base moves on with an OS-sensitive line of its own: only what the pull request brought counts.
    repo, pr_head = make_pr({"b.rs": b"fn b() { keychain::open(); }\n"}, {"c.rs": b"fn c() { flock(1); }\n"})
    moved = run_cli(repo, pr_head)
    row("against the first parent only the pull request's own hit counts", ("b.rs" in moved.stdout, "c.rs" in moved.stdout),
        (True, False))

    # A checkout that is not the pull request's merge commit fails loudly (exit 2), never diffs part of the pull request.
    row("a single-parent head is refused", run_cli(repo, pr_head, base="HEAD~1", head="HEAD^1").returncode, 2)
    row("a merge whose second parent is not the PR head is refused", run_cli(repo, "0" * 40).returncode, 2)
    row("an empty expected head is refused", run_cli(repo, "").returncode, 2)
    row("a short expected head is refused", run_cli(repo, pr_head[:12]).returncode, 2)
    row("a base that is not the first parent is refused", run_cli(repo, pr_head, base="HEAD").returncode, 2)
    row("without --expect-second-parent the command does not run",
        subprocess.run([sys.executable, str(Path(osd.__file__)), "--repo", repo, "--base", "HEAD^1", "--head", "HEAD", "--pr", "12"],
                       capture_output=True, text=True).returncode, 2)

    # Odd bytes in a source file, and a source file git takes for binary, still give a verdict.
    repo, pr_head = make_pr({"d.rs": b"fn d() { /* caf\xe9 */ secret_store::x(); }\n", "e.toml": b"keychain\x00 = 1\n"})
    odd = run_cli(repo, pr_head)
    row("non-UTF-8 and binary-looking sources still give a verdict (exit 1, both files named)",
        (odd.returncode, "d.rs" in odd.stdout, "e.toml" in odd.stdout), (1, True, True))
    # The receiver form of a file unlock counts too.
    row("a receiver-form unlock triggers", len(osd.scan(diff("src/a.rs", "+    guard.unlock()?;"))), 1)

    # OS-process code demands os-sensitive, the macOS lib shard (train 47v: #4951's signal and process-group lines broke
    # three macOS lib tests; the pattern above had no such word). The lookups below fail as assertions, not import
    # errors, on a script that lacks the new words.
    scan_proc = getattr(osd, "scan_proc", lambda d: [])
    alts = [re.compile(w) for w in getattr(osd, "OS_PROC_WORDS", ())]

    def vproc(hits, labels, pr=7):
        return osd.verdict(hits, labels=labels, pr=pr, kind="proc") if hasattr(osd, "scan_proc") else None

    word_rows = ["Signal::TERM", "libc::SIGTERM", "nix::sys::signal::kill", "libc::kill(pid, 15)", "killpg(pgid, 9)",
                 "sigaction(sig, &sa)", "SIG_IGN", "child.start_kill()", "kill_process(pid, sig)",
                 "kill_process_group(pgid, sig)", "test_kill_process(pid)", "child.kill()",
                 'Command::new("kill").arg("-TERM")', "cmd.process_group(0)", "cmd.pre_exec(f)", "setsid()",
                 "getsid(pid)", "setpgid(0, 0)", "getpgid(pid)", "tcsetpgrp(fd, pgid)", "waitpid(pid)",
                 "waitid(P_PID)", "WaitId::Pid(pid)", "c.try_wait()", "out.wait_with_output()",
                 "rustix::process::wait(opts)", "let f = NOHANG;", "child.wait()", "Errno::CHILD", "ESRCH"]
    row("one OS_PROC word per row: each row line matches exactly one alternative",
        [sum(1 for a in alts if a.search(w)) for w in word_rows], [1] * len(word_rows))
    row("each OS_PROC word, alone on an added Rust line, demands os-sensitive",
        [bool(scan_proc(diff("src/a.rs", f"+    {w}"))) for w in word_rows], [True] * len(word_rows))
    row("a removed OS_PROC line counts too", len(scan_proc(diff("src/a.rs", "-    child.start_kill();"))), 1)
    near_misses = ['let name = "kill_process";', "idp.kill()", "live.kill()", "barrier.wait()", "EINTR",
                   "KillSwitch::kill(x)", "fn kill(id: u32, server: &S) {}", "err.raw_os_error()", "// sigterm",
                   "x.Try_Wait()", "Errno::PERM", "SIGNAL_COUNT"]
    row("near misses demand nothing", [w for w in near_misses if scan_proc(diff("src/a.rs", f"+    {w}"))], [])
    # Final-diff review: .kill() counts on an indexed or call-chain receiver too; comment and cfg lines demand nothing,
    # but a code line with a trailing comment does; every spelling inside a grouped word has a row of its own.
    row(".kill() on an indexed or a call-chain receiver demands os-sensitive",
        [bool(scan_proc(diff("src/a.rs", f"+    {w}"))) for w in ("children[0].kill();", "child.lock().unwrap().kill();")],
        [True, True])
    non_code = ["// SIGTERM goes first", "/// Sends SIGKILL to the group", "//! waitpid loop", "/* setsid */",
                '#[cfg(feature = "process_group")]', "#![cfg(not(feature = \"process_group\"))]"]
    row("comment and cfg lines demand nothing", [w for w in non_code if scan_proc(diff("src/a.rs", f"+    {w}"))], [])
    row("a code line with a trailing comment still demands os-sensitive",
        bool(scan_proc(diff("src/a.rs", "+    libc::kill(pid, 15); // SIGTERM"))), True)
    # Delta review: only the leading comment or cfg attribute is set aside; code after it on the same line counts.
    row("code after a leading block comment or cfg attribute still demands os-sensitive",
        [bool(scan_proc(diff("src/a.rs", f"+    {w}"))) for w in
         ("/* note */ libc::kill(pid, 15);", "#[cfg(unix)] fn f() { libc::kill(pid, 15); }",
          '#[cfg(feature = "] //")] fn f() { libc::kill(pid, 15); }',
          "/* outer /* inner */ // still outer */ libc::kill(pid, 15);")], [True, True, True, True])
    spellings = ["SIG" + s for s in "TERM KILL INT HUP QUIT CHLD STOP CONT USR1 USR2 PIPE ALRM".split()] + [
        "SIG_IGN", "SIG_DFL", "WaitId::All", "WaitIdOptions::EXITED", "Errno::CHILD", "Errno::SRCH", "Errno::INTR",
        "ESRCH", "ECHILD", "Signal::KILL"]
    row("every spelling inside a grouped word demands os-sensitive",
        [w for w in spellings if not scan_proc(diff("src/a.rs", f"+    let x = {w};"))], [])
    row("an OS word in TOML or markdown demands nothing",
        (scan_proc(diff("Cargo.toml", '+signal-hook = "0.3"')), scan_proc(diff("README.md", "+Send SIGTERM first."))),
        ([], []))
    row("an os-int line alone demands os-int, not os-sensitive",
        (bool(osd.scan(diff("src/a.rs", "+    secret_store::open();"))), scan_proc(diff("src/a.rs", "+    secret_store::open();"))),
        (True, []))
    both = diff("src/a.rs", "+    keychain::store(pid); libc::kill(pid, libc::SIGTERM);")
    row("one line with both kinds demands both labels", (bool(osd.scan(both)), bool(scan_proc(both))), (True, True))
    pmsg = vproc(scan_proc(both), labels=["os-int"], pr=4951) or ""
    row("with only os-int, the os-sensitive message names its command and the label timing",
        ("gh pr edit 4951 --add-label os-sensitive" in pmsg, "next run" in pmsg, "src/a.rs:10" in pmsg), (True, True, True))
    row("os-sensitive satisfies the proc check; os-int does not",
        (vproc(scan_proc(both), labels=["os-sensitive"]), vproc(scan_proc(both), labels=["os-int"]) is not None), (None, True))
    culprit = ("diff --git a/src/transport/stdio_child_tree.rs b/src/transport/stdio_child_tree.rs\n"
               "--- a/src/transport/stdio_child_tree.rs\n+++ b/src/transport/stdio_child_tree.rs\n@@ -310,1 +310,1 @@\n"
               "-                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);\n"
               "+        let sent = self.wrapper.start_kill();\n"
               "diff --git a/src/backend/stop_deadline_early_tests.rs b/src/backend/stop_deadline_early_tests.rs\n"
               "--- a/src/backend/stop_deadline_early_tests.rs\n+++ b/src/backend/stop_deadline_early_tests.rs\n"
               "@@ -88,1 +88,0 @@\n-        \"the tree ended without the SIGTERM its graceful plan sends first\"\n")
    row("#4951's culprit lines, unlabelled, fail and name os-sensitive",
        ("--add-label os-sensitive" in (vproc(scan_proc(culprit), labels=["no-changelog"], pr=4951) or ""),
         sorted({p for p, _, _ in scan_proc(culprit)})),
        (True, ["src/backend/stop_deadline_early_tests.rs", "src/transport/stdio_child_tree.rs"]))
    repo, pr_head = make_pr({"f.rs": b"fn f(c: &mut Child) { c.start_kill().ok(); }\n"})
    cli = run_cli(repo, pr_head)
    row("the command exits 1 naming os-sensitive on an unlabelled OS-process hit, 0 when labelled",
        (cli.returncode, "--add-label os-sensitive" in cli.stdout, run_cli(repo, pr_head, '["os-sensitive"]').returncode),
        (1, True, 0))

    windows_rows(row, make_pr)

    for e in errors:
        print(f"os-sensitive-diff: {e}")
    if not errors:
        print("os-sensitive-diff: content triggers (secret store, keychain, file locks: os-int; signals, process groups, "
              "reaping, process errno in Rust: os-sensitive); docs, names and cfg lines do not; the failure names the "
              "lines and each missing label's command")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
