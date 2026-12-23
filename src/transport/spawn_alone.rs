// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One child spawn at a time on macOS.

/// Run `spawn` (a `Command::spawn()` call) while no other spawn that goes
/// through here runs. On every system but macOS this only calls `spawn`.
///
/// Why, read in Rust std 1.99.1, the toolchain this repository pins: on macOS
/// std makes every pipe with `pipe()` and marks it close-on-exec one step later
/// (`library/std/src/sys/pipe/unix.rs`, lines 34-39; Linux uses `pipe2`). A
/// child started by a bare name (`npx`, `uvx`, `python3`) with PATH in its
/// environment is forked and exec'd instead of started with `posix_spawn`
/// (`library/std/src/sys/process/unix/unix.rs`, line 469), and the parent reads
/// its exec-error pipe until EOF (lines 137-140). A fork that lands in another
/// spawn's gap carries that spawn's pipe ends into its own child, for as long as
/// that child lives:
/// - the exec-error pipe: the other `spawn()` blocks, with no error;
/// - a stdout pipe: a reader of the other child's output sees no EOF, so a
///   backend's exit is noticed late and an `output()` call never returns.
///
/// Use it for every spawn whose child is long-lived (stdio backends) and every
/// spawn whose output is read to the end while the gateway runs. Only the
/// spawn goes inside: wait for the child, or read its output, after this
/// returns, or one slow child holds up every other start. The lock is a
/// synchronous one taken in async callers, with no await while it is held: a
/// spawn lasts milliseconds.
// ponytail: one process-wide lock; drop it when std makes pipes atomically on macOS.
pub(crate) fn spawn_alone<T>(spawn: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "macos")]
    let _alone = {
        static SPAWN: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        SPAWN.lock()
    };
    spawn()
}
