# ADR-030: One scoped `unsafe` module for the macOS process table

- **Status**: Accepted, 2026-11-12 (maintainer decision, option A: one macOS-only file of
  `unsafe` code). Vetoable until the implementing PR merges.
- **Relates to**: ADR-016 (scoped `unsafe`), `#![deny(unsafe_code)]` (`src/lib.rs`), the
  stop-budget work (a backend's stop is bounded; its descendants die with it).

## Context

A stdio backend that is itself a gateway runs its own backends in their own process
groups, so the outer's group kill never reaches them. The descendant sweep
(`src/transport/stdio_sweep.rs`) walks the process tree before the kill, freezes it,
verifies it and kills it. It reads the tree through a table: on Linux `/proc` and
pidfds (safe `std` and `rustix`), on macOS libproc. libproc has no safe route in the
standard library or in `rustix`.

Alternatives considered:

- Spawning `ps`. Forks inside a deadline-bound stop, and its start time is one second
  wide, which weakens the pid-reuse check the sweep relies on. Rejected.
- The `libproc` crate. A new dependency that wraps the same two calls in the same
  `unsafe`. Rejected.

## Decision

Allow `unsafe` in exactly one more module, `src/transport/stdio_sweep_macos.rs`
(macOS-only calls; the file parses everywhere, so the allowlist scan sees it on every
host). It calls `libc` (already in `Cargo.lock`; now a macOS target dependency) and
only these functions: `proc_listallpids` and `proc_pidinfo` with `PROC_PIDTBSDINFO`.
Signals go through `rustix::process::kill_process`, which is safe. Adding any other
libproc call is an amendment to this ADR. `src/unsafe_allowlist_tests.rs` pins the
module list and checks that every `unsafe` block in the file names its contract.

**Amended 2026-12-20, for the macOS preview's memory watchdog (ADR-027's 4 GiB bound,
which `RLIMIT_AS` cannot hold on macOS):** one more call, `proc_pid_rusage` with
`RUSAGE_INFO_V0`, the oldest record flavor that carries `ri_phys_footprint`. It is read
under contracts 1 and 8 below and is the only call added; the same module also lists a
process group's live members with the calls already allowed. The three reads the
watchdog needs (a member's footprint, the group's live members, the leader's start time)
are re-exported crate-wide and nothing else of the module is.

**Amended 2026-12-23, for the macOS preview's escapee scan (ADR-027 Cleanup):** one more
call, `sysctl` with `CTL_KERN, KERN_PROCARGS2, <pid>`, which reads a process's
start-time arguments and environment. No dependency in `Cargo.lock` wraps it safely:
nix 0.31 (built with `net` and `signal`) and rustix 1.1 have no `KERN_PROCARGS2` call,
and `libc` offers only the raw `unsafe fn sysctl`. No crate is added for it. It is read
under contracts 1 and 9 below. Its one reader, `marked`, takes a pid and the marker entry
and answers present, absent or unreadable. The scan also reads each process's identity
with `proc_pidinfo` flavour `PROC_PIDT_BSDINFOWITHUNIQID` (18), which returns
`proc_bsdinfo` and the process's unique id and pid version in one call (`identity`). It
kills only by that identity: `proc_signal_with_audittoken` (libproc.h, macOS 14.4 and
later; previews are promised on macOS 15 or later, ADR-027), found once at run time with `dlsym`, because a binary that linked it would not
start on older macOS. The kernel signals the process with that pid and pid version, or
answers ESRCH. Contract 10 covers these three. The pid list (`listing`) is one size
query and one fill, both already allowed, into a buffer ten slots below the kernel's cap,
so a fill that uses every slot reads as possibly cut. `listing`, `identity`, `marked`,
`kill_identity` and `kill_available` are re-exported crate-wide, beside the watchdog's
three reads.

## Safety contract

Every `unsafe` block carries a `// SAFETY:` comment naming which of these it relies on.

1. **Ownership.** Every buffer is a Rust-owned `Vec<i32>` (pids) or a stack value
   (`proc_bsdinfo`) that outlives the call. Nothing the kernel allocates is kept.
2. **Sizing.** The pid count can change between the size call and the fill call. The
   buffer is sized from the first call plus headroom with checked arithmetic and a hard
   cap; a fill that is full (count not below the slot count) means "list again", and
   the count the kernel returns is clamped to the buffer before any read.
3. **Short reads.** `proc_pidinfo` is accepted only when it returns exactly
   `size_of::<proc_bsdinfo>()` and the record names the pid asked for; anything else is
   "no such process".
4. **Identity.** The start time is `pbi_start_tvsec` and `pbi_start_tvusec`
   combined at microsecond resolution with checked arithmetic. A pid is signalled only
   after an identity re-read, and only after the sweep has stopped it.
5. **Privacy.** `pbi_comm` and `pbi_name` are never read; no command line leaves the
   module.
6. **Errors.** For `proc_listallpids` and `proc_pidinfo`, a negative or zero return is
   a refusal, never a partial result. `proc_pid_rusage` returns 0 on success; its rule
   is 8.
7. **No global state.**
8. **The usage record (amendment).** `proc_pid_rusage` writes into a stack
   `rusage_info_v0` that outlives the call, of the flavor the call is given; libc types
   the buffer argument as a pointer to `rusage_info_t`, so the record's address is cast
   to it. The record is read only after a return of exactly 0; any other return means
   the footprint is unknown, and nothing in the record is read.
9. **The argument record (amendment).** `sysctl(KERN_PROCARGS2)` writes into a
   Rust-owned `Vec<u8>` the caller keeps for one scan, which `marked` sets to 1 MiB of
   zeros (macOS `ARG_MAX`) before each call. The length passed
   in is that buffer's length, so the kernel writes at most that many bytes. Only the
   first `returned` bytes of a call that returned 0 are read. A failed call, an empty
   return, or a return as long as the buffer (the record may be cut off) is unreadable.
   The bytes are lent to the safe decoder `transport::procargs::decode`, which returns
   only present, absent or unreadable. Nothing of the record is kept, logged or
   returned, and the buffer is wiped with `zeroize` before `marked` returns, after every
   read. This narrows contract 5
   for this one call: the record holds a command line and an environment, and neither
   leaves `marked`.
10. **Identity and the kill by identity (amendment).** Flavour 18 writes into a stack
    `proc_bsdinfowithuniqid` of exactly its size. libc does not define it, so
    `proc_uniqidentifierinfo` is declared here as `repr(C)` and its 56 bytes are checked
    at compile time. The record is read only after a return of exactly that size and a
    `pbi_pid` equal to the pid asked; a short return is a failed read. `dlsym` is given
    Darwin's search-everything handle and a NUL-terminated literal, and a non-null answer
    is the libproc function of the declared type. The kill passes a live `audit_token_t`
    (`repr(C)`, 32 bytes, checked at compile time) holding only the pid in `val[5]` and
    the pid version in `val[7]`, the two words the kernel's lookup reads. Without the
    function, nothing is killed by pid: macOS previews are refused.

## Consequences

- The crate's `unsafe` surface grows by one reviewed macOS file with a written contract
  and the allowlist fence; Linux and Windows builds do not compile its calls.
- macOS has no pidfd: its signals go by pid after an identity re-read, with the
  stop-verify-kill order that keeps the reuse window closed.
