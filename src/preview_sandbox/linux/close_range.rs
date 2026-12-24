// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Linux helper's first step when the gateway handed down descriptors:
//! close every descriptor from 3 up, so a gateway started from make, an
//! editor or a terminal multiplexer, holding descriptors without
//! close-on-exec, still gets its previews (ADR-027). A gateway with none
//! makes no call.
//!
//! One `close_range` system call, the only `unsafe` here and the reason this
//! file is on the unsafe allowlist: no safe crate we use offers it (rustix
//! 1.1.6 and nix 0.31.3 have none), and the alternative, a shell that closes
//! them, cannot on Linux (dash takes one-digit numbers only). The raw call,
//! not the glibc wrapper, so musl builds have it too. Child-side only: a
//! private module of the helper, so nothing else can call it; in the gateway
//! it would close the gateway's own descriptors.
#![allow(unsafe_code, reason = "the one close_range call; see the module docs")]

/// Close every descriptor from 3 up in this process. The result is ignored
/// on purpose: an error (ENOSYS on an old kernel, or a filter returning one)
/// leaves the helper's descriptor check right after it to decide, so the two
/// can never disagree. A filter that kills the process on the call is outside
/// that: the preview then fails at the start.
pub(super) fn close_inherited() {
    let (first, last, flags): (libc::c_uint, libc::c_uint, libc::c_uint) =
        (3, libc::c_uint::MAX, 0);
    // SAFETY: the helper calls this first, in a process with one thread,
    // after only a descriptor check whose listing is already closed; its own
    // code holds nothing open, no Rust object owns a descriptor from 3 up, so
    // closing them breaks no owner. The call takes plain integers and touches
    // no memory of ours.
    let _ = unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) };
}
