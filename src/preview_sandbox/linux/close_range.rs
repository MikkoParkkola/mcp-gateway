// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Linux helper's first step: close every descriptor from 3 up, so a
//! gateway started from make, an editor or a terminal multiplexer, holding
//! descriptors without close-on-exec, still gets its previews (ADR-027).
//!
//! One `close_range` system call, the only `unsafe` here and the reason this
//! file is on the unsafe allowlist: no safe crate we use offers it (rustix
//! 1.1.6 and nix 0.31.3 have none), and the alternative, a shell that closes
//! them, cannot on Linux (dash takes one-digit numbers only). The raw call,
//! not the glibc wrapper, so musl builds have it too. Child-side only: called
//! by the helper and nothing else (a source row pins that); in the gateway it
//! would close the gateway's own descriptors.
#![allow(unsafe_code, reason = "the one close_range call; see the module docs")]

/// Close every descriptor from 3 up in this process. The result is ignored
/// on purpose: the helper's descriptor check right after it decides, so an
/// old kernel (ENOSYS) or a filter that refuses the call leaves today's named
/// refusal in place, and the two can never disagree.
pub(super) fn close_inherited() {
    // SAFETY: the helper calls this as its very first step, in a process with
    // one thread, before its own code has opened anything; no Rust object owns
    // a descriptor from 3 up, so closing them breaks no owner. The call takes
    // plain integers and touches no memory of ours.
    let _ = unsafe { libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32) };
}
