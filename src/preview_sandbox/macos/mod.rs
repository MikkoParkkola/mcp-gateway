// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS sandbox (ADR-027): each phase runs under a Seatbelt profile
//! through `/usr/bin/sandbox-exec`. Dark until the macOS flip: on macOS
//! `start_preview` and `availability` still refuse (`staged_dark.tsv`).
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the macOS flip wires it to start_preview")
)]

pub(super) mod profile;

pub(super) mod home;
pub(super) mod home_image;
pub(super) mod home_info;
pub(super) mod watchdog;
