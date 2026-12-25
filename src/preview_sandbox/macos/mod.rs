// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS sandbox (ADR-027): each phase runs under a Seatbelt profile
//! through `/usr/bin/sandbox-exec`. Dark until the macOS flip: on macOS
//! `start_preview` and `availability` still refuse (`staged_dark.tsv`), and
//! nothing starts the helper subcommand.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the macOS flip wires it to start_preview")
)]

// The fetch, part of the launch and as dark.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
mod fetch;
// The Linux fetch rows' fake npm registry, for this system's rows.
#[cfg(tp1)]
#[cfg(all(test, target_os = "macos"))]
#[path = "../linux/fetch_registry.rs"]
mod fetch_registry;
#[cfg(target_os = "macos")]
mod helper;
pub(super) mod home_info;
pub(super) mod node;
pub(super) mod plan;
pub(super) mod probe;
// Only the probe's test door runs it until the macOS flip.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
pub(super) mod probe_run;
pub(super) mod profile;

pub(super) mod home;
pub(super) mod home_image;
// The launch, dark: only the rows' door starts it until the macOS flip.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
pub(super) mod launch;
pub(super) mod scan;
pub(super) mod watchdog;

/// The environment variable every preview process inherits (ADR-027
/// Cleanup); its value is the preview id.
pub(crate) const MARK: &str = "MCP_PREVIEW_MARK";

/// Run `args` as the helper when they name it; `None` for any other command.
#[cfg(target_os = "macos")]
pub(super) fn dispatch(args: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
    use crate::preview_sandbox::helper_args::{SANDBOX, refuse};
    (args.get(1)?.to_str()? == SANDBOX).then(|| {
        let arg = args.get(2);
        let parsed = if arg.is_some_and(|arg| arg == plan::FROM_STDIN) {
            plan::parse_from(std::io::stdin().lock())
        } else {
            plan::parse(arg)
        };
        match parsed {
            Ok(plan) => helper::run(&plan),
            Err(e) => refuse(&e),
        }
    })
}
