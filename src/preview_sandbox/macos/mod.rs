// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS sandbox (ADR-027): each phase runs under a Seatbelt profile
//! through `/usr/bin/sandbox-exec`.
#![cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "elsewhere only the portable rows run it")
)]

#[cfg(target_os = "macos")]
use std::ffi::OsString;
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use super::{Refusal, StartFailed, Started, Target};
#[cfg(target_os = "macos")]
use probe_run::{CanaryPlace, Launcher};

#[cfg(target_os = "macos")]
pub(super) mod fetch;
#[cfg(all(test, target_os = "macos"))]
use super::fetch_registry;
#[cfg(target_os = "macos")]
mod helper;
pub(super) mod home_info;
pub(super) mod node;
pub(super) mod plan;
pub(super) mod probe;
#[cfg(target_os = "macos")]
pub(super) mod probe_run;
pub(super) mod profile;

pub(super) mod home;
pub(super) mod home_image;
#[cfg(target_os = "macos")]
pub(super) mod launch;
pub(super) mod scan;
pub(super) mod watchdog;

/// The environment variable every preview process inherits (ADR-027
/// Cleanup); its value is the preview id.
pub(crate) const MARK: &str = "MCP_PREVIEW_MARK";

/// `start_preview`'s macOS half. A Mac has no runtime folder to pass on.
#[cfg(target_os = "macos")]
pub(super) async fn start(
    gateway: PathBuf,
    target: Target,
    extra: Vec<PathBuf>,
    deadline: tokio::time::Instant,
    (ca_bundle, _): (Option<OsString>, Option<OsString>),
) -> Result<Started, Box<StartFailed>> {
    let order = fetch::Order::new(deadline, ca_bundle);
    launch::start(gateway, target, extra, order).await
}

/// Whether a preview's home has a place, by the start's own check. Path
/// lookups alone, so the route asks it before each preview.
#[cfg(target_os = "macos")]
pub(super) fn home_has_place(extra: &[PathBuf]) -> Result<(), Refusal> {
    launch::home_place(extra, None).map(|_| ())
}

/// Whether this Mac runs previews: it can end them, and the probe passes.
#[cfg(target_os = "macos")]
pub(super) async fn probe(gateway: &Path, extra: &[PathBuf]) -> Result<(), Refusal> {
    launch::can_end(crate::transport::kill_available())?;
    let (launcher, place) = (Launcher::AtItsPath, CanaryPlace::DataDir);
    probe_run::probe_with(gateway, launcher, place, extra).await
}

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
