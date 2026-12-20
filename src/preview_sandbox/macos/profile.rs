// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Seatbelt profile text a macOS preview runs under (ADR-027).
//! Proof stub: compiles and answers wrongly, so each row fails by its own
//! assertion.

use std::path::{Path, PathBuf};

use crate::preview_sandbox::Refusal;

/// Where a phase may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// The run phase: no network rule at all, so everything is denied.
    Nothing,
    /// The fetch phase: only the gateway's proxy on this loopback port.
    Proxy { port: u16 },
}

/// What a profile is built from.
#[derive(Debug)]
pub(super) struct ProfileInputs<'a> {
    pub(super) home: &'a Path,
    pub(super) protected: &'a [PathBuf],
    pub(super) reach: Reach,
}

/// A profile's text and the values it enforces, for the `Isolation` report.
#[derive(Debug, Default)]
pub(super) struct Profile {
    pub(super) text: String,
    pub(super) readable: Vec<String>,
    pub(super) listed_only: Vec<String>,
    pub(super) writable: Vec<String>,
    pub(super) hidden: Vec<String>,
}

pub(super) fn quote(path: &Path, _role: &str) -> Result<String, Refusal> {
    Ok(format!("\"{}\"", path.display()))
}

pub(super) fn build(inputs: &ProfileInputs<'_>) -> Result<Profile, Refusal> {
    let _ = (inputs.protected, inputs.reach);
    if let Reach::Proxy { port } = inputs.reach {
        let _ = port;
    }
    Ok(Profile {
        text: format!("(allow file-read* (subpath \"{}\"))", inputs.home.display()),
        ..Profile::default()
    })
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
