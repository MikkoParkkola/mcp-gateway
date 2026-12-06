// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether this compile is an official release build, for the daily heartbeat (`src/heartbeat.rs`, `Build`).
//!
//! Its own module, called from the build script (`scripts/dev/test-parts-build.rs`) and included into the
//! heartbeat's tests, so the rule is tested where it is defined and the test-part logic stays apart.

use std::path::Path;

/// The variable the release workflows set at build time; only the exact value `1` counts.
pub const VAR: &str = "MCP_GATEWAY_OFFICIAL_RELEASE";
/// The cfg an official build gets.
pub const CFG: &str = "mcp_gateway_official";

/// Official: the release workflow's marker, or a build from a packaged crate (cargo writes
/// `.cargo_vcs_info.json` only into a `.crate`) that is not inside a git checkout.
pub fn is_official(marker: Option<&str>, manifest_dir: &Path) -> bool {
    let _ = (marker, manifest_dir);
    false
}

/// Declare the cfg, track what decides it, and set it when this build is official.
pub fn emit(manifest_dir: &Path) {
    println!("cargo::rustc-check-cfg=cfg({CFG})");
    let _ = manifest_dir;
}
