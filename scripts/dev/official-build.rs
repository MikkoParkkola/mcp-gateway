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
    marker == Some("1")
        || (manifest_dir.join(".cargo_vcs_info.json").is_file()
            && git_absent(&std::fs::symlink_metadata(manifest_dir.join(".git"))))
}

/// `.git` is absent only when the probe says not found; any other error counts as present, so a probe
/// that cannot answer leaves the build unofficial (its heartbeat reports the version with `+source`).
pub fn git_absent(probe: &std::io::Result<std::fs::Metadata>) -> bool {
    matches!(probe, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Declare the cfg, track what decides it, and set it when this build is official.
///
/// No rerun line for `.git`: a directory rerun path makes cargo rescan everything under it, so every git
/// write would rebuild. The cost: `git init` inside an unpacked crate that was already built leaves it
/// official until something else triggers a rebuild.
pub fn emit(manifest_dir: &Path) {
    println!("cargo::rerun-if-env-changed={VAR}");
    println!("cargo::rustc-check-cfg=cfg({CFG})");
    if manifest_dir.join(".cargo_vcs_info.json").exists() {
        println!("cargo::rerun-if-changed=.cargo_vcs_info.json");
    }
    if is_official(std::env::var(VAR).ok().as_deref(), manifest_dir) {
        println!("cargo::rustc-cfg={CFG}");
    }
}
