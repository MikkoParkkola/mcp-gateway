// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The official-build rule and the package's build script (Cargo.toml's
//! `build`), which prints the cfg; the heartbeat rows include this file as a
//! module to test the rule itself. A build this rule calls official compiles
//! with `cfg(mcp_gateway_official)`, and its heartbeat reports the plain
//! version; every other build adds `+source`.

use std::path::{Path, PathBuf};

/// The variable the release jobs set to `1` to mark an official build.
pub const MARKER: &str = "MCP_GATEWAY_OFFICIAL_RELEASE";

/// Official when the marker is exactly `1`, or when `manifest_dir` is an
/// unpacked published crate (`.cargo_vcs_info.json` a regular file) that is
/// not inside a git checkout or worktree.
pub fn is_official(marker: Option<&str>, manifest_dir: &Path) -> bool {
    if marker == Some("1") {
        return true;
    }
    let packaged = std::fs::symlink_metadata(manifest_dir.join(".cargo_vcs_info.json"))
        .is_ok_and(|meta| meta.is_file());
    packaged && git_absent(&std::fs::symlink_metadata(manifest_dir.join(".git")))
}

/// Whether a `.git` probe proves there is none: only "not found" does; any
/// other answer (a dir, a file, a refused probe) keeps the build unofficial.
pub fn git_absent(probe: &std::io::Result<std::fs::Metadata>) -> bool {
    probe
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// What the build script prints for this compile.
pub fn print_cargo_lines() {
    println!("cargo:rustc-check-cfg=cfg(mcp_gateway_official)");
    println!("cargo:rerun-if-env-changed={MARKER}");
    println!("cargo:rerun-if-changed=scripts/dev/official-build.rs");
    let marker = std::env::var(MARKER).ok();
    let dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_default();
    if is_official(marker.as_deref(), &dir) {
        println!("cargo:rustc-cfg=mcp_gateway_official");
    }
}

/// The build script's entry point.
fn main() {
    print_cargo_lines();
}
