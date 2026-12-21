// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap discover --write-config`: the write of discovered servers into a config, and its dry run. Moved from
//! `entry.rs` for the file-size ceiling.

use std::path::Path;

use crate::commands;

/// Write discovered servers to a config file, literal env and header values
/// through the secret store. Returns the file, how many servers were written
/// and how many were skipped; each skipped one is named on stderr with its
/// reasons, never a value.
///
/// # Errors
///
/// Nothing was written: every server was skipped, the secret store refused,
/// or the file could not be loaded or saved.
pub(crate) fn write_discovered_to_config(
    servers: &[crate::discovery::DiscoveredServer],
    config_path: Option<&Path>,
    mode: crate::commands::config_write::CommentLoss,
) -> crate::Result<(std::path::PathBuf, usize, usize)> {
    use crate::cli_support::{Outcome, describe_skipped, plan_adopt_literals};

    let path = discovered_config_path(config_path);

    // The outcomes are `apply`'s: a server the opened store cannot keep is skipped there.
    let outcomes =
        commands::config_write::write(&path, mode, |config| plan_adopt_literals(config, servers))
            .map_err(crate::Error::Config)?
            .outcomes;
    for skipped in outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::Skipped { .. }))
    {
        eprintln!(
            "⚠️  Skipped discovered server {}",
            describe_skipped(std::slice::from_ref(skipped))
        );
    }
    let written = outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::Adopted { .. }))
        .count();
    Ok((path, written, outcomes.len() - written))
}

/// The config `cap discover --write-config` writes: `--config-path`, or the discovered-servers file.
pub(crate) fn discovered_config_path(config_path: Option<&Path>) -> std::path::PathBuf {
    config_path.map_or_else(
        || std::path::PathBuf::from("mcp-gateway-discovered.yaml"),
        std::path::Path::to_path_buf,
    )
}

/// `write_discovered_to_config`'s dry run: the same plan, printed on `out` and dropped. A refusal is the real
/// run's own.
///
/// # Errors
///
/// What `write_discovered_to_config` would refuse before writing.
pub(crate) fn preview_discovered_config(
    servers: &[crate::discovery::DiscoveredServer],
    config_path: Option<&Path>,
    mode: crate::commands::config_write::CommentLoss,
    out: &mut dyn std::io::Write,
) -> crate::Result<()> {
    let path = discovered_config_path(config_path);
    commands::config_write::preview(
        &path,
        mode,
        |config| crate::cli_support::plan_adopt_literals(config, servers),
        out,
    )
    .map(drop)
    .map_err(crate::Error::Config)
}
