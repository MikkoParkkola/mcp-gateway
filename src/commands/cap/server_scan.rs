// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap discover`: finding MCP servers on this machine, the shadow scan, and
//! printing what either found. Moved from `cap.rs` for the file-size ceiling.

use crate::cli::stdout::println;

use std::io::Write as _;
use std::process::ExitCode;

use mcp_gateway::discovery::{
    AutoDiscovery,
    shadow::{ShadowRemediationAction, ShadowScanReport},
};

use super::super::config_write::{CommentLoss, RewriteMode};
use super::super::{CliExit, fail, write_remedy};
use super::render::{render_server_entry, render_shadow_report};

pub(super) async fn cap_discover(
    format: String,
    write_config: bool,
    config_path: Option<std::path::PathBuf>,
    shadow: bool,
    gateway_config: Option<std::path::PathBuf>,
    mode: CommentLoss,
    write: RewriteMode,
) -> ExitCode {
    let discovery = AutoDiscovery::new();
    let structured_output = matches!(format.as_str(), "json" | "yaml");
    if !structured_output {
        println!("🔍 Discovering MCP servers...\n");
    }
    match discovery.discover_all().await {
        Ok(servers) => {
            if shadow {
                return cap_discover_shadow(
                    servers,
                    &format,
                    gateway_config,
                    write_config,
                    config_path,
                    mode,
                    write,
                )
                .await;
            }

            // In json/yaml mode stdout carries only the document; every other
            // line goes to stderr so the output parses as one value (#1909).
            // A writer, not a closure taking text: each line below is its
            // own output site for the discovery output guard.
            let mut say: Box<dyn std::io::Write> = if structured_output {
                Box::new(std::io::stderr())
            } else {
                Box::new(std::io::stdout())
            };
            if servers.is_empty() {
                if structured_output {
                    print_discovered_servers(&servers, &format);
                }
                let _ = writeln!(say, "{DISCOVER_EMPTY}");
                if write_config && write == RewriteMode::DryRun {
                    // No early success without the preview: nothing found is nothing to change.
                    let path = crate::cli::entry::discovered_config_path(config_path.as_deref());
                    super::super::dry_run::unchanged(
                        &mut say,
                        &mcp_gateway::cli_support::shown(&path.display().to_string()).to_string(),
                    );
                }
                return ExitCode::SUCCESS;
            }
            print_discovered_servers(&servers, &format);
            if write_config && write == RewriteMode::DryRun {
                if let Err(e) = crate::cli::entry::preview_discovered_config(
                    &servers,
                    config_path.as_deref(),
                    mode,
                    &mut say,
                ) {
                    return fail(
                        CliExit::LocalFailure,
                        &failure_line("Failed to write config", &e).to_string(),
                        &write_remedy(config_path.as_deref()),
                    );
                }
            } else if write_config {
                let _ = writeln!(say, "\n📝 Writing discovered servers to config...");
                match crate::cli::entry::write_discovered_to_config(
                    &servers,
                    config_path.as_deref(),
                    mode,
                ) {
                    Ok((path, written, skipped)) => {
                        let _ = writeln!(
                            say,
                            "✅ Wrote {written} server(s) to {}; skipped {skipped}",
                            path.display()
                        );
                        let _ = writeln!(
                            say,
                            "\nTo use discovered servers, start gateway with: mcp-gateway -c {}",
                            path.display()
                        );
                    }
                    Err(e) => {
                        return fail(
                            CliExit::LocalFailure,
                            &failure_line("Failed to write config", &e).to_string(),
                            &write_remedy(config_path.as_deref()),
                        );
                    }
                }
            } else {
                let _ = writeln!(
                    say,
                    "\n💡 To add these servers to your gateway config, run:"
                );
                let _ = writeln!(say, "   mcp-gateway cap discover --write-config");
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &failure_line("Discovery failed", &e).to_string(),
            "The message names the source that failed; rerun once it is fixed.",
        ),
    }
}

/// Handle `cap discover --shadow`: show only servers that are not registered
/// as backends in the gateway configuration.
async fn cap_discover_shadow(
    discovered: Vec<mcp_gateway::discovery::DiscoveredServer>,
    format: &str,
    gateway_config: Option<std::path::PathBuf>,
    write_config: bool,
    output_config_path: Option<std::path::PathBuf>,
    mode: CommentLoss,
    write: RewriteMode,
) -> ExitCode {
    // Resolve which gateway config to load. Try the provided path first, then
    // fall back to `gateway.yaml` in the current directory.
    let compare_config_path =
        gateway_config.unwrap_or_else(|| std::path::PathBuf::from("gateway.yaml"));

    let loaded = mcp_gateway::config::Config::load(Some(&compare_config_path)).ok();
    let registered_names: std::collections::HashSet<String> = if let Some(config) = &loaded {
        config.backends.keys().cloned().collect()
    } else {
        // Config not found or unreadable — all discovered servers are unregistered.
        eprintln!(
            "⚠️  Could not load gateway config from '{}'; \
             treating all discovered servers as unregistered.",
            compare_config_path.display()
        );
        std::collections::HashSet::new()
    };

    let shadow_servers: Vec<_> = discovered
        .iter()
        .filter(|s| !registered_names.contains(&s.name))
        .cloned()
        .collect();
    // The record key is only read here, never created: a report keys its
    // URL asset ids with the gateway's key, or says they are for this run.
    let report = ShadowScanReport::from_discovered(
        &discovered,
        &registered_names,
        Some(&compare_config_path),
        loaded.as_ref(),
        &mcp_gateway::config_persistence::gateway_data_dir(),
    );
    let adoptable_names: std::collections::HashSet<&str> = report
        .assets
        .iter()
        .filter(|asset| asset.remediation.action == ShadowRemediationAction::AdoptIntoGateway)
        .map(|asset| asset.name.as_str())
        .collect();

    match format {
        "json" => println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        ),
        "yaml" => println!("{}", crate::yaml::to_string(&report).unwrap_or_default()),
        _ => print_shadow_report(&report),
    }

    if !write_config {
        return ExitCode::SUCCESS;
    }
    let apply_path = output_config_path.unwrap_or_else(|| compare_config_path.clone());
    if shadow_servers.is_empty() {
        if write == RewriteMode::DryRun {
            // No early success without the preview: no unregistered server is nothing to change.
            super::super::dry_run::unchanged(
                &mut std::io::stderr(),
                &mcp_gateway::cli_support::shown(&apply_path.display().to_string()).to_string(),
            );
        }
        return ExitCode::SUCCESS;
    }
    let adoptable_servers: Vec<_> = shadow_servers
        .iter()
        .filter(|server| adoptable_names.contains(server.name.as_str()))
        .cloned()
        .collect();
    if adoptable_servers.is_empty() {
        // Nothing written is a failure a script can see.
        return fail(
            CliExit::LocalFailure,
            "No adoptable local shadow servers found; leaving gateway config unchanged.",
            "Review the report actions before changing network or sensitive findings.",
        );
    }
    match write {
        RewriteMode::DryRun => preview_shadow_adoption(&adoptable_servers, &apply_path, mode),
        RewriteMode::Apply => {
            adopt_shadow_servers(&adoptable_servers, shadow_servers.len(), &apply_path, mode)
        }
    }
}

/// `cap discover --shadow --write-config --dry-run`: the adoption of `adoptable` into `apply_path` planned and
/// printed on stderr, where this command's status lines go; nothing is written.
fn preview_shadow_adoption(
    adoptable: &[mcp_gateway::discovery::DiscoveredServer],
    apply_path: &std::path::Path,
    mode: CommentLoss,
) -> ExitCode {
    match crate::cli::entry::preview_discovered_config(
        adoptable,
        Some(apply_path),
        mode,
        &mut std::io::stderr(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(
            CliExit::LocalFailure,
            &failure_line("Failed to adopt shadow servers", &e).to_string(),
            &write_remedy(Some(apply_path)),
        ),
    }
}

/// `cap discover --shadow --write-config`: adopt `adoptable` into `apply_path` and report the counts; `found` is
/// every unregistered server, so the ones left for review are counted too.
fn adopt_shadow_servers(
    adoptable: &[mcp_gateway::discovery::DiscoveredServer],
    found: usize,
    apply_path: &std::path::Path,
    mode: CommentLoss,
) -> ExitCode {
    match crate::cli::entry::write_discovered_to_config(adoptable, Some(apply_path), mode) {
        // The counts are what the writer wrote and skipped: it applies
        // the shared adopt rule and skips `capabilities.name`.
        Ok((path, adopted, refused)) => {
            eprintln!(
                "Adopted {adopted} local shadow server(s) into {}; skipped {refused}",
                path.display()
            );
            let skipped = found.saturating_sub(adoptable.len());
            if skipped > 0 {
                eprintln!(
                    "Skipped {skipped} shadow finding(s) that require owner review or quarantine."
                );
            }
            eprintln!(
                "Verify with: mcp-gateway cap discover --shadow --gateway-config {}",
                path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &failure_line("Failed to adopt shadow servers", &e).to_string(),
            &write_remedy(Some(apply_path)),
        ),
    }
}

fn print_shadow_report(report: &ShadowScanReport) {
    render_shadow_report(&mut std::io::stdout().lock(), report);
}

const DISCOVER_EMPTY: &str = "No MCP servers found.

Searched locations:
  • Claude Desktop config
  • VS Code/Cursor MCP configs
  • Windsurf config
  • ~/.config/mcp/*.json
  • Running processes (pieces, surreal, etc.)
  • Environment variables (MCP_SERVER_*_URL)";

fn print_discovered_servers(servers: &[mcp_gateway::discovery::DiscoveredServer], format: &str) {
    match format {
        "json" | "yaml" => {
            let redacted: Vec<_> = servers
                .iter()
                .map(mcp_gateway::discovery::DiscoveredServer::redacted_for_diagnostics)
                .collect();
            if format == "json" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&redacted).unwrap_or_default()
                );
            } else {
                println!("{}", crate::yaml::to_string(&redacted).unwrap_or_default());
            }
        }
        _ => {
            println!("Discovered {} MCP server(s):\n", servers.len());
            for server in servers {
                print_server_entry(server);
            }
        }
    }
}

fn print_server_entry(server: &mcp_gateway::discovery::DiscoveredServer) {
    render_server_entry(&mut std::io::stdout().lock(), server);
}

/// The message of a failed step, escaped whole: an error can carry a path or
/// text from a client's config file. One `shown` call, so the discovery output
/// guard accepts it where it is printed.
fn failure_line(what: &str, error: &impl std::fmt::Display) -> mcp_gateway::cli_support::Shown {
    mcp_gateway::cli_support::shown(&format!("{what}: {error}"))
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "server_scan_failure_tests.rs"]
mod failure_tests;
