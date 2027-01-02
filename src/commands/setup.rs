// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Implementation of `mcp-gateway setup`.
//!
//! Scans all known AI-client configs for MCP servers, lets the user
//! pick which ones to import (unless `--yes` skips interactivity), merges
//! the selection into the gateway config, and optionally writes the gateway
//! URL back into each client config.

use crate::cli::stdout::{print, println};

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use super::config_write::{CommentLoss, RewriteMode};
#[cfg(feature = "config-export")]
use mcp_gateway::cli::{ConnectionMode, ExportTarget};
use mcp_gateway::cli_support::{
    Outcome, SecretPlan, Skip, describe_skipped, plan_backend_literals, shown,
};
#[cfg(test)]
use mcp_gateway::gateway::test_helpers::write_config_fixture;
use mcp_gateway::security::sanitize::redact_url_for_diagnostics;
use mcp_gateway::{
    cli::InitProfile,
    config::{Config, TransportConfig},
    config_persistence::load_existing_or_default,
    discovery::{AutoDiscovery, DiscoveredServer, DiscoverySource},
};

// ── Public entry point ────────────────────────────────────────────────────────

/// Run `mcp-gateway setup`.
///
/// # Arguments
///
/// * `yes` – skip all prompts and import every discovered server
/// * `output` – gateway config file to create or extend
/// * `configure_client` – write gateway entry into each detected AI client
pub async fn run_setup_command(
    yes: bool,
    output: &Path,
    configure_client: bool,
    mode: CommentLoss,
    write: RewriteMode,
) -> ExitCode {
    println!("MCP Gateway Setup");
    println!("=================");
    println!();

    // Refuse an unloadable destination before discovery can lead to bootstrap
    // or client configuration, including the empty-discovery path.
    if let Err(e) = load_existing_or_default(output) {
        return super::fail(
            super::CliExit::LocalFailure,
            &format!("Failed to load {}: {e}", output.display()),
            &format!("Run '{}' to see why.", super::check_config_command(output)),
        );
    }

    // ── 1. Discover ────────────────────────────────────────────────────────
    let servers = importable(discover_all_servers().await);
    if servers.is_empty() {
        return handle_empty_discovery(output, mode, configure_client, write).await;
    }

    print_discovery_summary(&servers);

    // ── 2. Selection ───────────────────────────────────────────────────────
    // Off a terminal without --yes the command was refused before it started (cli/entry.rs), so here `yes` alone
    // means "import all".
    let selected = if yes {
        println!(
            "Importing all {} discovered servers (--yes).",
            servers.len()
        );
        servers.iter().collect::<Vec<_>>()
    } else {
        match interactive_select(&servers) {
            Ok(sel) => sel,
            Err(e) => {
                return super::fail(
                    super::CliExit::LocalFailure,
                    &format!("Selection failed: {e}"),
                    "Rerun with --yes to import every discovered server without a prompt.",
                );
            }
        }
    };

    if selected.is_empty() {
        println!("No servers selected. Nothing to import.");
        if write == RewriteMode::DryRun {
            super::dry_run::unchanged(
                &mut io::stdout(),
                &shown(&output.display().to_string()).to_string(),
            );
        }
        return ExitCode::SUCCESS;
    }

    if write == RewriteMode::DryRun {
        // The preview only: no "Imported" line and no next steps, since nothing was done.
        return preview_import(output, mode, &selected, configure_client).await;
    }

    // ── 3–4. Ensure first-run config, merge into it ────────────────────────
    let added = match import_servers(output, mode, &selected) {
        Ok(added) => added,
        Err(code) => return code,
    };

    println!();
    println!("Imported {added} server(s) into {}", output.display());

    // ── 5. Client config ───────────────────────────────────────────────────
    if configure_client {
        let code = configure_ai_clients(output, RewriteMode::Apply).await;
        if code != ExitCode::SUCCESS {
            return code;
        }
    }

    // ── 6. Next steps ──────────────────────────────────────────────────────
    print_next_steps(output);
    ExitCode::SUCCESS
}

// ── Discovery helpers ──────────────────────────────────────────────────────────

/// The finds the wizard may import. A server its client switched off, or one
/// whose reader found something that would not carry exactly, is left out
/// with a line naming why; what an imported one leaves behind is named too.
/// Names only, never values.
fn importable(servers: Vec<DiscoveredServer>) -> Vec<DiscoveredServer> {
    let mut kept = Vec::new();
    for server in servers {
        let name = quoted_name(&server.name);
        let off = server
            .uncarried
            .iter()
            .any(|field| field == "enabled" || field == "disabled");
        if off {
            println!("Skipped {name} (switched off in {:?})", server.source);
        } else if let Some(why) = &server.import_skip {
            // Client field and variable names: escaped like the server name.
            println!("Skipped {name} ({})", shown(why));
        } else {
            for note in &server.import_notes {
                println!("  {name}: {}", shown(note));
            }
            kept.push(server);
        }
    }
    // Said once per run, not per server: where these servers start changes.
    let from_continue = kept.iter().any(|server| {
        server.source == DiscoverySource::Continue
            && matches!(&server.transport, TransportConfig::Stdio { .. })
    });
    if from_continue {
        println!(
            "Note: the gateway starts Continue's command servers with a clean environment, and \
             one without a cwd in its own directory, not in Continue's open workspace."
        );
    }
    kept
}

async fn discover_all_servers() -> Vec<DiscoveredServer> {
    println!("Scanning AI client configurations...");
    let discovery = AutoDiscovery::new();
    match discovery.discover_all().await {
        Ok(servers) => servers,
        Err(e) => {
            eprintln!("Warning: Discovery partially failed: {e}");
            Vec::new()
        }
    }
}

/// Nothing discovered: a missing config is bootstrapped (a dry run previews init's creations), an existing one is
/// left as it is, and `--configure-client` still exports. One decision for both modes, so a dry run takes the path the
/// real run takes: over an existing config it takes no lock and plans no merge.
async fn handle_empty_discovery(
    output: &Path,
    mode: CommentLoss,
    configure_client: bool,
    write: RewriteMode,
) -> ExitCode {
    println!("No MCP servers found in any AI client config.");

    let bootstrapped = if output.exists() {
        println!("Using existing gateway config at {}.", output.display());
        if write == RewriteMode::DryRun {
            super::dry_run::unchanged(
                &mut io::stdout(),
                &shown(&output.display().to_string()).to_string(),
            );
        }
        false
    } else if write == RewriteMode::DryRun {
        return preview_import(output, mode, &[], configure_client).await;
    } else {
        let code = bootstrap_local_profile(output);
        if code != ExitCode::SUCCESS {
            return code;
        }
        true
    };

    if configure_client {
        return configure_ai_clients(output, write).await;
    }

    if !bootstrapped && write == RewriteMode::Apply {
        print_next_steps(output);
    }
    ExitCode::SUCCESS
}

fn bootstrap_local_profile(output: &Path) -> ExitCode {
    println!(
        "Bootstrapping a local zero-key starter config at {}.",
        output.display()
    );
    super::run_init_command(output, true, InitProfile::Local)
}

async fn configure_ai_clients(output: &Path, write: RewriteMode) -> ExitCode {
    #[cfg(feature = "config-export")]
    {
        super::config_export::run_config_export(
            ExportTarget::All,
            ConnectionMode::Proxy,
            "gateway",
            false,
            write == RewriteMode::DryRun,
            None,
            output,
        )
        .await
    }

    #[cfg(not(feature = "config-export"))]
    {
        let _ = (output, write);
        super::fail(
            super::CliExit::LocalFailure,
            "setup --configure-client requires the config-export feature",
            "Rerun without --configure-client, or install a build with the config-export feature.",
        )
    }
}

fn print_discovery_summary(servers: &[DiscoveredServer]) {
    // Group by source and print counts.
    let mut by_source: HashMap<String, usize> = HashMap::new();
    for s in servers {
        let label = source_label(&s.source);
        *by_source.entry(label).or_insert(0) += 1;
    }

    let mut entries: Vec<_> = by_source.into_iter().collect();
    entries.sort_by_key(|(k, _)| k.clone());

    for (source, count) in &entries {
        let noun = if *count == 1 { "server" } else { "servers" };
        println!("  Found {count} {noun} in {source}");
    }
    println!();
}

fn source_label(source: &DiscoverySource) -> String {
    match source {
        DiscoverySource::ClaudeDesktop => "Claude Desktop".to_string(),
        DiscoverySource::ClaudeCode => "Claude Code".to_string(),
        DiscoverySource::VsCode => "VS Code".to_string(),
        DiscoverySource::Cursor => "Cursor".to_string(),
        DiscoverySource::Windsurf => "Windsurf".to_string(),
        DiscoverySource::Zed => "Zed".to_string(),
        DiscoverySource::Continue => "Continue.dev".to_string(),
        DiscoverySource::Codex => "OpenAI Codex CLI".to_string(),
        DiscoverySource::McpConfig => "~/.config/mcp".to_string(),
        DiscoverySource::RunningProcess => "running process".to_string(),
        DiscoverySource::Environment => "environment".to_string(),
    }
}

// ── Interactive selection ──────────────────────────────────────────────────────

/// One-line transport description for the import list.
fn transport_label(transport: &TransportConfig) -> String {
    match transport {
        TransportConfig::Stdio { command, .. } => {
            let short = command
                .split_whitespace()
                .next()
                .unwrap_or(command.as_str());
            format!("stdio: {short}")
        }
        TransportConfig::Http { http_url, .. } => {
            format!("http: {}", redact_url_for_diagnostics(http_url))
        }
        TransportConfig::WebSocket { ws_url, .. } => {
            format!("websocket: {}", redact_url_for_diagnostics(ws_url))
        }
        #[cfg(feature = "a2a")]
        TransportConfig::A2a { a2a_url, .. } => {
            format!("a2a: {}", redact_url_for_diagnostics(a2a_url))
        }
    }
}

/// One server of the selection prompt: name, client and transport, the
/// client's text escaped for the terminal.
fn select_label(server: &DiscoveredServer) -> String {
    format!(
        "{} [{}] ({})",
        shown(&server.name),
        source_label(&server.source),
        shown(&transport_label(&server.transport))
    )
}

/// A server's name in single quotes, escaped for the terminal.
fn quoted_name(name: &str) -> String {
    format!("'{}'", shown(name))
}

/// Prompt the user to select which servers to import via a numbered list.
///
/// Prints each server with its index, then reads a comma-separated list of
/// numbers (or "all" / blank for everything).  Returns only the selected
/// entries.  This replaces the `dialoguer::MultiSelect` dependency with a
/// simple stdin-based prompt that works in any terminal.
fn interactive_select(servers: &[DiscoveredServer]) -> Result<Vec<&DiscoveredServer>, io::Error> {
    let labels: Vec<String> = servers.iter().map(select_label).collect();

    println!("Select servers to import (default: all):");
    for (i, label) in labels.iter().enumerate() {
        println!("  [{i}] {label}");
    }
    println!();
    print!("Enter numbers separated by commas, or press Enter to import all: ");
    io::Write::flush(&mut io::stdout())?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();

    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        return Ok(servers.iter().collect());
    }

    let mut selected = Vec::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        match part.parse::<usize>() {
            Ok(i) if i < servers.len() => selected.push(&servers[i]),
            Ok(i) => eprintln!(
                "  Warning: index {i} out of range (max {}), skipped",
                servers.len() - 1
            ),
            Err(_) => eprintln!("  Warning: '{part}' is not a valid number, skipped"),
        }
    }

    Ok(selected)
}

// ── Config mutation ────────────────────────────────────────────────────────────

/// Steps 3 and 4 of `setup`, the import of the selected servers: create the
/// first-run config when there is none, then merge `selected` into it under
/// one hold of the config lock (`config_write::write` loads the file under
/// that hold). It is the only write `run_setup_command` makes for a
/// selection, so the overlap row (MIK-8241) that drives it covers the import
/// path. The empty-discovery path (`handle_empty_discovery`) writes on its
/// own and is not covered by that row.
fn import_servers(
    output: &Path,
    mode: CommentLoss,
    selected: &[&DiscoveredServer],
) -> Result<usize, ExitCode> {
    if !output.exists() {
        let code = bootstrap_local_profile(output);
        if code != ExitCode::SUCCESS {
            return Err(code);
        }
    }
    let mut merged = Merged::default();
    let written = super::config_write::write(output, mode, |config| {
        merge_and_plan(config, selected, &mut merged)
    });
    written.map_err(|e| merge_refused(&e))?;
    merged.print_after_write();
    Ok(merged.added.len())
}

/// The selection merged into the config, and the import's secret plan: the one edit both the real import and its
/// dry run make.
fn merge_and_plan(
    config: &mut Config,
    selected: &[&DiscoveredServer],
    merged: &mut Merged,
) -> Result<SecretPlan, String> {
    *merged = merge_servers_into_config(config, selected)?;
    // The imported servers' literals the shared rule stores are planned
    // here and go to the secret store in one save when the plan is
    // applied; a value shaped like a reference stays a reference
    // (ADR-028 B3, checked by the merge).
    let names: Vec<&str> = merged.added.iter().map(String::as_str).collect();
    plan_backend_literals(config, &names, &[])
}

/// `setup wizard --dry-run` from discovery on: the same merge planned and printed, then, with `--configure-client`,
/// the client export's own dry run over the planned config. Nothing is written. A config that does not exist yet is
/// planned as `init` would create it, from its template, after `init`'s read-only checks.
async fn preview_import(
    output: &Path,
    mode: CommentLoss,
    selected: &[&DiscoveredServer],
    configure_client: bool,
) -> ExitCode {
    if output.exists() {
        return preview_existing(output, mode, selected, configure_client).await;
    }
    // First run: init's checks, then the merge planned over init's template, in memory.
    let (template, samples) = match super::init_inputs(output, true, InitProfile::Local) {
        Ok(inputs) => inputs,
        Err(code) => return code,
    };
    if let Err(e) = mcp_gateway::cli_support::check_init_store(&template) {
        return super::fail(
            super::CliExit::LocalFailure,
            &e,
            &super::init_writable(output),
        );
    }
    // init writes the path resolved, under the config lock, which waits for another writer and refuses a pending
    // journal. Where its folder exists the preview takes that lock too, and holds it until it has printed; where the
    // folder is missing nothing can hold it, and the journal is checked read-only, so no folder is made.
    let destination = mcp_gateway::identity_grants::journal::resolved(output);
    let locked = if destination.parent().is_some_and(Path::exists) {
        mcp_gateway::config_persistence::lock_for_preview(&destination).map(Some)
    } else {
        mcp_gateway::config_persistence::refuse_pending_journal(&destination).map(|()| None)
    };
    let held = match locked {
        Ok(held) => held,
        Err(e) => {
            return super::fail(
                super::CliExit::LocalFailure,
                &e,
                &super::init_writable(output),
            );
        }
    };
    // init fills the admin credential's slot with the store's reference when it writes; the plan gets a
    // placeholder in the same place, so the template loads as the written file would.
    let template = match mcp_gateway::cli_support::filled_init_template(
        &template,
        mcp_gateway::config_persistence::STORED_PLACEHOLDER,
    ) {
        Ok(template) => template,
        Err(e) => {
            return super::fail(
                super::CliExit::LocalFailure,
                &e,
                &super::init_writable(output),
            );
        }
    };
    // A config that appeared since the first look is the existing-file case, as the real run would find it; that
    // preview takes the lock itself.
    if output.exists() {
        drop(held);
        return preview_existing(output, mode, selected, configure_client).await;
    }
    // What init alone creates: the real first run commits it before the merge, so a refused merge still shows it.
    let init_view = |view: &mut mcp_gateway::config_persistence::PlanView, planned: &Config| {
        let mut added: Vec<String> = planned.backends.keys().cloned().collect();
        added.sort();
        view.creates = true;
        view.changes = true;
        view.added = added;
        // init creates the folder of the path it resolved.
        if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty())
            && !destination.parent().is_some_and(Path::exists)
        {
            view.also_creates.push(parent.to_path_buf());
        }
        view.also_creates
            .extend(samples.iter().map(|(path, _)| path.clone()));
        // init stores the admin credential it generates.
        view.stored_fields.insert(0, "auth.bearer_token".to_owned());
    };
    let mut merged = Merged::default();
    let planned =
        mcp_gateway::config_persistence::plan_text(output, Some(&template), mode, |config| {
            merge_and_plan(config, selected, &mut merged)
        });
    let (planned, mut view) = match planned {
        Ok(planned) => planned,
        Err(e) => {
            // The real run has created the config by now; show that, then the merge's own refusal and exit code.
            if let Ok((bare, mut view)) =
                mcp_gateway::config_persistence::plan_text(output, Some(&template), mode, |_| {
                    Ok(SecretPlan::none())
                })
            {
                init_view(&mut view, &bare);
                super::dry_run::print_plan(&mut io::stdout(), output, &view);
            }
            return merge_refused(&e);
        }
    };
    // Everything in the new file is new: the template's own backends and the merge's.
    init_view(&mut view, &planned);
    view.skipped.extend(merged.skipped);
    super::dry_run::print_plan(&mut io::stdout(), output, &view);
    preview_clients(&planned, output, configure_client, &view.also_creates).await
}

/// The wizard's dry run over a config that exists: the merge planned under the config lock and printed, then the
/// client export over the planned config, with the plan (and its lock) held until the export has worked out its rows.
async fn preview_existing(
    output: &Path,
    mode: CommentLoss,
    selected: &[&DiscoveredServer],
    configure_client: bool,
) -> ExitCode {
    let mut merged = Merged::default();
    let plan = match super::config_write::plan_for_preview(output, mode, |config| {
        merge_and_plan(config, selected, &mut merged)
    }) {
        Ok(plan) => plan,
        Err(e) => return merge_refused(&e),
    };
    let mut view = plan.view().clone();
    view.skipped.extend(merged.skipped);
    super::dry_run::print_plan(&mut io::stdout(), output, &view);
    let code = preview_clients(&plan.config_for_preview(), output, configure_client, &[]).await;
    drop(plan);
    code
}

/// A refused merge, as the real import prints it: the message can name a client's server and keys, so it is escaped
/// once, here.
fn merge_refused(e: &str) -> ExitCode {
    super::fail(
        super::CliExit::LocalFailure,
        &shown(e).to_string(),
        "Fix the server entry or file named above, then rerun 'mcp-gateway setup wizard'.",
    )
}

/// The client export's dry run over `planned`, when `--configure-client` asks for it. `created` are the paths the
/// real run makes before it exports (init's folder and sample files): a client folder among them, or above one of
/// them, counts as there.
async fn preview_clients(
    planned: &Config,
    output: &Path,
    configure_client: bool,
    created: &[std::path::PathBuf],
) -> ExitCode {
    if !configure_client {
        return ExitCode::SUCCESS;
    }
    #[cfg(feature = "config-export")]
    {
        let cwd = std::env::current_dir().unwrap_or_default();
        let created: Vec<std::path::PathBuf> = created.iter().map(|p| cwd.join(p)).collect();
        super::config_export::export_config(
            planned,
            ExportTarget::All,
            ConnectionMode::Proxy,
            "gateway",
            false,
            super::config_export::Preview::DryRun { created: &created },
            output,
        )
        .await
    }
    #[cfg(not(feature = "config-export"))]
    {
        let _ = (planned, created);
        configure_ai_clients(output, RewriteMode::DryRun).await
    }
}

/// What the merge did: the servers it added, and those it left out because the config already had them.
#[derive(Debug, Default)]
struct Merged {
    added: Vec<String>,
    skipped: Vec<Outcome>,
}

impl Merged {
    /// The import's lines once the write has landed: each server added, then the skips in the dry run's words.
    fn print_after_write(&self) {
        for name in &self.added {
            println!("  Added {}", quoted_name(name));
        }
        if !self.skipped.is_empty() {
            println!("  skip {}", describe_skipped(&self.skipped));
        }
    }
}

/// Merge selected servers into `config.backends`, skipping duplicates. Prints nothing: the real run prints the
/// result after its write, and a dry run prints it as its preview.
///
/// # Errors
///
/// A server holding a secret reference that does not resolve, naming the
/// field and entry (ADR-028): nothing is written, since the closure fails.
fn merge_servers_into_config(
    config: &mut Config,
    selected: &[&DiscoveredServer],
) -> Result<Merged, String> {
    // Every server the loop below will add is checked before anything is
    // added, so a refusal leaves no half-made import. Skipped ones (already
    // configured, or a repeat name) are never checked.
    let overlay = config.env_overlay();
    let mut seen = std::collections::HashSet::new();
    for server in selected {
        if config.backends.contains_key(&server.name) || !seen.insert(&server.name) {
            continue;
        }
        server
            .to_backend_config()
            .check_secret_references(&server.name, &overlay)
            .map_err(|refused| {
                format!(
                    "'{}' has secret references that do not resolve: {}",
                    server.name,
                    refused.join("; ")
                )
            })?;
    }
    let mut merged = Merged::default();
    for server in selected {
        if config.backends.contains_key(&server.name) {
            merged.skipped.push(Outcome::Skipped {
                name: server.name.clone(),
                reasons: vec![("already_in_config", format!("backends.{}", server.name))],
                skip: Skip::ByRule,
            });
            continue;
        }
        let backend = server.to_backend_config();
        config.backends.insert(server.name.clone(), backend);
        merged.added.push(server.name.clone());
    }
    Ok(merged)
}

// ── Output helpers ─────────────────────────────────────────────────────────────

fn print_next_steps(config_path: &Path) {
    println!();
    println!("Next steps:");
    println!("  1. Start the gateway:");
    println!("     mcp-gateway -c {}", config_path.display());
    println!("  2. Check everything is working:");
    println!("     mcp-gateway doctor -c {}", config_path.display());
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
