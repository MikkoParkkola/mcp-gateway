// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Implementation of `mcp-gateway setup export`.
//!
//! Reads `gateway.yaml` and writes client-native MCP configuration entries
//! into every supported AI client config file. Supports proxy mode (HTTP URL)
//! and stdio mode (subprocess spawn), with auto-detection based on whether a
//! gateway daemon is currently running.
//!
//! # Merge strategy
//!
//! Existing client config content is preserved. The exporter reads the file,
//! upserts the gateway entry under its configured name, and writes back via an
//! atomic tempfile-rename to prevent partial-write corruption.
//!
//! # Clients
//!
//! | Client         | Config key        | File                                   |
//! |----------------|-------------------|----------------------------------------|
//! | Claude Code    | `mcpServers`      | `~/.claude.json`                       |
//! | Claude Desktop | `mcpServers`      | platform-specific                      |
//! | Cursor         | `mcpServers`      | `.cursor/mcp.json` (workspace-rel)     |
//! | VS Code Copilot| `servers`         | `.vscode/mcp.json` (workspace-rel)     |
//! | Windsurf       | `mcpServers`      | `~/.codeium/windsurf/mcp_config.json`  |
//! | Cline          | `mcpServers`      | `.cline/mcp_servers.json` (ws-rel)     |
//! | Zed            | `context_servers` | platform-specific (Zed's config dir)   |
//! | Generic        | `mcpServers`      | stdout                                 |

use crate::cli::stdout::println;

mod backup;
mod entry_url;
mod watch;

pub use backup::rollback_client_config;
use backup::{create_backup, verify_gateway_entry};
use entry_url::{GatewayEntry, gateway_url, print_notes, probe_addr, url_notes};

#[cfg(tp1)]
#[cfg(test)]
mod mode_tests;
#[cfg(tp1)]
#[cfg(test)]
mod tests;
#[cfg(tp1)]
#[cfg(all(test, windows))]
mod winacl_tests;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Value, json};

use mcp_gateway::{
    cli::{ConnectionMode, ExportTarget},
    config::Config,
};

use crate::commands::paths::{claude_desktop_path, home_path, windsurf_path, zed_settings_path};
use crate::commands::{CliExit, check_config_command, fail};

// ── Internal types ────────────────────────────────────────────────────────────

/// Resolved config spec for a single AI client.
pub(super) struct ClientSpec {
    /// Human-readable label used in CLI output.
    pub(super) label: &'static str,
    /// Resolved filesystem path to the client's config file.
    pub(super) path: PathBuf,
    /// JSON key that holds the server map (`"mcpServers"`, `"servers"`, etc.).
    pub(super) servers_key: &'static str,
}

/// Outcome of attempting to export to one client.
pub struct ExportResult {
    pub client: &'static str,
    pub path: PathBuf,
    pub action: ExportAction,
    pub safety: Option<ExportSafety>,
}

/// Safety metadata emitted for an applied client config mutation.
pub struct ExportSafety {
    pub backup_path: Option<PathBuf>,
    pub verified: bool,
}

/// What the exporter did (or failed to do) for a single client.
#[derive(Debug, Clone)]
pub enum ExportAction {
    /// A new config file was created.
    Created,
    /// An existing config file was updated (gateway entry upserted).
    Updated,
    /// Client config directory is absent — nothing to do.
    Skipped(String),
    /// An error occurred; the file was not modified.
    Failed(String),
}

struct SafeMergeResult {
    action: ExportAction,
    backup_path: Option<PathBuf>,
    verified: bool,
}

/// A row's seam: a hook run between the merge's check and its backup, so the row can change the client file there.
#[cfg(tp1)]
#[cfg(test)]
mod tests_seam {
    use std::path::Path;

    type Hook = Box<dyn Fn(&Path)>;

    thread_local! {
        static HOOK: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
    }

    /// Run `hook` at the seam on this thread, until replaced or cleared.
    pub(super) fn set(hook: Option<Hook>) {
        HOOK.with(|h| *h.borrow_mut() = hook);
    }

    pub(super) fn between_check_and_backup(path: &Path) {
        HOOK.with(|h| {
            if let Some(hook) = h.borrow().as_ref() {
                hook(path);
            }
        });
    }
}

/// Whether an export writes, or only reports what it would write.
#[derive(Clone, Copy)]
pub(crate) enum Preview<'a> {
    /// Write each client config.
    Apply,
    /// Write nothing. `created` are the paths the real run creates before it exports (the wizard's first run): a
    /// client folder among them, or above one of them, counts as there.
    DryRun { created: &'a [PathBuf] },
}

impl Preview<'_> {
    fn from_dry_run(dry_run: bool) -> Self {
        if dry_run {
            Self::DryRun { created: &[] }
        } else {
            Self::Apply
        }
    }

    /// Whether `dir` is there when the export runs: on disk, or made before it.
    fn has_dir(self, dir: &Path) -> bool {
        let created = match self {
            Self::Apply => &[][..],
            Self::DryRun { created } => created,
        };
        dir.exists() || created.iter().any(|c| c.starts_with(dir))
    }
}

// ── Core logic ────────────────────────────────────────────────────────────────

/// Build the JSON entry to insert for this gateway instance.
///
/// Proxy mode produces `{"url": ...}` from [`gateway_url`], with its notes.
/// Stdio mode produces `{"command": "mcp-gateway", "args": ["serve", "--stdio", ...]}`
/// and no notes: the entry holds no URL.
///
/// # Errors
///
/// In proxy mode, a `server.public_url` no client can use.
pub(crate) fn build_gateway_entry(
    config: &Config,
    config_path: Option<&Path>,
    mode: ConnectionMode,
) -> Result<GatewayEntry, String> {
    match resolve_mode(mode, config) {
        ConnectionMode::Proxy | ConnectionMode::Auto => {
            let url = gateway_url(config)?;
            Ok(GatewayEntry {
                value: json!({ "url": url }),
                url: Some(url),
                notes: url_notes(config),
            })
        }
        ConnectionMode::Stdio => {
            let mut args = vec!["serve".to_string(), "--stdio".to_string()];
            if let Some(p) = config_path {
                args.push("-c".to_string());
                args.push(p.display().to_string());
            }
            Ok(GatewayEntry {
                value: json!({
                    "command": "mcp-gateway",
                    "args": args
                }),
                url: None,
                notes: Vec::new(),
            })
        }
    }
}

/// Resolve `Auto` mode to a concrete `Proxy` or `Stdio` decision.
///
/// Auto resolution:
/// 1. If a TCP connect to `probe_addr` succeeds (a gateway runs here) → Proxy.
/// 2. If `mcp-gateway` is on `PATH` → Stdio.
/// 3. Otherwise → Proxy (user must start daemon manually).
pub fn resolve_mode(mode: ConnectionMode, config: &Config) -> ConnectionMode {
    if mode != ConnectionMode::Auto {
        return mode;
    }
    if probe_health(&probe_addr(config)) {
        return ConnectionMode::Proxy;
    }
    if which_mcp_gateway().is_some() {
        ConnectionMode::Stdio
    } else {
        ConnectionMode::Proxy
    }
}

/// Probe `host_port` with a 500 ms TCP-connect timeout.
///
/// Returns `true` if a TCP connection succeeds (daemon is reachable).
fn probe_health(host_port: &str) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let addr = host_port
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next());

    match addr {
        Some(a) => TcpStream::connect_timeout(&a, Duration::from_millis(500)).is_ok(),
        None => false,
    }
}

/// Return the path to `mcp-gateway` if it is on `PATH`, else `None`.
fn which_mcp_gateway() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|p| p.join("mcp-gateway"))
            .find(|p| p.is_file())
    })
}

/// Merge (upsert) a gateway entry into a JSON config file.
///
/// If the file does not exist, it is created with minimal structure.
/// All existing content is preserved; only `servers_key[entry_name]` is set.
/// The write is atomic (tempfile + rename in the same directory).
///
/// Returns the action taken, or an error string if the operation failed.
/// The merge without its backup and check: the entry upserted, then written. For the rows only.
#[cfg(tp1)]
#[cfg(test)]
fn merge_into_config(
    path: &Path,
    servers_key: &str,
    entry_name: &str,
    entry: &Value,
) -> Result<ExportAction, String> {
    let (doc, action) = planned_doc(path, servers_key, entry_name, entry)?;
    write_doc(path, &doc)?;
    Ok(action)
}

/// The client config with the entry upserted, and whether that creates or updates the file, worked out read-only:
/// the check a dry run reports and the real write makes before any backup. A file that does not parse as plain JSON,
/// or whose server map is not an object, is refused here.
fn planned_doc(
    path: &Path,
    servers_key: &str,
    entry_name: &str,
    entry: &Value,
) -> Result<(Value, ExportAction), String> {
    // Looked at before it is opened: a FIFO or a device would block the read, and only a regular file is a config.
    let existed = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => true,
        Ok(_) => {
            return Err(format!(
                "{} is not a regular file; nothing was written",
                path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Cannot inspect {}: {e}", path.display())),
    };
    let mut doc: Value = if existed {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
        // A file this command cannot round-trip (Zed's settings allow
        // comments and trailing commas) is refused, never rewritten without
        // them; the entry is printed so it can be pasted by hand.
        serde_json::from_str(&content).map_err(|e| {
            let snippet =
                serde_json::to_string_pretty(&json!({ servers_key: { entry_name: entry } }))
                    .unwrap_or_default();
            format!(
                "Cannot parse {} as plain JSON ({e}). It may contain comments or trailing \
                 commas, which this command does not rewrite. Add this entry by hand:\n{snippet}",
                path.display()
            )
        })?
    } else {
        json!({})
    };

    {
        let root = doc
            .as_object_mut()
            .ok_or_else(|| "Config root is not a JSON object".to_string())?;
        let servers = root
            .entry(servers_key)
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| format!("'{servers_key}' is not a JSON object"))?;
        servers.insert(entry_name.to_string(), entry.clone());
    }

    let action = if existed {
        ExportAction::Updated
    } else {
        ExportAction::Created
    };
    Ok((doc, action))
}

/// Write `doc` over the client config at `path`, atomically and owner-only.
fn write_doc(path: &Path, doc: &Value) -> Result<(), String> {
    // Ensure parent directory exists before writing.
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }

    let json_str =
        serde_json::to_string_pretty(doc).map_err(|e| format!("JSON serialization failed: {e}"))?;

    let old_mode = file_mode(path);
    // 0600 from creation, then rename (F18 W4): the client config holds other
    // servers' `env` secrets, and a scratch file at the umask would hand the
    // replaced file a looser mode than it had.
    mcp_gateway::config_persistence::write_text_atomic(path, &json_str)?;
    if let Some(note) = tightening_notice(path, old_mode) {
        eprintln!("{note}");
    }

    Ok(())
}

/// The one stderr line `merge_into_config` prints when it tightened the file's
/// mode, or `None` when the file was already 0600 or did not exist.
fn tightening_notice(path: &Path, old_mode: Option<u32>) -> Option<String> {
    old_mode.filter(|mode| *mode != 0o600).map(|old| {
        format!(
            "Note: {} is now mode 0600 (it holds other servers' secrets); it was {old:04o}.",
            path.display()
        )
    })
}

/// `path`'s permission bits, or `None` when it does not exist (or off Unix).
fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(path)
            .ok()
            .map(|meta| meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn merge_into_config_with_safety(
    path: &Path,
    servers_key: &str,
    entry_name: &str,
    entry: &Value,
) -> Result<SafeMergeResult, String> {
    // Checked before the backup, so a file the merge refuses gets no backup; the merge itself is worked out again
    // from the file after the backup, so an edit another program made in between is kept, not overwritten.
    planned_doc(path, servers_key, entry_name, entry)?;
    #[cfg(tp1)]
    #[cfg(test)]
    tests_seam::between_check_and_backup(path);
    let backup_path = create_backup(path)?;
    let (doc, action) = planned_doc(path, servers_key, entry_name, entry)?;
    write_doc(path, &doc)?;
    verify_gateway_entry(path, servers_key, entry_name, entry)?;

    Ok(SafeMergeResult {
        action,
        backup_path,
        verified: true,
    })
}

// ── Client specs ──────────────────────────────────────────────────────────────

/// Build the list of `ClientSpec`s for the given target.
///
/// For workspace-relative paths (Cursor, VS Code, Cline), the path is resolved
/// relative to the current working directory — matching how those tools look
/// for their per-project configs.
pub(super) fn client_specs(target: ExportTarget) -> Vec<ClientSpec> {
    let cwd = std::env::current_dir().unwrap_or_default();

    let all_specs = vec![
        ClientSpec {
            label: "Claude Code",
            path: home_path(".claude.json"),
            servers_key: "mcpServers",
        },
        ClientSpec {
            label: "Claude Desktop",
            path: claude_desktop_path(),
            servers_key: "mcpServers",
        },
        ClientSpec {
            label: "Cursor",
            path: cwd.join(".cursor/mcp.json"),
            servers_key: "mcpServers",
        },
        ClientSpec {
            label: "VS Code Copilot",
            path: cwd.join(".vscode/mcp.json"),
            servers_key: "servers",
        },
        ClientSpec {
            label: "Windsurf",
            path: windsurf_path(),
            servers_key: "mcpServers",
        },
        ClientSpec {
            label: "Cline",
            path: cwd.join(".cline/mcp_servers.json"),
            servers_key: "mcpServers",
        },
        ClientSpec {
            label: "Zed",
            path: zed_settings_path(),
            servers_key: "context_servers",
        },
    ];

    match target {
        ExportTarget::All => all_specs,
        ExportTarget::ClaudeCode => all_specs
            .into_iter()
            .filter(|s| s.label == "Claude Code")
            .collect(),
        ExportTarget::ClaudeDesktop => all_specs
            .into_iter()
            .filter(|s| s.label == "Claude Desktop")
            .collect(),
        ExportTarget::Cursor => all_specs
            .into_iter()
            .filter(|s| s.label == "Cursor")
            .collect(),
        ExportTarget::VsCodeCopilot => all_specs
            .into_iter()
            .filter(|s| s.label == "VS Code Copilot")
            .collect(),
        ExportTarget::Windsurf => all_specs
            .into_iter()
            .filter(|s| s.label == "Windsurf")
            .collect(),
        ExportTarget::Cline => all_specs
            .into_iter()
            .filter(|s| s.label == "Cline")
            .collect(),
        ExportTarget::Zed => all_specs.into_iter().filter(|s| s.label == "Zed").collect(),
        ExportTarget::Generic => vec![], // handled separately in run_config_export
    }
}

// ── Command entry point ───────────────────────────────────────────────────────

/// Run `mcp-gateway setup export`.
///
/// Loads `gateway.yaml` from `config_path`, resolves the connection mode, then
/// writes (or prints, for dry-run) a gateway entry into every selected client's
/// config file.
#[allow(clippy::too_many_lines)]
pub async fn run_config_export(
    target: ExportTarget,
    mode: ConnectionMode,
    name: &str,
    watch: bool,
    dry_run: bool,
    rollback: Option<PathBuf>,
    config_path: &Path,
) -> ExitCode {
    if let Some(backup_path) = rollback {
        match rollback_client_config(&backup_path) {
            Ok(original_path) => {
                println!(
                    "Restored {} from {}",
                    original_path.display(),
                    backup_path.display()
                );
                println!("Run 'mcp-gateway doctor' to verify the restored client config.");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                return fail(
                    CliExit::LocalFailure,
                    &format!("Rollback failed: {e}"),
                    &format!(
                        "Fix what the error names in {} or in the client config it restores, then run the rollback again.",
                        backup_path.display()
                    ),
                );
            }
        }
    }

    let config = match Config::load(Some(config_path)) {
        Ok(c) => c,
        Err(e) => {
            return fail(
                CliExit::LocalFailure,
                &format!("Cannot load {}: {e}", config_path.display()),
                &format!("Run '{}' to see why.", check_config_command(config_path)),
            );
        }
    };
    export_config(
        &config,
        target,
        mode,
        name,
        watch,
        Preview::from_dry_run(dry_run),
        config_path,
    )
    .await
}

/// The export of a loaded `config` (`config_path` names it and is watched under `watch`): `run_config_export` after
/// its load, and the setup wizard's dry run, which hands it the planned config.
#[allow(clippy::too_many_lines)]
pub(crate) async fn export_config(
    config: &Config,
    target: ExportTarget,
    mode: ConnectionMode,
    name: &str,
    watch: bool,
    preview: Preview<'_>,
    config_path: &Path,
) -> ExitCode {
    let dry_run = matches!(preview, Preview::DryRun { .. });
    let resolved = resolve_mode(mode, config);
    // Decided before anything is printed or written: a URL no client can use
    // stops the export here.
    let gateway = match build_gateway_entry(config, Some(config_path), resolved) {
        Ok(gateway) => gateway,
        Err(e) => {
            return fail(
                CliExit::LocalFailure,
                &e,
                "Give the gateway an address clients can reach in its config, then rerun 'mcp-gateway setup export'.",
            );
        }
    };

    if dry_run {
        super::dry_run::header(
            &mut std::io::stdout(),
            "export the gateway entry to AI clients",
        );
        println!();
    }
    let mode_label = match resolved {
        ConnectionMode::Proxy | ConnectionMode::Auto => "proxy",
        ConnectionMode::Stdio => "stdio",
    };
    // Notes go to stderr, so stdout stays the JSON document for --target generic.
    print_notes(&gateway, &mut std::io::stderr());
    let entry = gateway.value.clone();

    if target == ExportTarget::Generic {
        // Generic: print JSON to stdout.
        let wrapper = json!({ "mcpServers": { name: entry } });
        println!(
            "{}",
            serde_json::to_string_pretty(&wrapper).unwrap_or_default()
        );
        if dry_run {
            super::dry_run::footer(&mut std::io::stdout(), "export it");
        }
        return ExitCode::SUCCESS;
    }

    println!("Exporting gateway config to AI clients...");
    println!();
    println!("Planned gateway entry ({mode_label} mode):");
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({ name: entry.clone() })).unwrap_or_default()
    );
    println!();

    let results = do_export(target, name, preview, &entry);

    let mut written = 0usize;
    let mut failed = 0_usize;

    for r in &results {
        let path = r.path.display();
        let status = match &r.action {
            ExportAction::Created => {
                written += 1;
                let suffix = format_safety_suffix(r.safety.as_ref());
                format!("Created  {path}{suffix}")
            }
            ExportAction::Updated => {
                written += 1;
                let suffix = format_safety_suffix(r.safety.as_ref());
                format!("Updated  {path}{suffix}")
            }
            ExportAction::Skipped(reason) => format!("Skipped  ({reason})"),
            ExportAction::Failed(err) => {
                failed += 1;
                format!("FAILED   {err}")
            }
        };
        let client = r.client;
        println!("  {client:16} {status}");
    }

    println!();
    // A dry run's count is in its footer.
    if !dry_run {
        println!("Exported to {written} client(s) ({mode_label} mode).");
    }
    println!();
    println!("Entry name: \"{name}\"");
    let endpoint = gateway.url.as_deref().unwrap_or("none (stdio entry)");
    println!("Gateway endpoint: {endpoint}");
    if dry_run {
        super::dry_run::footer(
            &mut std::io::stdout(),
            &format!("export to {written} client(s) ({mode_label} mode)"),
        );
    }

    if watch {
        watch::run_watch_loop(target, mode, name, config_path).await;
    }

    if failed > 0 {
        fail(
            CliExit::LocalFailure,
            &format!("{failed} client config(s) could not be written."),
            "Fix the clients marked FAILED above, then rerun 'mcp-gateway setup export'.",
        )
    } else {
        ExitCode::SUCCESS
    }
}

/// Perform the actual export for all specs; returns a result per client.
fn do_export(
    target: ExportTarget,
    name: &str,
    preview: Preview<'_>,
    entry: &Value,
) -> Vec<ExportResult> {
    let specs = client_specs(target);

    specs
        .into_iter()
        .map(|spec| {
            let (action, safety) = export_one_detailed(&spec, name, entry, preview);
            ExportResult {
                client: spec.label,
                path: spec.path,
                action,
                safety,
            }
        })
        .collect()
}

fn format_safety_suffix(safety: Option<&ExportSafety>) -> String {
    let Some(safety) = safety else {
        return String::new();
    };

    let mut parts = Vec::new();
    if let Some(backup_path) = &safety.backup_path {
        parts.push(format!("backup: {}", backup_path.display()));
        parts.push(format!(
            "rollback: mcp-gateway setup export --rollback {}",
            backup_path.display()
        ));
    }
    if safety.verified {
        parts.push("verified".to_string());
    }

    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join("; "))
    }
}

/// Export (or dry-run) a single client spec.
pub(super) fn export_one(
    spec: &ClientSpec,
    name: &str,
    entry: &Value,
    dry_run: bool,
) -> ExportAction {
    export_one_detailed(spec, name, entry, Preview::from_dry_run(dry_run)).0
}

fn export_one_detailed(
    spec: &ClientSpec,
    name: &str,
    entry: &Value,
    preview: Preview<'_>,
) -> (ExportAction, Option<ExportSafety>) {
    // For workspace-relative paths (Cursor, VS Code, Cline): skip if the
    // parent directory does not exist, since there is no project open.
    if (!spec.path.is_absolute()
        || spec.label == "Cursor"
        || spec.label == "VS Code Copilot"
        || spec.label == "Cline")
        && let Some(parent) = spec.path.parent()
        && !parent.as_os_str().is_empty()
        && !preview.has_dir(parent)
    {
        return (
            ExportAction::Skipped(format!("no {} directory", parent.display())),
            None,
        );
    }

    // For global paths (Claude Desktop, Windsurf, Zed): skip if the parent
    // directory doesn't exist (client not installed).
    if spec.label != "Claude Code"
        && let Some(parent) = spec.path.parent()
        && !parent.as_os_str().is_empty()
        && !preview.has_dir(parent)
    {
        return (
            ExportAction::Skipped(format!("{} not installed", spec.label)),
            None,
        );
    }

    if let Preview::DryRun { .. } = preview {
        // The real write's own read-only merge: a file it would refuse is reported FAILED, as the real run reports
        // it, and nothing is touched.
        let action = planned_doc(&spec.path, spec.servers_key, name, entry)
            .map_or_else(ExportAction::Failed, |(_, action)| action);
        (action, None)
    } else {
        match merge_into_config_with_safety(&spec.path, spec.servers_key, name, entry) {
            Ok(result) => {
                let safety = ExportSafety {
                    backup_path: result.backup_path,
                    verified: result.verified,
                };
                (result.action, Some(safety))
            }
            Err(e) => (ExportAction::Failed(e), None),
        }
    }
}
