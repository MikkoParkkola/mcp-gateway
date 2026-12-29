// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! CLI command handlers for `mcp-gateway`.
//!
//! Each public function corresponds to a top-level `Command` variant and
//! returns an `ExitCode` so `main` can remain a thin dispatcher.

use crate::cli::stdout::println;

mod accounts;
#[cfg(feature = "webui")]
mod add_remove;
#[cfg(feature = "webui")]
mod api;
#[cfg(feature = "webui")]
pub(crate) mod remote_admin;
#[cfg(feature = "webui")]
mod remote_destination;
#[cfg(feature = "webui")]
pub(crate) mod remote_import;
#[cfg(feature = "webui")]
mod remote_send;
// The router's rows drive the real CLI against a served router (test-only).
#[cfg(all(test, feature = "webui"))]
pub(crate) use api::run_api_for_tests;
mod api_key_rewrite;
mod audit;
#[cfg(feature = "webui")]
mod audit_lookup;
#[cfg(feature = "webui")]
pub(crate) mod auth_status;
mod backend_url_keys;
mod cap;
pub(crate) mod capability_dirs;
/// The shared exit table and error shape: the remote commands' transport half (web UI only) and the three local exits every command leaves through.
mod cli_exit;
#[cfg(feature = "webui")]
pub(crate) mod login;
#[cfg(feature = "webui")]
pub(crate) mod logout;
#[cfg(not(feature = "webui"))]
pub(crate) use cli_exit::without_webui;
pub(crate) use cli_exit::{CliExit, fail, usage, verdict};
pub(crate) mod color;
#[cfg(feature = "config-export")]
mod config_export;
pub mod config_write;
pub(crate) mod confirm;
#[cfg(feature = "webui")]
mod dashboard_link;
#[cfg(feature = "discovery")]
pub(crate) mod discover;
mod doctor;
pub(crate) mod dry_run;
mod hash_key;
mod identity;
mod init;
mod init_backends;
mod kubernetes;
// Only the config exporter consumes these client-path helpers.
#[cfg_attr(not(feature = "config-export"), allow(dead_code))]
pub mod paths;
mod protocol_import;
mod ranking;
mod regular_file;
mod retired_config_keys;
mod setup;
mod skills;
mod stats;
mod tool;
mod trust;
mod upgrade;

pub use accounts::run_accounts_command;
#[cfg(feature = "webui")]
pub use add_remove::{
    AddValues, run_add_command, run_get_command, run_list_available_command, run_list_command,
    run_remove_command,
};
#[cfg(feature = "webui")]
pub use api::run_api_command;
pub use audit::run_audit_command;
#[cfg(feature = "webui")]
pub use audit_lookup::run_audit_lookup_command;
pub(crate) use cap::run_cap_command;
#[cfg(feature = "config-export")]
pub use config_export::run_config_export;
#[cfg(feature = "webui")]
pub use dashboard_link::{run_dashboard_link_args, run_events_command};
pub use doctor::{StdioProbe, run_doctor_command, run_doctor_shadow_command};
pub use hash_key::run_hash_key_command;
pub use identity::run_identity_command;
pub use init::run_init_command;
use init::{init_inputs, init_writable};
pub use kubernetes::run_kubernetes_command;
pub use protocol_import::run_protocol_import_command;
pub use ranking::run_ranking_command;
pub use setup::run_setup_command;
pub use skills::{
    run_skills_generate, run_skills_import, run_skills_list, run_skills_remove, run_skills_search,
    run_skills_show,
};
pub use stats::{default_stats_url, run_stats_command};
pub use tool::run_tool_command;
pub use trust::run_trust_command;
pub use upgrade::{check_upgrade, data_dir as upgrade_data_dir, run_upgrade_with_config};

use std::process::ExitCode;

use mcp_gateway::{
    cli::TlsCommand,
    mtls::{CaParams, CertGenerator, LeafCertParams},
};

/// The command that loads the gateway config at `path` and says why it will
/// not load: doctor's own `--config`, which `main` hands to doctor (a global
/// `--config` before the subcommand is not passed on). Every "this config does
/// not load" message points here; `validate` lints capability files and never
/// loads the gateway config (MIK-8375).
pub(crate) fn check_config_command(path: &std::path::Path) -> String {
    // One shell word, so a path with a space or a quote still copies whole.
    let text = path.to_string_lossy();
    let arg =
        shlex::try_quote(&text).map_or_else(|_| text.to_string(), std::borrow::Cow::into_owned);
    format!("mcp-gateway doctor --config {arg}")
}

/// The remedy when a command could not load, edit or write the config at `path` (`None`: the one it discovers): the
/// message names what to fix, and doctor says why a config does not load.
pub(crate) fn write_remedy(path: Option<&std::path::Path>) -> String {
    let doctor = path.map_or_else(|| "mcp-gateway doctor".to_owned(), check_config_command);
    format!("Fix what the message names, or run '{doctor}' if the config does not load.")
}

/// Now for a CLI command, or the error it exits non-zero with: chrono's own clock read panics on a clock before 1970 (MIK-8202 P4a).
pub(crate) fn clock_now() -> Result<chrono::DateTime<chrono::Utc>, String> {
    crate::clock::utc_now().map_err(|error| format!("the {error}"))
}

// ── tls ──────────────────────────────────────────────────────────────────────

/// Run `mcp-gateway tls` subcommands.
#[allow(clippy::too_many_lines)]
pub fn run_tls_command(cmd: TlsCommand) -> ExitCode {
    match cmd {
        TlsCommand::InitCa {
            cn,
            validity_days,
            output,
        } => tls_init_ca(&cn, validity_days, &output),
        TlsCommand::IssueServer {
            ca_cert,
            ca_key,
            cn,
            san_dns,
            validity_days,
            output,
        } => tls_issue_server(&ca_cert, &ca_key, &cn, &san_dns, validity_days, &output),
        TlsCommand::IssueClient {
            ca_cert,
            ca_key,
            cn,
            ou,
            spiffe_uri,
            validity_days,
            output,
        } => tls_issue_client(
            &ca_cert,
            &ca_key,
            &cn,
            ou.as_deref(),
            spiffe_uri,
            validity_days,
            &output,
        ),
    }
}

/// Refuses a tls command whose output would replace something: `out` already
/// holds `<stem>.crt` or `<stem>.key`. Each path is looked at itself, never
/// through it, so any entry there (a file, a directory, a link even when it
/// dangles) refuses, and so does a lookup that fails for any reason other
/// than "not found". Called first, before any key is generated or read, so a
/// refusal writes nothing. The check runs once, when the command starts:
/// anything that creates these files while it runs, another tls command or
/// any other process, can still race; the rerun case is closed.
fn refuse_existing_tls_output(out: &std::path::Path, stem: &str) -> Result<(), ExitCode> {
    for extension in ["crt", "key"] {
        let path = out.join(format!("{stem}.{extension}"));
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(fail(
                    CliExit::LocalFailure,
                    &format!("{} already exists.", path.display()),
                    "Remove it first or choose a different --out.",
                ));
            }
            Err(e) => {
                return Err(fail(
                    CliExit::LocalFailure,
                    &format!(
                        "cannot tell whether {} exists ({e}); nothing was written.",
                        path.display()
                    ),
                    "Check the directory's access permissions, or choose a different --out.",
                ));
            }
        }
    }
    Ok(())
}

fn tls_init_ca(cn: &str, validity_days: u32, out: &std::path::Path) -> ExitCode {
    if let Err(code) = refuse_existing_tls_output(out, "ca") {
        return code;
    }
    println!("Generating Root CA: {cn}");
    let params = CaParams { cn, validity_days };
    match CertGenerator::init_ca(&params) {
        Ok(cert) => {
            if let Err(e) = CertGenerator::write_to_dir(&cert, out, "ca") {
                return fail(
                    CliExit::LocalFailure,
                    &format!("Failed to write CA files: {e}"),
                    &out_writable(out, &e),
                );
            }
            println!("  CA cert: {}", out.join("ca.crt").display());
            println!("  CA key:  {}", out.join("ca.key").display());
            println!();
            println!("Keep the CA key offline or in a vault.");
            println!("Add to gateway.yaml:");
            println!("  mtls:");
            println!("    ca_cert: \"{}\"", out.join("ca.crt").display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("CA generation failed: {e}"),
            "Check the --cn and --validity-days values, then rerun 'mcp-gateway tls init-ca'.",
        ),
    }
}

fn tls_issue_server(
    ca_cert: &std::path::Path,
    ca_key: &std::path::Path,
    cn: &str,
    san_dns: &str,
    validity_days: u32,
    out: &std::path::Path,
) -> ExitCode {
    if let Err(code) = refuse_existing_tls_output(out, "server") {
        return code;
    }
    println!("Issuing server certificate for: {cn}");
    let (ca_cert_pem, ca_key_pem) = match read_ca_files("tls issue-server", ca_cert, ca_key) {
        Ok(pair) => pair,
        Err(code) => return code,
    };
    let sans: Vec<String> = san_dns
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let params = LeafCertParams {
        cert_use: mcp_gateway::mtls::cert_manager::CertUse::Server,
        cn,
        ou: None,
        san_dns: sans,
        san_uris: vec![],
        validity_days,
    };
    match CertGenerator::issue_leaf(&params, &ca_cert_pem, &ca_key_pem) {
        Ok(cert) => {
            if let Err(e) = CertGenerator::write_to_dir(&cert, out, "server") {
                return fail(
                    CliExit::LocalFailure,
                    &format!("Failed to write server cert files: {e}"),
                    &out_writable(out, &e),
                );
            }
            println!("  Cert: {}", out.join("server.crt").display());
            println!("  Key:  {}", out.join("server.key").display());
            println!();
            println!("Add to gateway.yaml:");
            println!("  mtls:");
            println!("    enabled: true");
            println!("    server_cert: \"{}\"", out.join("server.crt").display());
            println!("    server_key:  \"{}\"", out.join("server.key").display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Server cert generation failed: {e}"),
            "Check the CA files and the --cn and --san-dns values, then rerun 'mcp-gateway tls issue-server'.",
        ),
    }
}

fn tls_issue_client(
    ca_cert: &std::path::Path,
    ca_key: &std::path::Path,
    cn: &str,
    ou: Option<&str>,
    spiffe_uri: Option<String>,
    validity_days: u32,
    out: &std::path::Path,
) -> ExitCode {
    // One stem for both the check and the write, so they cannot name
    // different files.
    let stem = cn.replace(['/', ' '], "-");
    if let Err(code) = refuse_existing_tls_output(out, &stem) {
        return code;
    }
    println!("Issuing client certificate for: {cn}");
    let (ca_cert_pem, ca_key_pem) = match read_ca_files("tls issue-client", ca_cert, ca_key) {
        Ok(pair) => pair,
        Err(code) => return code,
    };
    let san_uris = spiffe_uri.map(|u| vec![u]).unwrap_or_default();
    let params = LeafCertParams {
        cert_use: mcp_gateway::mtls::cert_manager::CertUse::Client,
        cn,
        ou,
        san_dns: vec![],
        san_uris,
        validity_days,
    };
    match CertGenerator::issue_leaf(&params, &ca_cert_pem, &ca_key_pem) {
        Ok(cert) => {
            if let Err(e) = CertGenerator::write_to_dir(&cert, out, &stem) {
                return fail(
                    CliExit::LocalFailure,
                    &format!("Failed to write client cert files: {e}"),
                    &out_writable(out, &e),
                );
            }
            let cert_path = out.join(format!("{stem}.crt"));
            let key_path = out.join(format!("{stem}.key"));
            println!("  Cert: {}", cert_path.display());
            println!("  Key:  {}", key_path.display());
            println!();
            println!("Configure the agent:");
            println!("  export MCP_GATEWAY_CLIENT_CERT={}", cert_path.display());
            println!("  export MCP_GATEWAY_CLIENT_KEY={}", key_path.display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Client cert generation failed: {e}"),
            "Check the CA files and the --cn and --spiffe-uri values, then rerun 'mcp-gateway tls issue-client'.",
        ),
    }
}

/// The remedy when a file under `out` could not be written: only a client's name can be refused.
fn out_writable(out: &std::path::Path, error: &mcp_gateway::Error) -> String {
    if matches!(error, mcp_gateway::Error::ConfigValidation(_)) {
        return "The files are named after --cn; choose one that is a valid file name.".to_owned();
    }
    format!(
        "Check that {} exists and that you can write to it.",
        out.display()
    )
}

/// Read CA cert and key PEM files for `leaf` (`tls issue-server` or `tls issue-client`), returning early with the
/// error already printed.
fn read_ca_files(
    leaf: &str,
    ca_cert: &std::path::Path,
    ca_key: &std::path::Path,
) -> Result<(String, String), ExitCode> {
    let readable = |path: &std::path::Path| {
        format!(
            "Check that {} exists and that you can read it.",
            path.display()
        )
    };
    let cert = std::fs::read_to_string(ca_cert).map_err(|e| {
        fail(
            CliExit::LocalFailure,
            &format!("Cannot read CA cert '{}': {e}", ca_cert.display()),
            &readable(ca_cert),
        )
    })?;
    // Through the library's mode-checked key loader (F18 R6): the CA key signs
    // every client identity the gateway trusts, so one other users can read is
    // refused before anything is issued. The DER it returns is re-encoded as
    // the PEM `issue_leaf` takes; both accept PKCS#8 only, as before.
    let key_path = ca_key
        .to_str()
        .ok_or_else(|| usage(leaf, "CA key path is not valid UTF-8"))?;
    let key = mcp_gateway::mtls::cert_manager::load_private_key(key_path)
        .map_err(|e| e.to_string())
        .and_then(|der| {
            rcgen::KeyPair::try_from(&der)
                .map(|pair| pair.serialize_pem())
                .map_err(|e| format!("Cannot use CA key '{}': {e}", ca_key.display()))
        })
        .map_err(|e| {
            // The key loader refuses a missing file, one others can read, and anything but a PKCS#8 key.
            let remedy = format!(
                "Check that {} exists, that only its owner can read it, and that it holds a PKCS#8 private key.",
                ca_key.display()
            );
            fail(CliExit::LocalFailure, &e, &remedy)
        })?;
    Ok((cert, key))
}
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "api_parity_tests.rs"]
mod api_parity_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "api_tests.rs"]
mod api_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
mod dashboard_link_tls_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "remote_admin_sort_tests.rs"]
mod remote_admin_sort_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "remote_admin_tests.rs"]
mod remote_admin_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "remote_cap_tests.rs"]
mod remote_cap_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "remote_exit_tests.rs"]
mod remote_exit_tests;
#[cfg(tp2)]
#[cfg(all(test, feature = "webui"))]
#[path = "remote_import_tests.rs"]
mod remote_import_tests;
#[cfg(tp2)]
#[cfg(test)]
mod tls_ca_key_tests;
// Windows owner-only fixtures for the binary's `Inherit` callers.
#[cfg(all(test, windows))]
mod winacl_test_support;

/// The serve paths' first load of the config, given the one path config resolution found. The
/// startup gate runs first: it takes the config lock (or proves none is needed), repairs what a
/// crashed write left and refuses what it cannot settle. The config is then loaded from the path
/// the gate checked, and the session rides in the result, still holding the lock, to the
/// construction that finishes it. With no path, the built-in defaults load and nothing is
/// searched for. Read-only commands load without the gate.
pub(crate) async fn load_for_serve(
    path: Option<&std::path::Path>,
) -> mcp_gateway::Result<mcp_gateway::config::Evaluated> {
    // Boxed: the gated load holds the startup session and the loaded config across its await,
    // which would otherwise sit inline in both serve paths' futures.
    Box::pin(gated_load(path)).await
}

async fn gated_load(
    path: Option<&std::path::Path>,
) -> mcp_gateway::Result<mcp_gateway::config::Evaluated> {
    let Some(path) = path else {
        return mcp_gateway::config::Config::load_evaluated_defaults();
    };
    let session = crate::config_reload::startup_settle::prepare_start(path)
        .await
        .map_err(|class| mcp_gateway::Error::Config(class.to_string()))?;
    #[cfg(all(test, unix))]
    crate::config_reload::serve_seams::reached(
        session.target(),
        crate::config_reload::serve_seams::Point::AfterPrepare,
    );
    let mut evaluated = mcp_gateway::config::Config::load_evaluated(Some(session.target()))?;
    evaluated.startup_session = crate::config::StartupSlot::holding(session);
    Ok(evaluated)
}

#[cfg(test)]
pub(crate) mod serve_fixture;
#[cfg(tp2)]
#[cfg(test)]
mod serve_load_tests;
#[cfg(tp2)]
#[cfg(test)]
mod serve_session_tests;
