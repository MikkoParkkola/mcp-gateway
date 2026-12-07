// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! CLI handler for `cap import-url` (RFC-0074).
//!
//! Runs the full discovery pipeline:
//! SSRF check -> parallel probe -> format detection -> `OpenAPI` conversion ->
//! quality scoring -> dedup -> write YAML files (or dry-run report).

use crate::cli::stdout::println;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::{CliExit, fail};

use tracing::info;

use mcp_gateway::capability::CapabilityLoader;
use mcp_gateway::capability::discovery::{DiscoveryEngine, DiscoveryOptions};

/// Run `cap import-url`.
///
/// Probes `url` for an API specification, converts it to capability YAML
/// files, and writes them to `output`.  With `--dry-run` it prints what
/// would be generated without writing.
#[allow(clippy::too_many_arguments)]
pub async fn cap_import_url(
    url: String,
    prefix: Option<String>,
    output: PathBuf,
    auth: Option<String>,
    max_endpoints: usize,
    dry_run: bool,
    cost_per_call: Option<f64>,
) -> ExitCode {
    // Collect existing capability names for dedup
    let existing_names = collect_existing_names(&output).await;

    let options = DiscoveryOptions {
        prefix,
        output_dir: output.clone(),
        auth,
        max_endpoints,
        dry_run,
        existing_names,
        cost_per_call,
        ..DiscoveryOptions::default()
    };

    let engine = DiscoveryEngine::new(options);

    // The URL as given can carry a credential (userinfo, a token query, a token for a host name). The real run shows
    // its origin only; a dry run shows nothing derived from it.
    if dry_run {
        println!("Discovering API spec ...");
    } else {
        let shown_url = mcp_gateway::security::sanitize::redact_url_for_diagnostics(&url);
        println!("Discovering API spec from {shown_url} ...");
    }

    match engine.discover(&url).await {
        Ok(caps) => {
            if caps.is_empty() {
                println!(
                    "No capabilities generated (all endpoints were deduplicated or filtered)."
                );
                if dry_run {
                    super::dry_run::unchanged(
                        &mut std::io::stdout(),
                        &mcp_gateway::cli_support::shown(&output.display().to_string()).to_string(),
                    );
                }
                return ExitCode::SUCCESS;
            }

            if dry_run {
                println!();
                super::dry_run::header(
                    &mut std::io::stdout(),
                    &format!("generate {} capability file(s)", caps.len()),
                );
                for cap in &caps {
                    println!("  {}.yaml", cap.name);
                }
                super::dry_run::footer(&mut std::io::stdout(), "write them");
                return ExitCode::SUCCESS;
            }

            let out_path = output.to_string_lossy();
            println!("\nGenerated {} capability(ies):\n", caps.len());

            let mut success_count = 0usize;
            let mut fail_count = 0usize;

            for cap in &caps {
                match cap.write_to_file(&out_path) {
                    Ok(()) => {
                        println!("  OK  {}/{}.yaml", out_path, cap.name);
                        info!(name = %cap.name, "Wrote capability");
                        success_count += 1;
                    }
                    Err(e) => {
                        // Beside the OK rows on stdout: stderr carries only the closing two-line error.
                        println!("  FAIL  {}: {e}", cap.name);
                        fail_count += 1;
                    }
                }
            }

            println!();
            println!("Wrote {success_count} capability file(s) to {out_path}/");
            if fail_count > 0 {
                return fail(
                    CliExit::LocalFailure,
                    &format!("{fail_count} file(s) failed to write."),
                    &format!("Check that {out_path} exists and that you can write to it."),
                );
            }

            ExitCode::SUCCESS
        }
        Err(e) => {
            let why = e.to_string();
            let why = if dry_run {
                without_url(&why, &url)
            } else {
                why
            };
            fail(
                CliExit::LocalFailure,
                &format!("discovery failed: {why}"),
                "Check that the URL is publicly reachable, add --auth if the API needs a credential, or use 'mcp-gateway cap import <file>' for a local spec file.",
            )
        }
    }
}

/// `text` with every part of `url` that could name it (the URL, its origin, its host) replaced: a dry run's
/// diagnostics carry nothing derived from the URL.
fn without_url(text: &str, url: &str) -> String {
    const GIVEN: &str = "<the URL given>";
    let mut out = text.replace(url, GIVEN);
    out = out.replace(
        &mcp_gateway::security::sanitize::redact_url_for_diagnostics(url),
        GIVEN,
    );
    if let Some(host) = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .filter(|h| !h.is_empty())
    {
        out = out.replace(&host, GIVEN);
    }
    out
}

/// Collect names of capabilities already present in `output_dir`.
///
/// Returns an empty list if the directory does not exist or cannot be read.
async fn collect_existing_names(output_dir: &Path) -> Vec<String> {
    let path = output_dir.to_string_lossy();
    CapabilityLoader::load_directory(&path)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|cap| cap.name)
        .collect()
}
