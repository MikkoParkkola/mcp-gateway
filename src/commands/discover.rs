// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! CLI handler for `cap import-url` (RFC-0074).
//!
//! Runs the full discovery pipeline:
//! SSRF check -> parallel probe -> format detection -> `OpenAPI` conversion ->
//! quality scoring -> dedup -> write YAML files (or dry-run report).

use crate::cli::stdout::{print, println};

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::{CliExit, fail};

use tracing::info;

use mcp_gateway::capability::discovery::{DiscoveryEngine, DiscoveryOptions};
use mcp_gateway::capability::{Access, CapabilityLoader, Converted, Folder, Import, ServerAndKey};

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
    max_endpoints: Option<usize>,
    dry_run: bool,
    cost_per_call: Option<f64>,
    access: Access,
) -> ExitCode {
    // Collect existing capability names for dedup
    let existing_names = collect_existing_names(&output).await;

    let defaults = DiscoveryOptions::default();
    let options = DiscoveryOptions {
        prefix,
        output_dir: output.clone(),
        auth,
        max_endpoints: max_endpoints.unwrap_or(defaults.max_endpoints),
        dry_run,
        existing_names,
        cost_per_call,
        ..defaults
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

    match engine.discover_report(&url).await {
        Ok(converted) => {
            let caps = &converted.tools;
            if caps.is_empty() {
                let left = nothing_left(&converted);
                if let Ok(why) = &left {
                    print!("{why}");
                }
                if dry_run {
                    super::dry_run::unchanged(
                        &mut std::io::stdout(),
                        &mcp_gateway::cli_support::shown(&output.display().to_string()).to_string(),
                    );
                }
                let Err(skipped) = left else {
                    return ExitCode::SUCCESS;
                };
                print!("{skipped}");
                return fail(
                    CliExit::LocalFailure,
                    "nothing new was imported",
                    "The reasons are listed above. An operation that is not among them has a tool already.",
                );
            }

            if dry_run {
                println!();
                super::dry_run::header(
                    &mut std::io::stdout(),
                    &format!("generate {} capability file(s)", caps.len()),
                );
                print!("{}", planned(&converted, access));
                super::dry_run::footer(&mut std::io::stdout(), "write them");
                return ExitCode::SUCCESS;
            }

            let out_path = output.to_string_lossy();
            print!("{}", generated(&converted));

            let (said, fail_count) = save(&converted, &output, access);
            print!("{said}");
            for line in converted.sign_in.lines(&out_path) {
                println!("{line}");
            }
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
            let why = if dry_run { dry_run_reason(&why) } else { why };
            fail(
                CliExit::LocalFailure,
                &format!("discovery failed: {why}"),
                "Check that the URL is publicly reachable, add --auth if the API needs a credential, or use 'mcp-gateway cap import <file>' for a local spec file.",
            )
        }
    }
}

/// What a real run says before it writes.
fn generated(converted: &Converted) -> String {
    let count = converted.tools.len();
    format!(
        "\nGenerated {count} capability(ies):\n{}{}{}\n",
        converted.servers, converted.not_imported, converted.left_out
    )
}

/// Writes the tools into `output`: what became of them, and how many failed.
fn save(converted: &Converted, output: &Path, access: Access) -> (String, usize) {
    let folder = output.to_string_lossy();
    let mut import = Import::new(Folder::held_to_write(&[output], output), None, access);
    let mut failed = 0_usize;
    let mut said = String::new();
    for cap in &converted.tools {
        let line = match import.write(cap, &folder) {
            Ok(file) => {
                info!(name = %cap.name, "Wrote capability");
                format!("  OK  {folder}/{file}\n")
            }
            Err(e) => {
                // Beside the OK rows on stdout: stderr carries only the closing two-line error.
                failed += 1;
                format!("  FAIL  {}: {e}\n", cap.name)
            }
        };
        said.push_str(&line);
    }
    let written = converted.tools.len() - failed;
    let setting = import.text(&super::cap_access::folder_option(output));
    let said = format!("{said}\nWrote {written} capability file(s) to {folder}/\n{setting}");
    (said, failed)
}

/// The files a dry run would write, one line each, what gives none, and where a
/// key would go. That server can be the one of the URL given; what stands before
/// its host is never shown.
fn planned(converted: &Converted, access: Access) -> String {
    let mut import = Import::new(Folder::default(), None, access);
    let lines = converted.tools.iter().map(|cap| {
        let placed = import.place(cap);
        import.wrote(&cap.name, &placed, Path::new(""));
        format!("  {}\n", placed.file)
    });
    let lines = lines.collect::<Vec<_>>().concat();
    let setting = import.planned();
    let (none, left) = (&converted.not_imported, &converted.left_out);
    let called = ServerAndKey::new(&converted.servers, &converted.sign_in);
    format!("{lines}{setting}{called}{none}{left}")
}

/// Why there is no file to write. An error when an operation gave no tool, as
/// for `cap import`; it is no error that every tool exists already.
fn nothing_left(converted: &Converted) -> Result<String, String> {
    if converted.not_imported.is_empty() {
        let why = "No capabilities generated (all endpoints were deduplicated or filtered).";
        Ok(format!("{why}\n{}", converted.left_out))
    } else {
        Err(format!("{}{}", converted.not_imported, converted.left_out))
    }
}

/// A dry run's reason for a failed discovery, carrying nothing derived from the URL or from any address it led to: a
/// fixed sentence per kind of failure, never the upstream error's own text, which can name a redirect's host.
fn dry_run_reason(error: &str) -> String {
    let reason = if error.contains("SSRF") {
        "the URL, or an address it led to, is private, loopback or reserved"
    } else if error.contains("No API spec found") {
        "no API spec was found at the URL given"
    } else if error.contains("GraphQL") {
        "the URL serves a GraphQL schema, which import-url does not read yet"
    } else if error.contains("Failed to convert spec") {
        "the spec found could not be converted"
    } else {
        "the URL given could not be read"
    };
    reason.to_owned()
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
        // One that is off has its name too, so it is no tool to write again.
        .chain(Folder::read(&[output_dir]).names_off())
        .collect()
}

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    /// A server the importer had to choose is named here as by `cap import`.
    #[test]
    fn import_url_names_a_server_it_had_to_choose() {
        let spec = |url: &str| {
            serde_json::json!({
                "openapi": "3.0.0",
                "info": { "title": "t", "version": "1" },
                "servers": [{ "url": url, "variables": { "region": { "default": "eu" } } }],
                "paths": { "/x": { "get": { "operationId": "x" } } },
            })
        };
        let says = |url: &str| {
            let importer = mcp_gateway::capability::OpenApiConverter::new();
            let converted = importer.report_string(&spec(url).to_string());
            let converted = converted.expect("converts");
            let dry_run = super::planned(&converted, super::Access::ReadOnly);
            [super::generated(&converted), dry_run].join("---\n")
        };
        let text = says("https://{region}.own.test");
        let line = "Server: https://eu.own.test (region = \"eu\")\n";
        assert_eq!(text.matches(line).count(), 2, "{text}");
        let plain = says("https://own.test");
        assert!(plain.contains("Server: https://own.test\n"), "{plain}");
    }

    /// The address itself cannot be tried here, as this machine is refused, so
    /// these rows begin where the document has arrived.
    #[test]
    fn import_url_is_read_only_unless_the_user_says_otherwise() {
        let document = serde_json::json!({
            "openapi": "3.0.0",
            "info": { "title": "Pet Store", "version": "1" },
            "servers": [{ "url": "https://own.test" }],
            "paths": {
                "/good": { "get": { "operationId": "good" } },
                "/it": { "delete": { "operationId": "delete_it" } },
            },
        });
        let importer = mcp_gateway::capability::OpenApiConverter::new();
        let converted = importer.report_string(&document.to_string());
        let converted = converted.expect("converts");
        let mut wrong = Vec::new();
        for (access, file, words) in [
            (
                super::Access::ReadOnly,
                "delete_it.yaml.off",
                "is off: delete_it",
            ),
            (
                super::Access::ReadWrite,
                "delete_it.yaml",
                "is on: delete_it",
            ),
        ] {
            let folder = tempfile::tempdir().expect("a folder");
            let (said, _) = super::save(&converted, folder.path(), access);
            let files = std::fs::read_dir(folder.path()).expect("it reads");
            let names = files.map(|file| file.expect("a file").file_name());
            // An import leaves it, so that two changes wait for each other.
            let mut names: Vec<_> = names.filter(|name| name != ".import.lock").collect();
            names.sort();
            if names != [file, "good.yaml"] || !said.contains(words) {
                wrong.push(format!("{access:?}: {names:?} {said}"));
            }
        }
        let dry_run = super::planned(&converted, super::Access::ReadOnly);
        if !dry_run.contains("would be off: delete_it") {
            wrong.push(format!("a dry run: {dry_run}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A document with these paths. `/bad` cannot be read.
    fn converted(paths: &[&str]) -> super::Converted {
        let mut document = serde_json::json!({
            "openapi": "3.0.0",
            "servers": [{ "url": "https://own.test" }],
            "paths": {},
        });
        for path in paths {
            let operation = if *path == "/bad" {
                serde_json::json!({ "parameters": { "name": "q" } })
            } else {
                serde_json::json!({ "operationId": "good" })
            };
            document["paths"][*path] = serde_json::json!({ "get": operation });
        }
        let importer = mcp_gateway::capability::OpenApiConverter::new();
        let converted = importer.report_string(&document.to_string());
        converted.expect("converts")
    }

    const SKIPPED: &str = "Skipped 1 operation:\n  1: its `parameters` are not a list (GET /bad)\n";

    #[test]
    fn import_url_names_what_gave_no_tool() {
        let converted = converted(&["/bad", "/good"]);
        let run = super::generated(&converted);
        assert!(run.contains(SKIPPED), "{run}");
        let dry_run = super::planned(&converted, super::Access::ReadOnly);
        assert!(dry_run.contains("  good.yaml\n"), "{dry_run}");
        assert!(dry_run.contains(SKIPPED), "{dry_run}");
    }

    /// The error ends the run with the exit code 1.
    #[test]
    fn import_url_that_gives_no_tool_says_why() {
        let skipped = converted(&["/bad"]);
        let error = super::nothing_left(&skipped).expect_err("an operation was skipped");
        assert!(error.contains(SKIPPED), "{error}");
        assert!(!error.contains("deduplicated"), "{error}");
        // Every tool exists already, and nothing was skipped.
        let mut existing = converted(&["/good"]);
        existing.tools.clear();
        let why = super::nothing_left(&existing).expect("no error");
        assert!(why.contains("deduplicated"), "{why}");
    }

    /// The real run, the dry run and a run that writes nothing.
    #[test]
    fn import_url_shows_what_it_left_out() {
        let mut converted = converted(&["/good"]);
        converted.left_out = "LEFT OUT\n".to_string();
        assert!(super::generated(&converted).contains("LEFT OUT\n"));
        assert!(super::planned(&converted, super::Access::ReadOnly).contains("LEFT OUT\n"));
        converted.tools.clear();
        let why = super::nothing_left(&converted).expect("no error");
        assert!(why.contains("LEFT OUT\n"), "{why}");
        let mut skipped = self::converted(&["/bad"]);
        skipped.left_out = "LEFT OUT\n".to_string();
        let error = super::nothing_left(&skipped).expect_err("an operation was skipped");
        assert!(
            error.contains(SKIPPED) && error.contains("LEFT OUT\n"),
            "{error}"
        );
    }

    /// The command has no limit of its own either.
    #[test]
    fn import_url_has_no_limit_unless_one_is_given() {
        use clap::CommandFactory as _;
        let mut cli = crate::cli::Cli::command();
        let cap = cli.find_subcommand_mut("cap").expect("cap");
        let command = cap.find_subcommand_mut("import-url").expect("import-url");
        let mut options = command.get_arguments();
        let limit = options.find(|option| option.get_id() == "max_endpoints");
        assert!(limit.expect("the option").get_default_values().is_empty());
    }

    /// A dry run's discovery failure names no address at all: not the URL given, and not a host a redirect led to,
    /// whose name can carry a secret.
    #[test]
    fn a_dry_run_failure_names_no_redirect_host() {
        let canary = "zq-redirect-canary-0123456789";
        let errors = [
            format!(
                "Protocol error: SSRF check failed for base URL: SSRF blocked: '{canary}.example.net' resolves to 127.0.0.1"
            ),
            format!(
                "Configuration error: No API spec found at https://{canary}.example.net — tried well-known paths, HTML scanning"
            ),
            "Configuration error: Failed to convert spec: bad".to_owned(),
        ];
        for error in &errors {
            let reason = super::dry_run_reason(error);
            assert!(!reason.contains(canary), "{reason}");
            assert!(!reason.contains("example"), "{reason}");
        }
    }
}
