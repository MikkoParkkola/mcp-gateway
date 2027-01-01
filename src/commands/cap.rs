// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability (`cap`) subcommand handlers for `mcp-gateway`.

use crate::cli::stdout::{print, println};

use std::process::ExitCode;
use std::sync::Arc;

use super::{CliExit, check_config_command, fail, usage};

use super::cap_access::folder_option;
use crate::capability::{Access, Folder, Import};
use mcp_gateway::{
    capability::{
        AuthTemplate, CapabilityDefinition, CapabilityExecutor, CapabilityLoader, Issue,
        IssueSeverity, OpenApiConverter, parse_capability_file, validate_capability,
        validate_capability_definition,
    },
    cli::CapCommand,
    cli_support::shown,
    registry::Registry,
};

use crate::cli::output::Render;

#[path = "cap_json.rs"]
mod json;
#[path = "cap_render.rs"]
mod render;
mod server_scan;
use server_scan::cap_discover;

/// `cap list` and `cap validate` read local files: with `MCP_GATEWAY_URL` set
/// (to anything, an empty or non-UTF-8 value included, as `cap import`'s
/// `--gateway` reads it) they refuse before any read, since ignoring the
/// variable would answer about the wrong machine. They take no `--gateway`
/// flag, so the variable is the only way to reach this refusal; `--local`
/// overrides it. The command's leaf path and the message, or `None`.
pub(super) fn local_cap_refusal(
    cmd: &CapCommand,
    gateway_set: bool,
) -> Option<(&'static str, String)> {
    let (leaf, remote_form, local) = match cmd {
        CapCommand::List { output, .. } => ("cap list", "cap remote list", output.local),
        CapCommand::Validate { output, .. } => {
            ("cap validate", "cap remote validate", output.local)
        }
        _ => return None,
    };
    (gateway_set && !local).then(|| {
        (
            leaf,
            format!(
                "{leaf} reads local files, but MCP_GATEWAY_URL is set; pass --local to use \
                 local files, or run `{remote_form}` for the gateway's"
            ),
        )
    })
}

/// Run a `cap` subcommand (validate, list, import, test, discover, install, search, ...).
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_cap_command(cmd: CapCommand, config: Option<&std::path::Path>) -> ExitCode {
    if let Some((leaf, message)) =
        local_cap_refusal(&cmd, std::env::var_os("MCP_GATEWAY_URL").is_some())
    {
        return usage(leaf, &message);
    }
    // Without the web UI there is no route to a gateway, so a gateway import
    // is refused here instead of falling through to the local one.
    #[cfg(not(feature = "webui"))]
    if let CapCommand::Import {
        preview,
        digest,
        file,
        select,
        remote,
        local,
        ..
    } = &cmd
        && (*preview
            || digest.is_some()
            || file.is_some()
            || select.is_some()
            || (remote.gateway.is_some() && !*local))
    {
        return super::without_webui("cap import", false);
    }
    match cmd {
        // Dispatch sends these to the gateway, or refuses them without `webui`.
        CapCommand::Remote(_) => unreachable!("cap remote is routed to the gateway"),
        CapCommand::Validate { file, output } => {
            cap_validate(file, Render::from_json_flag(output.json)).await
        }
        CapCommand::Pin { file } => cap_pin(file).await,
        CapCommand::List { directory, output } => {
            cap_list(directory, config, Render::from_json_flag(output.json)).await
        }
        CapCommand::Import {
            spec: Some(spec),
            output,
            prefix,
            auth_key,
            access,
            ..
        } => cap_import(spec, output, prefix, auth_key, access).await,
        CapCommand::Access {
            name,
            access,
            directory,
        } => super::cap_access::cap_access(name.zip(access), &directory),
        // `--file` only routes to a gateway, and routing refuses it locally.
        CapCommand::Import { spec: None, .. } => unreachable!("routing refuses --file locally"),
        CapCommand::Test { file, args, json } => {
            cap_test(file, args, config, Render::from_json_flag(json)).await
        }
        CapCommand::Discover {
            format,
            write_config,
            config_path,
            shadow,
            gateway_config,
            force,
            dry_run,
        } => {
            let mode = super::config_write::comment_loss(force);
            cap_discover(
                format,
                write_config,
                config_path,
                shadow,
                gateway_config,
                mode,
                super::config_write::RewriteMode::from_dry_run(dry_run),
            )
            .await
        }
        CapCommand::Install {
            name,
            from_github,
            repo,
            branch,
            output,
        } => cap_install(name, from_github, repo, branch, output).await,
        CapCommand::Search {
            query,
            capabilities,
            json,
        } => cap_search(query, capabilities, Render::from_json_flag(json)).await,
        CapCommand::RegistryList { capabilities, json } => {
            cap_registry_list(capabilities, Render::from_json_flag(json)).await
        }
        #[cfg(feature = "discovery")]
        CapCommand::ImportUrl {
            url,
            prefix,
            output,
            auth,
            max_endpoints,
            dry_run,
            cost_per_call,
            access,
        } => {
            super::discover::cap_import_url(
                url,
                prefix,
                output,
                auth,
                max_endpoints,
                dry_run,
                cost_per_call,
                access,
            )
            .await
        }
    }
}

/// The loader's two checks on the parsed `file`: the basic one's error, or
/// every issue of the structural one.
pub(super) fn loader_checks(
    cap: &CapabilityDefinition,
    file: &std::path::Path,
) -> mcp_gateway::Result<Vec<Issue>> {
    validate_capability(cap)?;
    let path = file.to_string_lossy();
    Ok(validate_capability_definition(cap, Some(&path)))
}

/// Whether the gateway skips a file with these `issues`.
pub(super) fn refuses(issues: &[Issue]) -> bool {
    issues.iter().any(|i| i.severity == IssueSeverity::Error)
}

async fn cap_validate(file: std::path::PathBuf, render: Render) -> ExitCode {
    match parse_capability_file(&file).await {
        Ok(cap) => {
            // An error here means the gateway would skip the file, a warning
            // that it loads with a smell.
            let issues = match loader_checks(&cap, &file) {
                Ok(issues) => issues,
                Err(e) => {
                    return fail(
                        CliExit::LocalFailure,
                        &format!("Validation failed: {e}"),
                        &fix_and_rerun(&file),
                    );
                }
            };
            for issue in &issues {
                eprintln!("{}", shown(&issue.to_string()));
            }
            if refuses(&issues) {
                return fail(
                    CliExit::LocalFailure,
                    "Validation failed: structural errors above",
                    &fix_and_rerun(&file),
                );
            }
            if render == Render::Json {
                let warnings = issues
                    .iter()
                    .filter(|i| i.severity == IssueSeverity::Warning)
                    .map(ToString::to_string)
                    .collect();
                return crate::cli::output::print_document(json::validate(&cap, warnings));
            }
            println!("✅ {} - valid", cap.name);
            if !cap.description.is_empty() {
                println!("   {}", cap.description);
            }
            if let Some(provider) = cap.primary_provider() {
                println!(
                    "   Provider: {} ({})",
                    provider.service, provider.config.method
                );
                println!(
                    "   URL: {}{}",
                    provider.config.base_url, provider.config.path
                );
            }
            if cap.auth.required {
                println!("   Auth: {} ({})", cap.auth.auth_type, cap.auth.key);
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Failed to parse: {e}"),
            &check_capability_file(&file),
        ),
    }
}

/// Compute the SHA-256 of a capability YAML (excluding its own `sha256:`
/// line) and rewrite the file in place with the pin prepended.
///
/// This is the operator-facing half of the rug-pull guard: once a
/// capability is pinned, the loader refuses to *load* it if the file
/// changes without the pin being re-issued. The gateway still starts and
/// hot-reload still proceeds — the tampered capability is dropped with a
/// warning (`src/capability/loader.rs`, `src/capability/watcher.rs`), so a
/// poisoned file reads as a missing tool rather than a startup failure.
async fn cap_pin(file: std::path::PathBuf) -> ExitCode {
    // Under the capability directory's lock, written atomically: the same
    // lock the web editor takes, so a pin never lands between its checks.
    let pinned = {
        let file = file.clone();
        tokio::task::spawn_blocking(move || mcp_gateway::capability::pin_file(&file)).await
    };
    match pinned {
        Ok(Ok(hash)) => {
            println!("✅ Pinned {}", file.display());
            println!("   sha256: {hash}");
            ExitCode::SUCCESS
        }
        Ok(Err(error)) => fail(CliExit::LocalFailure, &error, &check_capability_file(&file)),
        Err(join) => fail(
            CliExit::LocalFailure,
            &format!("Pinning {} stopped: {join}", file.display()),
            "Rerun 'mcp-gateway cap pin', and report this as a bug if it stops again.",
        ),
    }
}

/// The executor `cap list`, `cap test` and `tool invoke` use: the environment
/// the gateway would start with (its config's `env_files` over the process
/// environment) and the config's key for saved sign-ins, so the answer is the
/// one the gateway gives.
///
/// A config that cannot be loaded is an error, already printed here, not a
/// reason to answer from the process environment: the gateway would refuse to
/// start on it, so a listing computed without it would show readiness the
/// gateway never has.
pub(super) fn config_executor(
    config: Option<&std::path::Path>,
) -> Result<CapabilityExecutor, ExitCode> {
    let (_, load_path) = crate::cli::entry::discovered_config::resolve(config);
    match mcp_gateway::config::Config::load_evaluated(load_path.as_deref()) {
        Ok(evaluated) => {
            let env = Arc::new(mcp_gateway::config::LiveEnv::new(
                evaluated.overlay,
                evaluated.env_paths,
            ));
            Ok(CapabilityExecutor::for_command_line(&evaluated.config, env))
        }
        Err(e) => {
            let path = load_path.unwrap_or_default();
            Err(fail(
                CliExit::LocalFailure,
                &format!("Failed to load config {}: {e}", path.display()),
                &format!("Run '{}' to see why.", check_config_command(&path)),
            ))
        }
    }
}

async fn cap_list(
    directory: std::path::PathBuf,
    config: Option<&std::path::Path>,
    render: Render,
) -> ExitCode {
    let executor = match config_executor(config) {
        Ok(executor) => executor,
        Err(code) => return code,
    };
    let path = directory.to_string_lossy();
    match CapabilityLoader::load_directory(&path).await {
        Ok(caps) if render == Render::Json => {
            let items = caps
                .iter()
                .map(|cap| json::ListItem {
                    name: &cap.name,
                    description: &cap.description,
                    auth_type: cap.auth.required.then_some(cap.auth.auth_type.as_str()),
                    missing_credential: executor
                        .missing_key(cap, &mut std::collections::HashMap::new()),
                })
                .collect();
            crate::cli::output::print_document(json::list(&path, items))
        }
        Ok(caps) => {
            if caps.is_empty() {
                println!("No capabilities found in {path}");
            } else {
                println!("Found {} capabilities in {}:\n", caps.len(), path);
                for cap in caps {
                    println!("{}", executor.list_line(&cap));
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Failed to load: {e}"),
            &format!("Check that {path} exists and holds capability files."),
        ),
    }
}

/// What `cap import --auth-key` says for a value that is not a credential
/// reference: every form the resolver reads, and never the value.
const AUTH_KEY_REFUSAL: &str = "--auth-key takes a credential reference: env:NAME, keychain:NAME, \
oauth:PROVIDER, file:PATH, {env.NAME} or a variable NAME";

async fn cap_import(
    spec: std::path::PathBuf,
    output: std::path::PathBuf,
    prefix: Option<String>,
    auth_key: Option<String>,
    access: Access,
) -> ExitCode {
    // Read through the resolver's own parser, so this accepts exactly the
    // forms a capability's auth key can use, and never echoes a value.
    if auth_key
        .as_deref()
        .is_some_and(|key| crate::capability::credential_form(key).is_err())
    {
        return usage("cap import", AUTH_KEY_REFUSAL);
    }
    let mut converter = OpenApiConverter::new();
    if let Some(p) = prefix {
        converter = converter.with_prefix(&p);
    }
    if let Some(key) = auth_key {
        converter = converter.with_default_auth(AuthTemplate {
            auth_type: "bearer".to_string(),
            key,
            description: "API authentication".to_string(),
        });
    }
    let spec_ref = spec.to_string_lossy().to_string();
    let result = if crate::capability::is_absolute(&spec_ref) {
        converter.report_url(&spec_ref).await
    } else {
        converter.report_file(&spec_ref)
    };

    // An address can carry a password or a token; a file name is shown whole.
    let shown = if spec_ref.contains("://") {
        crate::security::sanitize::redact_url_keep_path(&spec_ref)
    } else {
        spec_ref
    };
    match result {
        Ok(converted) => {
            let caps = converted.tools;
            let out_path = output.to_string_lossy();
            let mut import = Import::new(Folder::read(&[&output]), None, access);
            let mut failed = 0_usize;
            for cap in &caps {
                match import.write(cap, &out_path) {
                    Ok(file) => println!("  ✅ {file}"),
                    Err(e) => {
                        failed += 1;
                        eprintln!("❌ Failed to write {}: {e}", cap.name);
                    }
                }
            }
            // Counted after the writes, so the summary says what happened.
            let written = caps.len() - failed;
            println!(
                "\nImported {} from {shown} into {out_path}/. Review before loading.",
                crate::capability::counted(written, "tool")
            );
            print!("{}", import.text(&folder_option(&output)));
            print!("{}{}", converted.servers, converted.not_imported);
            for line in converted.sign_in.lines(&out_path) {
                println!("{line}");
            }
            if failed > 0 {
                // A tool not written, an existing name included, is a failed
                // import: a script must not read it as done.
                return fail(
                    CliExit::LocalFailure,
                    &format!(
                        "{} could not be written",
                        crate::capability::counted(failed, "tool")
                    ),
                    "Each failed tool is named above with its reason. For a file in the way, move or rename it, or pick another --output.",
                );
            }
            if written == 0 && !converted.not_imported.is_empty() {
                return fail(
                    CliExit::LocalFailure,
                    "no operation of this document gave a tool",
                    "The reasons are listed above: correct the document and import it again.",
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            let said = e.to_string();
            // Only then is it open whether the file is the right one.
            let unread = [
                "Failed to read OpenAPI spec",
                "Failed to parse OpenAPI spec",
            ]
            .iter()
            .any(|start| said.contains(start))
                && !said.contains("split it into smaller files");
            let next = if unread {
                format!("Check that {shown} exists and is an OpenAPI document.")
            } else {
                "Correct the document as the line above says, then import it again.".to_string()
            };
            fail(
                CliExit::LocalFailure,
                &format!("Failed to convert: {said}"),
                &next,
            )
        }
    }
}

async fn cap_test(
    file: std::path::PathBuf,
    args: String,
    config: Option<&std::path::Path>,
    render: Render,
) -> ExitCode {
    let executor = match config_executor(config) {
        Ok(executor) => executor,
        Err(code) => return code,
    };
    let mut print_banner = |banner: &str| print!("{banner}");
    cap_test_with(&executor, &file, &args, render, &mut print_banner)
        .await
        .emit(crate::cli::output::OnWriteFailure::ExitOnBrokenPipe)
}

/// What `cap test` prints and exits with, the call made through `executor`. In text the banner goes to `banner_out`
/// before the call, as it always has, so a slow call shows what it runs and an interrupt keeps the banner; the rest
/// is returned. Under `--json` nothing goes out before the call, and only a successful call prints a document
/// (MIK-9764.JSONF.1, design D2, D5).
async fn cap_test_with(
    executor: &CapabilityExecutor,
    file: &std::path::Path,
    args: &str,
    render: Render,
    banner_out: &mut dyn FnMut(&str),
) -> crate::cli::output::Printed {
    use crate::cli::output::Printed;
    let cap = match parse_capability_file(file).await {
        Ok(c) => c,
        Err(e) => {
            return Printed::error(
                CliExit::LocalFailure,
                &format!("Failed to parse capability: {e}"),
                &check_capability_file(file),
            );
        }
    };
    // A file the gateway refuses is not run here either.
    let refused = match loader_checks(&cap, file) {
        Ok(issues) if refuses(&issues) => {
            let errors = issues
                .iter()
                .filter(|i| i.severity == IssueSeverity::Error)
                .map(|i| shown(&i.to_string()).to_string())
                .collect::<Vec<_>>();
            Some(errors.join("; "))
        }
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = refused {
        return Printed::error(
            CliExit::LocalFailure,
            &format!("Not run, the gateway refuses this file: {why}"),
            &fix_and_rerun(file),
        );
    }
    let params: serde_json::Value = match serde_json::from_str(args) {
        Ok(v) => v,
        Err(e) => {
            return Printed::error(
                CliExit::Usage,
                &format!("Invalid JSON arguments: {e}"),
                "Run 'mcp-gateway cap test --help' for usage.",
            );
        }
    };
    // The schema check a gateway call gets (MIK-7943); the arguments go on as
    // given, as in `invoke`.
    let verdict = mcp_gateway::capability::validate_arguments(&params, &cap.schema.input);
    if !verdict.is_valid() {
        return Printed::error(
            CliExit::LocalFailure,
            &verdict.format_error(&cap.schema.input),
            "Pass --args matching the capability's input schema.",
        );
    }
    if render == Render::Text {
        banner_out(&format!(
            "Testing capability: {}\nArguments: {}\n\n",
            cap.name,
            serde_json::to_string_pretty(&params).unwrap_or_default()
        ));
    }
    match executor.execute(&cap, params.clone()).await {
        Ok(result) => {
            let stdout = match render {
                Render::Text => format!(
                    "✅ Success:\n\n{}\n",
                    serde_json::to_string_pretty(&result).unwrap_or_default()
                ),
                Render::Json => match json::test(&cap.name, &params, &result) {
                    Ok(doc) => doc,
                    Err(why) => {
                        return Printed::error(
                            CliExit::LocalFailure,
                            &format!("Could not print the capability document: {why}"),
                            "Rerun without --json for the text form, and report this as a bug.",
                        );
                    }
                },
            };
            Printed {
                stdout,
                stderr: String::new(),
                exit: 0,
            }
        }
        Err(e) => Printed::error(
            CliExit::LocalFailure,
            &format!("Execution failed: {e}"),
            "Check the capability's provider, its URL and any credential it names, then rerun.",
        ),
    }
}

async fn cap_install(
    name: String,
    from_github: bool,
    repo: String,
    branch: String,
    output: std::path::PathBuf,
) -> ExitCode {
    if from_github {
        println!("📦 Installing {name} from GitHub ({repo})...");
        let registry = Registry::new(&output);
        match registry.install_from_github(&name, &repo, &branch).await {
            Ok(path) => {
                println!("✅ Installed to {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => fail(
                CliExit::LocalFailure,
                &format!("Installation failed: {e}"),
                "Check the capability name, --repo and --branch, then rerun.",
            ),
        }
    } else {
        println!("ℹ️  All capabilities are already available in the capabilities directory.");
        println!("   Use 'cap list' to see available capabilities.");
        ExitCode::SUCCESS
    }
}

async fn cap_search(query: String, capabilities: std::path::PathBuf, render: Render) -> ExitCode {
    let reg = Registry::new(&capabilities);
    match reg.build_index().await {
        Ok(index) => {
            let results = index.search(&query);
            if render == Render::Json {
                return crate::cli::output::print_document(json::search(&query, &results));
            }
            if results.is_empty() {
                println!("No capabilities found matching '{query}'");
            } else {
                println!(
                    "Found {} capability(ies) matching '{query}':\n",
                    results.len()
                );
                for entry in results {
                    let auth = if entry.requires_key { " 🔑" } else { "" };
                    println!("  {} - {}{}", entry.name, entry.description, auth);
                    if !entry.tags.is_empty() {
                        println!("    Tags: {}", entry.tags.join(", "));
                    }
                    println!();
                }
                println!("All capabilities are already available in the capabilities directory.");
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Failed to build registry index: {e}"),
            &format!(
                "Check that {} exists and holds capability files.",
                capabilities.display()
            ),
        ),
    }
}

async fn cap_registry_list(capabilities: std::path::PathBuf, render: Render) -> ExitCode {
    let reg = Registry::new(&capabilities);
    match reg.build_index().await {
        Ok(index) if render == Render::Json => {
            crate::cli::output::print_document(json::registry_list(&index.capabilities))
        }
        Ok(index) => {
            println!("Available capabilities ({}):\n", index.capabilities.len());
            for entry in &index.capabilities {
                let auth = if entry.requires_key { " 🔑" } else { "" };
                println!("  {} - {}{}", entry.name, entry.description, auth);
                if !entry.tags.is_empty() {
                    println!("    Tags: {}", entry.tags.join(", "));
                }
                println!();
            }
            println!("All capabilities are available in the capabilities directory.");
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Failed to build registry index: {e}"),
            &format!(
                "Check that {} exists and holds capability files.",
                capabilities.display()
            ),
        ),
    }
}

/// The remedy for a capability file that could not be read or parsed: it names the file.
fn check_capability_file(file: &std::path::Path) -> String {
    format!(
        "Check that {} exists and is a capability YAML file.",
        shown(&file.to_string_lossy())
    )
}

/// The remedy for a capability file that parsed but failed validation.
fn fix_and_rerun(file: &std::path::Path) -> String {
    format!(
        "Fix {} as the message says, then rerun 'mcp-gateway cap validate'.",
        shown(&file.to_string_lossy())
    )
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "cap_tests.rs"]
mod tests;
