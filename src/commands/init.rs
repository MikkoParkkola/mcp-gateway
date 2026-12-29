// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway init`: the starter config, its sample capability files and
//! what the command prints.

use std::process::ExitCode;

use mcp_gateway::cli::InitProfile;

use super::{CliExit, doctor, fail, init_backends};
use crate::cli::stdout::println;

/// Generate a starter gateway configuration file.
///
const LOCAL_SAMPLE_CAPABILITIES: &[(&str, &str)] = &[
    (
        "capabilities/knowledge/weather_current.yaml",
        include_str!("../../capabilities/knowledge/weather_current.yaml"),
    ),
    (
        "capabilities/knowledge/public_holidays.yaml",
        include_str!("../../capabilities/knowledge/public_holidays.yaml"),
    ),
];

/// Generate a starter gateway configuration file.
///
/// Writes a commented YAML configuration to `output`. The local profile also
/// writes zero-key sample capability files next to the config so a clean install
/// can route a tool call without manual YAML authoring.
pub fn run_init_command(
    output: &std::path::Path,
    with_examples: bool,
    profile: InitProfile,
) -> ExitCode {
    let (config_content, sample_files) = match init_inputs(output, with_examples, profile) {
        Ok(inputs) => inputs,
        Err(code) => return code,
    };
    match mcp_gateway::cli_support::write_init_files(output, &config_content, &sample_files) {
        Ok(reference) => {
            print_init_success(output, profile, !sample_files.is_empty(), &reference);
            ExitCode::SUCCESS
        }
        Err(e) => fail(CliExit::LocalFailure, &e, &init_writable(output)),
    }
}

/// The remedy for an `init` write that failed: the folder must exist and be writable.
pub(super) fn init_writable(output: &std::path::Path) -> String {
    format!(
        "Check that the folder of {} exists and that you can write to it.",
        output.display()
    )
}

/// `init`'s inputs: the template text, and each sample capability file with its content.
type InitInputs = (String, Vec<(std::path::PathBuf, &'static str)>);

/// `init`'s read-only checks and inputs, before anything is written: the destination must be absent and no sample
/// path in the way; then the template text and the sample files. A refusal is printed as `init` prints it, and its
/// exit code returned. The wizard's first-run dry run calls it too, so its refusals are `init`'s own.
pub(super) fn init_inputs(
    output: &std::path::Path,
    with_examples: bool,
    profile: InitProfile,
) -> Result<InitInputs, ExitCode> {
    if output.exists() {
        return Err(fail(
            CliExit::LocalFailure,
            &format!("{} already exists.", output.display()),
            "Remove it first or choose a different path with --output.",
        ));
    }
    let sample_files = init_sample_capability_files(output, with_examples, profile);
    if let Err(e) = preflight_init_targets(output, &sample_files) {
        // A path in the way (a file where the folder goes, a sample already there) is named in the error.
        let remedy = if e.kind() == std::io::ErrorKind::AlreadyExists {
            "Remove the path named above, or choose a different path with --output.".to_owned()
        } else {
            init_writable(output)
        };
        return Err(fail(CliExit::LocalFailure, &e.to_string(), &remedy));
    }

    let (starter, skipped) = if with_examples && profile == InitProfile::Local {
        init_backends::starter_backends(doctor::which_command)
    } else {
        (String::new(), Vec::new())
    };
    for line in &skipped {
        eprintln!("{line}");
    }
    Ok((
        build_init_config(with_examples, profile, &starter),
        sample_files,
    ))
}

pub(super) fn build_init_config(
    with_examples: bool,
    profile: InitProfile,
    starter: &str,
) -> String {
    let write_local_samples = with_examples && profile == InitProfile::Local;
    let examples_section = if write_local_samples {
        concat!(
            "\n",
            "# Capabilities - direct REST API integration (no MCP server needed)\n",
            "# The local profile writes zero-key sample tools into ./capabilities/.\n",
            "capabilities:\n",
            "  directories:\n",
            "    - capabilities\n",
            "\n",
            "# Add MCP backends with `mcp-gateway add <name> -- <command>` or run:\n",
            "#   mcp-gateway setup wizard --configure-client\n",
        )
    } else {
        concat!(
            "\n",
            "# Capabilities - direct REST API integration\n",
            "capabilities:\n",
            "  directories:\n",
            "    - capabilities\n",
            "\n",
            "# Add your MCP backends here:\n",
            "# backends:\n",
            "#   my-server:\n",
            "#     command: \"npx -y @my/mcp-server\"\n",
            "#     description: \"My MCP server\"\n",
        )
    };

    format!(
        concat!(
            "# MCP Gateway Configuration\n",
            "# ========================\n",
            "# Generated by: mcp-gateway init\n",
            "# Profile: {profile}\n",
            "#\n",
            "# Documentation: https://github.com/MikkoParkkola/mcp-gateway#readme\n",
            "\n",
            "# Server settings\n",
            "server:\n",
            "  host: \"127.0.0.1\"\n",
            "  port: 39400\n",
            "\n",
            "# Admin credential, generated for this install.\n",
            "#\n",
            "# Tools stay open on the endpoints listed under public_paths, so the\n",
            "# MCP client you already configured keeps working with no change.\n",
            "# Managing the gateway and reading the dashboard need this token,\n",
            "# because an unauthenticated gateway cannot tell its operator from\n",
            "# anything else that reaches the port.\n",
            "#\n",
            "# On Unix this file is written readable only by you. Do not commit it.\n",
            "auth:\n",
            "  enabled: true\n",
            "  bearer_token: \"\"\n",
            "  single_user: true\n",
            "  public_paths:\n",
            "    - \"/health\"\n",
            "    - \"/mcp\"\n",
            "\n",
            "# Auth is on, so every tool call is recorded in a tamper-evident audit\n",
            "# log (required; see docs/UPGRADING-4.0.md). Default path:\n",
            "# ~/.mcp-gateway/transparency/transparency.jsonl\n",
            "security:\n",
            "  transparency_log:\n",
            "    enabled: true\n",
            "\n",
            "# Meta-MCP mode - exposes a compact gateway tool surface\n",
            "# Common deployment: 11 tools (9 minimum, 17 with every optional tool configured)\n",
            "# Keeps prompt overhead low by discovering backend tools on demand\n",
            "meta_mcp:\n",
            "  enabled: true\n",
            "{examples_section}",
            "{starter}",
        ),
        profile = profile,
        examples_section = examples_section,
        starter = if starter.is_empty() {
            String::new()
        } else {
            format!("\n{starter}")
        },
    )
}

fn init_sample_capability_files(
    output: &std::path::Path,
    with_examples: bool,
    profile: InitProfile,
) -> Vec<(std::path::PathBuf, &'static str)> {
    if !with_examples || profile != InitProfile::Local {
        return Vec::new();
    }

    let base = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));

    LOCAL_SAMPLE_CAPABILITIES
        .iter()
        .map(|(relative, content)| (base.join(relative), *content))
        .collect()
}

fn preflight_init_targets(
    output: &std::path::Path,
    sample_files: &[(std::path::PathBuf, &'static str)],
) -> std::io::Result<()> {
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty())
        && parent.exists()
        && !parent.is_dir()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a directory", parent.display()),
        ));
    }

    for (path, _) in sample_files {
        if path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "{} already exists; remove it or rerun with --with-examples=false",
                    path.display()
                ),
            ));
        }
    }

    Ok(())
}

fn print_init_success(
    output: &std::path::Path,
    profile: InitProfile,
    wrote_samples: bool,
    reference: &str,
) {
    println!("Created {}", output.display());
    println!("Profile: {profile}");
    if wrote_samples {
        println!("Created zero-key sample capabilities under ./capabilities/");
    }
    println!();
    // The credential is generated and written silently otherwise, and it is the
    // one thing in this file the operator has to know exists: management and the
    // dashboard need it, tool calls do not. Saying so here reaches the person
    // who never opens the docs.
    println!("An admin credential was generated in the secret store.");
    println!("Doctor shows its reference on the admin-token line. Tool calls do not need it;");
    println!("managing the gateway and opening the dashboard do. `serve` prints");
    println!("a single-use dashboard link on startup.");
    if reference.starts_with("keychain:") {
        println!("Stored in: the OS keychain");
    } else if let Some(dir) = reference
        .strip_prefix("file:")
        .and_then(|path| std::path::Path::new(path).parent())
    {
        println!("Stored in: owner-only files under {}", dir.display());
    }
    if let Ok(value) = std::env::var("MCP_GATEWAY_SECRETS__STORE")
        && !value.is_empty()
    {
        println!(
            "MCP_GATEWAY_SECRETS__STORE={value} applied to this run only; gateway.yaml keeps its own setting"
        );
    }
    println!();
    println!("Next steps:");
    println!("  1. Run diagnostics:");
    println!("     mcp-gateway doctor -c {}", output.display());
    println!("  2. Start the gateway:");
    println!("     mcp-gateway -c {}", output.display());
    println!("  3. Add to your MCP client:");
    println!("     mcp-gateway setup wizard --configure-client");
    println!("  4. Or add manually:");
    println!("     {{");
    println!("       \"mcpServers\": {{");
    println!("         \"gateway\": {{");
    println!("           \"url\": \"http://127.0.0.1:39400/mcp\"");
    println!("         }}");
    println!("       }}");
    println!("     }}");
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "init_tests.rs"]
mod admin_credential_tests;
