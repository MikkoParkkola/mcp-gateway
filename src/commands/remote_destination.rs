// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Where a typed administration command's request goes when it is sent for
//! real: the order of the choice, the refusals that end a command before
//! anything is sent, the question a change to the saved login's gateway
//! asks, and the words that question uses.

use std::io::Write as _;
use std::process::ExitCode;

use mcp_gateway::cli::remote_admin::{
    BackendsCommand, CapRemoteCommand, ConfigCommand, DiscoveryCommand, RemoteArgs,
};

use super::cli_exit::{CliError, CliExit};
use super::remote_admin::Call;
use crate::cli::{CapCommand, Command};

/// A URL or path as the question shows it: a URL with its path but without
/// credentials, query or fragment; anything else as given.
fn shown(text: &str) -> String {
    match url::Url::parse(text) {
        Ok(mut url) if url.has_host() => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        // Looks like a URL but does not parse: never echoed, it may hold a login.
        _ if text.contains("://") => "<not a valid URL>".to_owned(),
        _ => label(text),
    }
}

/// A name or path as the question shows it: a control character (an escape
/// sequence, a newline) shows as `?`, so a target cannot rewrite the prompt.
fn label(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The command and its target, in words the question can name: only names,
/// URLs (without credentials) and file paths, never a value or a key.
pub(super) fn what(command: &Command) -> String {
    match command {
        Command::Backends(BackendsCommand::Update { name, .. }) => {
            format!("backends update {}", label(name))
        }
        Command::Backends(BackendsCommand::Revive { name, .. }) => {
            format!("backends revive {}", label(name))
        }
        Command::Backends(BackendsCommand::Preview { name, url, .. }) => match url {
            Some(url) => format!("backends preview {} {}", label(name), shown(url)),
            None => format!("backends preview {}", label(name)),
        },
        Command::Discovery(DiscoveryCommand::List { .. }) => "discovery list".to_owned(),
        Command::Discovery(DiscoveryCommand::Adopt { find_id, .. }) => {
            format!("discovery adopt {}", label(find_id))
        }
        Command::Config(ConfigCommand::Reload { .. }) => "config reload".to_owned(),
        Command::Cap(CapCommand::Remote(cap)) => match cap {
            CapRemoteCommand::Create { name, .. } => format!("cap remote create {}", label(name)),
            CapRemoteCommand::Update { name, .. } => format!("cap remote update {}", label(name)),
            CapRemoteCommand::Remove { name, .. } => format!("cap remote remove {}", label(name)),
            CapRemoteCommand::Validate { name, .. } => {
                format!("cap remote validate {}", label(name))
            }
            CapRemoteCommand::Show { name, .. } => format!("cap remote show {}", label(name)),
            CapRemoteCommand::List { .. } => "cap remote list".to_owned(),
        },
        Command::Cap(CapCommand::Import {
            spec,
            file,
            preview,
            ..
        }) => {
            let source = match (spec, file) {
                (Some(spec), _) => shown(&spec.to_string_lossy()),
                (None, Some(file)) => label(file),
                (None, None) => String::new(),
            };
            let flag = if *preview { " --preview" } else { "" };
            format!("cap import{flag} {source}")
        }
        Command::Registry(_) => "registry search".to_owned(),
        Command::Config(ConfigCommand::Show { .. }) => "config show".to_owned(),
        _ => String::new(),
    }
}

/// Where a typed command's gateway came from, in the order it is chosen:
/// `--gateway`, `MCP_GATEWAY_URL`, the saved login, the config listener.
pub(super) enum Destination {
    Flag,
    Environment,
    /// The saved login's gateway origin.
    Login(String),
    Listener,
}

impl Destination {
    pub(super) fn source(&self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Environment => "environment",
            Self::Login(_) => "saved login",
            Self::Listener => "config listener",
        }
    }
}

/// The destination of `call`, or the refusal that ends the command before
/// anything is sent: `MCP_GATEWAY_URL` set but not a usable URL never falls
/// through to the saved login, and a saved login that cannot be read never
/// falls through to the config listener.
pub(super) fn destination_of(call: &Call, remote: &RemoteArgs) -> Result<Destination, CliError> {
    let env_url = std::env::var_os("MCP_GATEWAY_URL");
    // `--gateway` on the command line wins and is reported as the flag, even
    // when the environment holds the same text.
    let flagged = std::env::args_os()
        .any(|arg| arg == "--gateway" || arg.to_string_lossy().starts_with("--gateway="));
    let destination = match (&remote.gateway, env_url) {
        (Some(named), Some(env)) if !flagged && env == std::ffi::OsStr::new(named) => {
            Destination::Environment
        }
        (Some(_), _) => Destination::Flag,
        (None, Some(_)) => {
            return Err(CliError::new(
                CliExit::Usage,
                "MCP_GATEWAY_URL is set but is empty or not a gateway URL.",
                "Unset it or set it to a gateway URL, or name one with --gateway; nothing was sent.",
            ));
        }
        (None, None) => match super::cli_exit::saved_login::login_destination()? {
            Some(origin) => Destination::Login(origin),
            None => Destination::Listener,
        },
    };
    if let (Destination::Listener, Some(message)) = (&destination, &call.without_destination) {
        return Err(CliError::new(
            CliExit::Usage,
            message.clone(),
            "Name a gateway with --gateway, or run `mcp-gateway login --gateway URL`; nothing was sent.",
        ));
    }
    Ok(destination)
}

/// The one stderr line naming where a typed command sends and why. Commands
/// outside the typed set (`list --available` and the like) print nothing new;
/// a failed write is ignored, since nothing depends on the line.
pub(super) fn announce(call: &Call, base: &str, destination: &Destination) {
    if call.what.is_empty() {
        return;
    }
    let _ = writeln!(
        std::io::stderr(),
        "Sending to {base} ({}).",
        destination.source()
    );
}

/// The question before a change goes to the saved login's gateway: `None` to
/// go ahead (a read, a named gateway, or `--yes` or a yes), else the exit that
/// ends the command having sent nothing.
pub(super) fn ask_before_change(call: &mut Call, destination: &Destination) -> Option<ExitCode> {
    let Destination::Login(origin) = destination else {
        return None;
    };
    if !call.change || call.yes {
        return None;
    }
    let question = format!("Send `{}` to {origin}?", call.what);
    let stop = super::confirm::confirm(&question, super::confirm::Consent::Ask);
    // One question: a preview's own question after its describe step is this
    // one, already answered.
    call.ask = None;
    stop
}
