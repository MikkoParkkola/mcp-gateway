// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway upgrade` rewrites each backend's `http_url` or `ws_url` as
//! `url` in the operator's config, keeping every comment, and says which
//! lines it changed. A second run changes nothing and says so.
//!
//! The rewrite reads and writes the file under one hold of the config lock
//! (`edit_config_text`), so a change another writer saved first is kept.

use crate::cli::stdout::println;

use std::path::Path;
use std::process::ExitCode;

use super::super::api_key_rewrite::{KeyLeft, KeyRewrite};
use super::super::backend_url_keys::UrlRewrite;
use super::super::config_write::{RewriteMode, rewrite_url_aliases_in};
use super::super::retired_config_keys::{OnLoad, Retired};
use super::super::{CliExit, check_config_command, fail};

/// `mcp-gateway upgrade`: rewrite the backend URL keys in the config at
/// `config` (or the one found in the working directory), then run the
/// version migrations. A dry run prints the shared dry-run header first and,
/// when it succeeds, the footer last.
pub fn run_upgrade_with_config(
    dry_run: bool,
    quiet: bool,
    data_dir: Option<&Path>,
    config: Option<&Path>,
) -> ExitCode {
    let framed = dry_run && !quiet;
    if framed {
        super::super::dry_run::header(&mut std::io::stdout(), "upgrade this install");
    }
    let code = upgrade_with_config(dry_run, quiet, data_dir, config);
    if framed && code == ExitCode::SUCCESS {
        super::super::dry_run::footer(&mut std::io::stdout(), "upgrade it");
    }
    code
}

/// The body of [`run_upgrade_with_config`].
fn upgrade_with_config(
    dry_run: bool,
    quiet: bool,
    data_dir: Option<&Path>,
    config: Option<&Path>,
) -> ExitCode {
    // A named file that is missing is a typo, not "no config": going on would
    // stamp the version and report success with nothing migrated.
    if let Some(named) = config.filter(|p| !p.exists()) {
        return fail(
            CliExit::LocalFailure,
            &format!("{} not found; nothing was upgraded.", named.display()),
            &format!(
                "Check that {} exists and that you can read it, or leave out --config.",
                named.display()
            ),
        );
    }
    let mut blocking = 0;
    // A dry run leaves the config pending when it would change its text or access.
    let mut pending = false;
    if let Some(path) = super::super::doctor::resolve_config_path(config).filter(|p| p.exists()) {
        let mode = RewriteMode::from_dry_run(dry_run);
        // First, so the strict read below accepts a config 3.x left open.
        #[cfg(windows)]
        let due = super::private_config::make_private(&path, mode, quiet);
        #[cfg(not(windows))]
        let due: Result<bool, String> = Ok(false);
        match due.and_then(|due| Ok((due, rewrite_url_aliases_in(&path, mode)?))) {
            Ok((due, rewrite)) => {
                if !quiet {
                    for line in url_report(&path, &rewrite, mode) {
                        println!("{line}");
                    }
                }
                blocking = rewrite.blocking();
                pending = due || (dry_run && rewrite.saves);
            }
            Err(e) => {
                return fail(
                    CliExit::LocalFailure,
                    &e,
                    &format!(
                        "Check that {} exists and that you can write to it.",
                        path.display()
                    ),
                );
            }
        }
    }
    // The stamp and data migrations run either way, so a rerun after the hand
    // fix has nothing left to do; the exit status still says the config will
    // not load (MIK-8044).
    let code = super::run_upgrade_command(dry_run, quiet, data_dir);
    if blocking == 0 {
        // Read-only, so a dry run checks too; the config is found as startup
        // finds it, after the rewrite above. A dry run whose config does not
        // load as it stands, with a rewrite pending, leaves the grants to the
        // run that applies the rewrite.
        use super::grant_rows::{GrantsCheck, check_grant_rows};
        return match check_grant_rows(config) {
            GrantsCheck::Passed => code,
            GrantsCheck::Refused(refusal) => fail(
                CliExit::LocalFailure,
                &refusal,
                "Fix the identity grants file this names, then run 'mcp-gateway upgrade' again.",
            ),
            GrantsCheck::ConfigDoesNotLoad(_) if pending => {
                if !quiet {
                    println!("Identity grants are checked once the rewrite above is applied.");
                }
                code
            }
            GrantsCheck::ConfigDoesNotLoad(why) => {
                // Named as startup would find it; with no file found, plain doctor looks the same way.
                let check = super::super::doctor::resolve_config_path(config).map_or_else(
                    || "mcp-gateway doctor".to_owned(),
                    |path| check_config_command(&path),
                );
                fail(
                    CliExit::LocalFailure,
                    &why,
                    &format!("Run '{check}' to see why the config does not load."),
                )
            }
        };
    }
    let message = format!(
        "{blocking} key(s) could not be removed and the config will not load until \
         they are."
    );
    let remedy = if quiet {
        "Run `mcp-gateway upgrade` without --quiet to see them."
    } else {
        "Remove the keys listed above by hand, then run 'mcp-gateway upgrade' again."
    };
    fail(CliExit::LocalFailure, &message, remedy)
}

/// What a rewrite did, one line per fact, naming line numbers and backend
/// names only: a URL can carry a credential, so none is printed.
pub(super) fn url_report(path: &Path, rewrite: &UrlRewrite, mode: RewriteMode) -> Vec<String> {
    let at = path.display();
    let mut out = Vec::new();
    for removal in &rewrite.removed {
        let key = &removal.key;
        match removal.outcome {
            Retired::Removed { line, block } => {
                let verb = match mode {
                    RewriteMode::Apply => "removed",
                    RewriteMode::DryRun => "upgrade would remove",
                };
                // The section is the key's parent: `meta_mcp` for `meta_mcp.cache_tools`.
                let section = key.rsplit_once('.').map_or("", |(parent, _)| {
                    parent.rsplit_once('.').map_or(parent, |(_, name)| name)
                });
                let block = block
                    .map(|h| format!(" and the `{section}:` (line {h}) it was alone under"))
                    .unwrap_or_default();
                // A refused key never did anything; a retired setting did, and
                // its load warning (gone with the line) named the hatch, so
                // the report points to the UPGRADING entry that keeps it.
                // `meta_mcp.cache_tools` warns too, but was never read.
                let why = match removal.on_load {
                    OnLoad::Refuses => "it never had an effect.",
                    OnLoad::Warns if key == "meta_mcp.cache_tools" => "it never had an effect.",
                    OnLoad::Warns if key == "failsafe.rate_limit.enabled" => {
                        "it is ignored in 4.0. What replaced it: \
                         https://github.com/MikkoParkkola/mcp-gateway/blob/main/docs/\
                         UPGRADING-4.0.md (\"Rate limiting applies only where a limit is set\")."
                    }
                    OnLoad::Warns => {
                        "it is ignored in 4.0. What replaced it, and the hatch that \
                         remains: https://github.com/MikkoParkkola/mcp-gateway/blob/main/docs/\
                         UPGRADING-4.0.md (\"Seven settings are now the gateway's own choice\")."
                    }
                };
                out.push(format!("{at}: {verb} `{key}` (line {line}){block}; {why}"));
            }
            Retired::Left if removal.blocks_load() => out.push(format!(
                "{at}: kept `{key}`: upgrade removes it only from block-style YAML it can edit \
                 without touching anything else. It never had an effect; the config will not \
                 load until it is deleted by hand."
            )),
            Retired::Left if key == "auth.client_circuit_breaker.enabled" => out.push(format!(
                "{at}: kept `{key}`: it is ignored in 4.0, and the section it sits in is \
                 the switch that turns the client breaker on. To keep the breaker on, delete \
                 only `enabled`; if that leaves the section empty, write \
                 `client_circuit_breaker: {{}}`. To turn it off, delete the section."
            )),
            Retired::Left => out.push(format!(
                "{at}: kept `{key}`: upgrade removes it only as its own line under a \
                 block-style section. It is ignored in 4.0; delete it by hand."
            )),
            Retired::Absent => {}
        }
    }
    out.extend(
        rewrite
            .api_keys
            .iter()
            .map(|key| api_key_line(&at, key, mode)),
    );
    if rewrite.changed.is_empty() {
        if rewrite.skipped.is_empty()
            && rewrite.kept.is_empty()
            && rewrite.removed.is_empty()
            && rewrite.api_keys.is_empty()
        {
            out.push(format!(
                "{at}: no `http_url` or `ws_url` to rewrite; its text is unchanged."
            ));
        }
    } else {
        let lines: Vec<String> = rewrite
            .changed
            .iter()
            .map(|n| format!("line {n}"))
            .collect();
        let verb = match mode {
            RewriteMode::Apply => "rewrote",
            RewriteMode::DryRun => "upgrade would rewrite",
        };
        out.push(format!(
            "{at}: {verb} `http_url`/`ws_url` as `url` on {}.",
            lines.join(", ")
        ));
    }
    if !rewrite.skipped.is_empty() {
        out.push(format!(
            "{at}: not rewritten, change these to `url` by hand (written in flow style, \
             holding both `http_url` and `ws_url`, or beside text the rewrite could not edit \
             safely): backends {}.",
            rewrite.skipped.join(", ")
        ));
    }
    if !rewrite.kept.is_empty() {
        out.push(format!(
            "{at}: kept `http_url`/`ws_url` for backends {}: their value is not an \
             http(s):// address under `http_url` or a ws(s):// address under `ws_url`, \
             so `url` would change what they do.",
            rewrite.kept.join(", ")
        ));
    }
    out
}

/// The report line for one plaintext API key. It names the entry and line,
/// never the key or its digest.
fn api_key_line(at: &std::path::Display<'_>, key: &KeyRewrite, mode: RewriteMode) -> String {
    match key {
        KeyRewrite::Hashed { name, line } => format!(
            "{at}: {} the plaintext key of auth.api_keys `{name}` (line {line}) as its \
                 key_sha256 digest; the same key still authenticates.",
            match mode {
                RewriteMode::Apply => "replaced",
                RewriteMode::DryRun => "upgrade would replace",
            }
        ),
        KeyRewrite::Dropped { name, line } => format!(
            "{at}: {} the plaintext key of auth.api_keys `{name}` (line {line}); its \
                 key_sha256 already matches.",
            match mode {
                RewriteMode::Apply => "removed",
                RewriteMode::DryRun => "upgrade would remove",
            }
        ),
        KeyRewrite::Left { name, why } => format!(
            "{at}: kept the plaintext key of auth.api_keys `{name}`: {}. Run \
                 `mcp-gateway hash-key`, set key_sha256 and delete key; the config will not \
                 load until then.",
            match why {
                KeyLeft::Reference => "it names a secret held elsewhere, which upgrade never reads",
                KeyLeft::Conflict => "key_sha256 is set too and is not this key's digest",
                KeyLeft::Unprovable => "upgrade could not change that line alone",
            }
        ),
    }
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "upgrade_url_keys_tests.rs"]
mod tests;
