// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway migrate`: moves a company from another MCP gateway to this one (ADR-035).
//!
//! The work is done by the crate `gateway-migrate`, which reads no file and writes none. This command gives it the
//! old gateway's files, shows its plan, asks, and writes `gateway.yaml` through the config writer every command uses.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gateway_migrate::model::{OldGateway, Product};
use gateway_migrate::plan::{Given, Plan, plan};
use gateway_migrate::read::{File, Source, read};
use gateway_migrate::values::Secret;
use gateway_migrate::{report, yaml_edit};
use serde_json::Value;

use super::confirm::{Consent, confirm};
use super::{CliExit, dry_run, fail};
use crate::cli::migrate::MigrateArgs;
use crate::cli::output::OutputFormat;
use crate::cli::stdout::println;
use crate::cli_support::shown;
use crate::config::{Config, EnvOverlay};

mod compare;
#[cfg(test)]
mod matcher_tests;
mod undo;

/// More than this is not a gateway's configuration.
const MOST_FILES: usize = 5_000;
const MOST_BYTES: u64 = 256 * 1024 * 1024;

/// Run `migrate`.
pub async fn run_migrate_command(args: MigrateArgs, config: &Path) -> ExitCode {
    if args.undo {
        return undo::run(config, args.yes);
    }
    let moving = match Moving::read(&args, config) {
        Ok(moving) => moving,
        Err(e) => {
            return fail(CliExit::LocalFailure, &e, "Nothing was changed.");
        }
    };
    if let Some(old_url) = &args.compare {
        return compare::run(&args, old_url, &moving).await;
    }
    moving.run(&args, config)
}

/// A move, worked out and not yet written.
struct Moving {
    old: OldGateway,
    plan: Plan,
    /// The finished file; `None` when nothing changes.
    text: Option<String>,
    /// The text it was worked out from.
    before: Option<String>,
}

fn parse(text: &str) -> Result<Value, String> {
    crate::yaml::from_str(text).map_err(|e| e.to_string())
}

fn config_text(path: &Path) -> Result<Option<String>, String> {
    // Read as every writer reads it, and nothing written.
    let mut text = None;
    if path.exists() {
        crate::config_persistence::edit_config_text(path, |now| {
            text = now.map(str::to_owned);
            Ok(None)
        })?;
    }
    Ok(text)
}

impl Moving {
    fn read(args: &MigrateArgs, config: &Path) -> Result<Self, String> {
        let product = args
            .from
            .as_deref()
            .and_then(Product::from_id)
            .ok_or("name the gateway to move from")?;
        let files = files(&args.paths)?;
        let before = config_text(config)?;
        // The variables this gateway will have: the process's, those of the
        // env files its config names, and those of the file given here.
        let here = match &before {
            Some(text) => Config::from_file_text(text)
                .map_err(|e| format!("{}: {e}", config.display()))?
                .env_overlay(),
            None => EnvOverlay::none(),
        };
        let mut env_files = Vec::new();
        let mut given = EnvOverlay::none();
        if let Some(file) = &args.env_file {
            let file = std::path::absolute(file).map_err(|e| format!("{}: {e}", file.display()))?;
            given = EnvOverlay::from_paths_checked(std::slice::from_ref(&file))
                .map_err(|e| format!("{e}"))?;
            env_files.push(file.display().to_string());
        }
        let env = |name: &str| {
            given
                .assigns(name)
                .then(|| given.resolve(name))
                .flatten()
                .or_else(|| here.resolve(name))
                .map(Secret::new)
        };
        let now = crate::clock::utc_now()
            .map_err(|_| "this computer's clock is before 1970".to_owned())?
            .to_rfc3339();
        let old = read(
            product,
            &Source {
                files: &files,
                parse: &parse,
                env: &env,
                now: &now,
            },
        )?;
        let existing = before.as_deref().map_or(Ok(Value::Null), parse)?;
        let plan = plan(
            &old,
            &existing,
            &Given {
                env: &env,
                provider: args.issuer.clone().zip(args.audience.clone()),
                existing_reach_all: args.existing_keys_too,
                env_files,
            },
        );
        let text = if plan.is_empty() {
            None
        } else {
            let original = before.as_deref().unwrap_or_default();
            Some(yaml_edit::edit(original, &plan.delta, &parse)?)
        };
        Ok(Self {
            old,
            plan,
            text,
            before,
        })
    }

    fn run(&self, args: &MigrateArgs, config: &Path) -> ExitCode {
        match args.format {
            OutputFormat::Table | OutputFormat::Plain => {
                print_text(&report::text(&self.old, &self.plan));
            }
            OutputFormat::Json => print_json(&report::json(&self.old, &self.plan)),
        }
        let say = args.format != OutputFormat::Json;
        if !self.plan.gained.is_empty() {
            let wide = self
                .plan
                .gained
                .iter()
                .any(|g| g.contains("already on this gateway"));
            return fail(
                CliExit::LocalFailure,
                "this move would give someone access they did not have, so it is refused. Nothing was changed.",
                if wide {
                    "Narrow the keys named above, or accept it with --existing-keys-too."
                } else {
                    "Please report this: a plan should never do that."
                },
            );
        }
        let target = shown(&config.display().to_string()).to_string();
        let Some(text) = &self.text else {
            if say {
                if args.dry_run {
                    dry_run::unchanged(&mut std::io::stdout(), &target);
                } else {
                    println!("{target} already holds all of this. Nothing was changed.");
                }
            }
            return ExitCode::SUCCESS;
        };
        // The gateway's own loader has the last word before anything is
        // written.
        if let Err(e) = Config::load_evaluated_text(config, text) {
            return fail(
                CliExit::LocalFailure,
                &format!("the gateway would not start with the finished file: {e}"),
                "Nothing was changed.",
            );
        }
        if args.dry_run {
            if say {
                let verb = if self.before.is_some() {
                    "change"
                } else {
                    "create"
                };
                let what = format!("{verb} {target}");
                dry_run::header(&mut std::io::stdout(), &what);
                print_text(&self.changes());
                dry_run::footer(&mut std::io::stdout(), &what);
            }
            return ExitCode::SUCCESS;
        }
        let question = format!("Write this to {target}?");
        if let Some(stop) = confirm(&question, Consent::from_flag(args.yes)) {
            return stop;
        }
        match self.write(config, text) {
            Ok(()) => {
                if say {
                    println!(
                        "Wrote {target}. The old gateway was only read, and still runs as before.\nTo take this back: mcp-gateway migrate --undo --config {target}"
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(CliExit::LocalFailure, &e, "Nothing was changed."),
        }
    }

    fn write(&self, config: &Path, text: &str) -> Result<(), String> {
        crate::config_persistence::edit_config_text(config, |now| {
            if now != self.before.as_deref() {
                return Err(format!(
                    "{} changed while the move was being worked out; run it again",
                    config.display()
                ));
            }
            // The way back stands on disk before the first byte changes.
            undo::Record::new(self.old.product, self.before.as_deref(), text).save(config)?;
            Ok(Some(text.to_owned()))
        })
        .map(|_| ())
    }

    /// What is added, by section, without values.
    fn changes(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        for (section, part) in self.plan.delta.as_object().into_iter().flatten() {
            match part.as_object() {
                Some(part) => {
                    for (key, value) in part {
                        let size = value
                            .as_array()
                            .map(|l| format!(" ({} entries)", l.len()))
                            .unwrap_or_default();
                        let _ = writeln!(out, "  add {section}.{key}{size}");
                    }
                }
                None => {
                    let _ = writeln!(out, "  add {section}");
                }
            }
        }
        out
    }
}

/// Names come from the old gateway's files, so each line is escaped as every
/// name this command line prints.
fn print_text(text: &str) {
    let mut out = std::io::stdout().lock();
    for line in text.lines() {
        let _ = writeln!(out, "{}", shown(line));
    }
}

fn print_json(value: &Value) {
    let _ = writeln!(std::io::stdout().lock(), "{value:#}");
}

/// The files at `paths`, folders walked; read once and never opened to write.
fn files(paths: &[PathBuf]) -> Result<Vec<File>, String> {
    let mut found = Vec::new();
    for path in paths {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_dir() {
            walk(path, path, &mut found)?;
        } else {
            let name = path.file_name().map_or_else(
                || path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            found.push((name, path.clone()));
        }
    }
    found.sort();
    if found.len() > MOST_FILES {
        return Err(format!(
            "there are {} files; name the ones that are the gateway's",
            found.len()
        ));
    }
    let mut left = MOST_BYTES;
    let mut out = Vec::new();
    for (name, path) in found {
        let size = std::fs::metadata(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        left = left.checked_sub(size).ok_or_else(|| {
            format!(
                "{}: the files are too large together to be a gateway's configuration",
                path.display()
            )
        })?;
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = String::from_utf8(bytes).map_err(|_| {
            format!(
                "{} is not a text file; a database dump must be in the plain format",
                path.display()
            )
        })?;
        out.push(File { name, text });
    }
    Ok(out)
}

fn walk(top: &Path, dir: &Path, found: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    let list = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in list {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if found.len() > MOST_FILES {
            return Err(format!(
                "{} holds too many files; name the ones that are the gateway's",
                top.display()
            ));
        }
        // A link inside the folder may lead anywhere.
        if kind.is_dir() && !entry.file_name().to_string_lossy().starts_with('.') {
            walk(top, &path, found)?;
        } else if kind.is_file()
            && path.extension().is_some_and(|e| {
                ["yaml", "yml", "json", "sql"]
                    .iter()
                    .any(|x| e.eq_ignore_ascii_case(x))
            })
        {
            let name = path
                .strip_prefix(top)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            found.push((name, path));
        }
    }
    Ok(())
}
