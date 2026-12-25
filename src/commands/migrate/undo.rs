// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The way back: the config's bytes from before each move, kept beside it.
//!
//! The records stand in one private file, `<config>.before-migrate.json`, newest last. A record is saved before the
//! config changes, so a crash between the two leaves a record of a move that never happened; it is recognised by its
//! digests and dropped.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gateway_migrate::model::Product;
use serde::{Deserialize, Serialize};

use crate::cli::stdout::println;
use crate::cli_support::shown;
use crate::commands::confirm::{Consent, confirm};
use crate::commands::{CliExit, fail};
use crate::config::{UnreadConfig, read_recovery_text};
use crate::config_persistence::{FileMode, Symlink};

/// One move.
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Record {
    /// The gateway it came from.
    from: String,
    /// Seconds since 1970.
    at: u64,
    /// The config before; `None` when there was none.
    before: Option<String>,
    /// Digest of the config after.
    after_sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Records {
    schema_version: u32,
    moves: Vec<Record>,
}

fn digest(text: &str) -> String {
    crate::hashing::sha256_hex(text.as_bytes())
}

fn path_of(config: &Path) -> PathBuf {
    let mut name = config.file_name().unwrap_or_default().to_os_string();
    name.push(".before-migrate.json");
    config.with_file_name(name)
}

fn load(config: &Path) -> Result<Vec<Record>, String> {
    let path = path_of(config);
    // It holds earlier configs, secrets included, and going back writes one of
    // them as gateway.yaml: the rule of a recovery file.
    let text = match read_recovery_text(&path) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(Vec::new()),
        Err(
            UnreadConfig::Refused(why)
            | UnreadConfig::Failed(why)
            | UnreadConfig::NotTheConfig(why),
        ) => return Err(why),
    };
    let records: Records = serde_json::from_str(text.expose_str()).map_err(|_| {
        format!(
            "{} is damaged; the way back cannot be read from it",
            path.display()
        )
    })?;
    if records.schema_version != 1 {
        return Err(format!("{} was written by a newer version", path.display()));
    }
    Ok(records.moves)
}

fn store(config: &Path, moves: Vec<Record>) -> Result<(), String> {
    let path = path_of(config);
    let done = if moves.is_empty() {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    } else {
        let records = Records {
            schema_version: 1,
            moves,
        };
        serde_json::to_vec(&records)
            .map_err(std::io::Error::other)
            .and_then(|bytes| {
                crate::config_persistence::write_atomic(
                    &path,
                    &bytes,
                    FileMode::Private,
                    Symlink::Replace,
                )
            })
    };
    done.map_err(|e| format!("{}: {e}", path.display()))
}

impl Record {
    pub(super) fn new(from: Product, before: Option<&str>, after: &str) -> Self {
        Self {
            from: from.id().to_owned(),
            at: crate::clock::unix_secs().unwrap_or_default(),
            before: before.map(str::to_owned),
            after_sha256: digest(after),
        }
    }

    /// Keep it as the newest. Earlier ones that never happened are dropped.
    pub(super) fn save(self, config: &Path) -> Result<(), String> {
        let mut moves = load(config)?;
        while moves
            .last()
            .is_some_and(|m| m.never_happened(self.before.as_deref()))
        {
            moves.pop();
        }
        moves.push(self);
        store(config, moves)
    }

    /// The config still is what it was before this move.
    fn never_happened(&self, now: Option<&str>) -> bool {
        self.before.as_deref() == now && now.is_none_or(|n| digest(n) != self.after_sha256)
    }
}

/// What `--undo` finds.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    /// The file changed since; it is left alone.
    Edited,
    Ready,
}

fn look(moves: &mut Vec<Record>, now: Option<&str>) -> Found {
    while moves.last().is_some_and(|m| m.never_happened(now)) {
        moves.pop();
    }
    match (moves.last(), now) {
        (None, _) => Found::Nothing,
        (Some(m), Some(now)) if digest(now) == m.after_sha256 => Found::Ready,
        _ => Found::Edited,
    }
}

/// Run `migrate --undo`.
pub(super) fn run(config: &Path, yes: bool) -> ExitCode {
    let target = shown(&config.display().to_string()).to_string();
    let mut moves = match load(config) {
        Ok(moves) => moves,
        Err(e) => return fail(CliExit::LocalFailure, &e, "Nothing was changed."),
    };
    let now = match super::config_text(config) {
        Ok(now) => now,
        Err(e) => return fail(CliExit::LocalFailure, &e, "Nothing was changed."),
    };
    match look(&mut moves, now.as_deref()) {
        Found::Nothing => {
            println!("There is no move to take back in {target}. Nothing was changed.");
            return ExitCode::SUCCESS;
        }
        Found::Edited => {
            return fail(
                CliExit::LocalFailure,
                &format!(
                    "{target} was changed after the move, and going back would lose that change. Nothing was changed."
                ),
                &format!(
                    "The file as it was before stands under \"before\" in {}; take what you need from it by hand.",
                    path_of(config).display()
                ),
            );
        }
        Found::Ready => {}
    }
    let Some(last) = moves.pop() else {
        return ExitCode::SUCCESS;
    };
    let question = format!("Take back the move from {}?", last.from);
    if let Some(stop) = confirm(&question, Consent::from_flag(yes)) {
        return stop;
    }
    match go_back(config, &last).and_then(|()| store(config, moves)) {
        Ok(()) => {
            println!("{target} is as it was before the move, byte for byte.");
            ExitCode::SUCCESS
        }
        Err(e) => fail(CliExit::LocalFailure, &e, "Run the same command again."),
    }
}

fn go_back(config: &Path, last: &Record) -> Result<(), String> {
    let unchanged = |now: Option<&str>| {
        if now.is_some_and(|n| digest(n) == last.after_sha256) {
            Ok(())
        } else {
            Err(format!("{} changed just now", config.display()))
        }
    };
    match &last.before {
        Some(before) => crate::config_persistence::edit_config_text(config, |now| {
            unchanged(now)?;
            Ok(Some(before.clone()))
        })
        .map(|_| ()),
        None => {
            // Checked under the lock; the file is this command's own.
            crate::config_persistence::edit_config_text(config, |now| {
                unchanged(now)?;
                std::fs::remove_file(config).map_err(|e| e.to_string())?;
                Ok(None)
            })
            .map(|_| ())
        }
    }
}

#[cfg(test)]
#[path = "undo_tests.rs"]
mod tests;
