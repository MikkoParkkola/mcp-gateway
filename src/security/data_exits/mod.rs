// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Data exits: private data does not leave because outside text asked for it.
//!
//! The rule itself is pure and lives in [`core`]; this file gives it a clock,
//! a lock, the file its marks survive a restart in, and the counters. The one
//! place that asks it is the dispatch chokepoint, which every send passes.
//! See `docs/DATA_EXITS.md`.

pub mod core;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use parking_lot::Mutex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

pub use self::core::DataExitsConfig;
use self::core::{Approved, Ask, Call, Destination, Ledger, Marks, Mode, Reason, Saved};
use self::core::{ToolLabels, Verdict, Who};

/// Only the end of the user-named file is read.
const NAMED_FILE_BYTES: usize = 64 * 1024;

/// The control at work. Built only when it is in record or enforce mode.
pub struct DataExits {
    config: DataExitsConfig,
    ledger: Mutex<Ledger>,
    state_file: PathBuf,
    named: Option<UserNamed>,
}

/// The destinations a client's hook read out of its user's own prompts.
struct UserNamed {
    path: PathBuf,
    read: Mutex<(Stamp, Vec<Approved>)>,
}

/// The file's time and size when its entries were read.
type Stamp = Option<(SystemTime, u64)>;

impl DataExits {
    /// The control `config` asks for; `None` when it is off.
    #[must_use]
    pub fn start(config: &DataExitsConfig, data_dir: &Path) -> Option<Self> {
        if config.mode == Mode::Off {
            return None;
        }
        let state_file = if config.state_file.is_empty() {
            data_dir.join("data-exits.json")
        } else {
            crate::home_dir::expand_or_cwd(&config.state_file)
        };
        let saved = load(&state_file);
        let known = saved.as_ref().map_or(0, |s| s.callers.len());
        info!(
            mode = ?config.mode,
            callers = known,
            "Data exits: tracking what each caller has been shown"
        );
        Some(Self {
            ledger: Mutex::new(Ledger::new(ToolLabels::new(config), config.link, saved)),
            state_file,
            named: (!config.user_named_file.is_empty()).then(|| UserNamed {
                path: crate::home_dir::expand_or_cwd(&config.user_named_file),
                read: Mutex::default(),
            }),
            config: config.clone(),
        })
    }

    /// Whether a call that needs a yes is held up rather than counted.
    #[must_use]
    pub fn enforces(&self) -> bool {
        self.config.mode == Mode::Enforce
    }

    /// Whether the caller's user is asked, rather than the call refused.
    #[must_use]
    pub const fn asks(&self) -> bool {
        self.config.ask
    }

    /// Whether the operator wrote a label for a tool of `server`.
    #[must_use]
    pub fn vouches_for(&self, server: &str) -> bool {
        self.ledger.lock().labels().vouches_for(server)
    }

    /// Decide one send. `Err` is the verdict of a send that must not go.
    ///
    /// # Errors
    /// What the call needs a yes for.
    pub fn admit(&self, who: &Who, call: &Call<'_>) -> Result<(), Ask> {
        let (verdict, unwritten) = self.judge(who, call);
        self.log_unwritten(unwritten);
        let (decision, reason) = match &verdict {
            Verdict::Pass => ("pass", "none"),
            Verdict::Ask(ask) if self.enforces() => ("held", ask.reason.as_str()),
            Verdict::Ask(ask) => ("would_hold", ask.reason.as_str()),
        };
        telemetry_metrics::counter!(
            "data_exits_total", "decision" => decision, "reason" => reason
        )
        .increment(1);
        let Verdict::Ask(ask) = verdict else {
            return Ok(());
        };
        // Never the destination: it can be personal data.
        warn!(
            server = call.server,
            tool = call.tool,
            decision,
            reason,
            "Data exits: private data could leave to a destination nobody vouched for"
        );
        if self.enforces() { Err(ask) } else { Ok(()) }
    }

    /// The ledger's verdict, and why its marks could not be written. Nothing
    /// is logged here: the ledger is locked.
    fn judge(&self, who: &Who, call: &Call<'_>) -> (Verdict, Option<std::io::Error>) {
        let named = self.user_named();
        let good = |to: &Destination| named.iter().any(|entry| entry.covers(to));
        let mut ledger = self.ledger.lock();
        let verdict = ledger.admit(who, call, now(), &good, !self.enforces());
        let unwritten = self.keep(&mut ledger);
        (verdict, unwritten)
    }

    /// Which of `calls`, made in this order, need a yes. A plan made before
    /// any outside text was read vouches for its own destinations.
    #[must_use]
    pub fn plan(&self, who: &Who, calls: &[Call<'_>]) -> Vec<(usize, Ask)> {
        let named = self.user_named();
        let good = |to: &Destination| named.iter().any(|entry| entry.covers(to));
        let mut ledger = self.ledger.lock();
        if calls.len() > 1 {
            ledger.planned(who, calls);
        }
        ledger.peek(who, calls, now(), &good)
    }

    /// `who` is handed a result of `call`.
    pub fn shown(&self, who: &Who, call: &Call<'_>, result: Option<&Value>) {
        let mut ledger = self.ledger.lock();
        ledger.shown(who, call, result);
        let unwritten = self.keep(&mut ledger);
        drop(ledger);
        self.log_unwritten(unwritten);
    }

    /// The caller's user said yes to exactly `call`.
    pub fn say_yes(&self, who: &Who, call: &Call<'_>) {
        let now = now();
        let ends = now.saturating_add(self.config.yes_lasts_minutes.saturating_mul(60));
        let remember = self.config.remember_destinations;
        self.ledger.lock().say_yes(who, call, now, ends, remember);
    }

    /// The marks `who` acts under.
    #[must_use]
    pub fn marks(&self, who: &Who) -> Marks {
        self.ledger.lock().marks(who)
    }

    /// Write the marks down when they changed: at most twice for one caller.
    /// Under the ledger's lock, so an older copy never lands on a newer one;
    /// a failure is handed back, to be logged once the lock is released.
    fn keep(&self, ledger: &mut Ledger) -> Option<std::io::Error> {
        let saved = ledger.unsaved()?;
        let written = serde_json::to_vec(&saved)
            .map_err(std::io::Error::other)
            .and_then(|bytes| {
                crate::config_persistence::write_atomic(
                    &self.state_file,
                    &bytes,
                    crate::config_persistence::FileMode::Private,
                    crate::config_persistence::Symlink::Replace,
                )
            });
        match written {
            Ok(()) => {
                ledger.kept();
                None
            }
            // Tried again at the next call; the marks hold until a restart.
            Err(error) => Some(error),
        }
    }

    fn log_unwritten(&self, error: Option<std::io::Error>) {
        if let Some(error) = error {
            warn!(
                %error,
                path = %self.state_file.display(),
                "Data exits: the marks could not be written, so a restart would forget them"
            );
        }
    }

    /// The user-named destinations, read again when the file changed. An
    /// unreadable file names nothing.
    fn user_named(&self) -> Vec<Approved> {
        let Some(named) = &self.named else {
            return Vec::new();
        };
        let stamp = std::fs::metadata(&named.path)
            .ok()
            .and_then(|meta| Some((meta.modified().ok()?, meta.len())));
        let mut read = named.read.lock();
        if stamp.is_none() || read.0 != stamp {
            let text = stamp
                .and_then(|_| std::fs::read(&named.path).ok())
                .unwrap_or_default();
            *read = (stamp, named_entries(&text));
        }
        read.1.clone()
    }
}

/// The entries of a user-named file: one exact destination on each line,
/// spelled as in `approved`. A wildcard or a tool is not something a prompt
/// can name, so those lines are skipped.
fn named_entries(bytes: &[u8]) -> Vec<Approved> {
    let tail = &bytes[bytes.len().saturating_sub(NAMED_FILE_BYTES)..];
    let cut = tail.len() < bytes.len();
    String::from_utf8_lossy(tail)
        .lines()
        .skip(usize::from(cut))
        .filter_map(|line| Approved::read(line.trim()).ok())
        .filter(|entry| {
            !matches!(
                entry,
                Approved::EmailDomain(_)
                    | Approved::Tool { .. }
                    | Approved::Name { name: None, .. }
            )
        })
        .collect()
}

/// The saved marks. A file that was never written is a fresh start; one that
/// cannot be read is a lost history, and then everybody is assumed to have
/// been shown everything.
fn load(path: &Path) -> Option<Saved> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some(Saved::default());
        }
        Err(error) => {
            warn!(%error, path = %path.display(), "Data exits: marks unreadable, assuming the worst");
            return None;
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(saved) => Some(saved),
        Err(error) => {
            warn!(%error, path = %path.display(), "Data exits: marks unreadable, assuming the worst");
            None
        }
    }
}

/// Seconds since 1970. A clock that cannot say ends every yes.
fn now() -> u64 {
    crate::clock::unix_secs().unwrap_or(u64::MAX)
}

/// The caller, by every name its credential proved. Only hashes are kept, in
/// memory as on disk.
#[must_use]
pub fn who(names: &[String], session: Option<&str>) -> Who {
    let mut names: Vec<String> = names
        .iter()
        .map(|name| {
            let hash = Sha256::new_with_prefix("mcp-gateway data exits\n")
                .chain_update(name)
                .finalize();
            hex::encode(&hash[..16])
        })
        .collect();
    names.sort();
    names.dedup();
    Who {
        names,
        session: session.map(str::to_owned),
    }
}

/// What a user is asked, or told when nobody can be asked.
#[must_use]
pub fn wording(call: (&str, &str), ask: &Ask) -> String {
    let (server, tool) = call;
    let to = ask
        .to
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let what = match ask.reason {
        Reason::NewDestination => format!("would send data to {to}"),
        Reason::OpenAudience => format!("would publish data to {to}"),
        Reason::UnlistedArgument => {
            format!("carries something its label does not cover ({to})")
        }
        Reason::UnlabelledTool => "has no label, so nobody knows where it sends".to_owned(),
    };
    format!(
        "'{server}:{tool}' {what}. Text from outside was read before this, and such text can ask \
         for things nobody here wants. Nobody has vouched for this"
    )
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "data_exits_tests.rs"]
mod tests;
