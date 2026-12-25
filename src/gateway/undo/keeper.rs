// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The running gateway's undo state: the journal, the operator's rules, and
//! the acknowledgements handed out before a write that is final.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use gateway_undo::{Journal, Limits, Mark, Promise, UndoBlock};
use parking_lot::Mutex;
use serde_json::Value;

use crate::config::{UndoAcknowledge, UndoConfig};

/// How long an acknowledgement code holds.
const CODE_HOLDS: Duration = Duration::from_secs(10 * 60);

/// The most codes held at once; the oldest goes first.
const MAX_CODES: usize = 1_000;

/// What one gateway run keeps for undo.
pub(crate) struct UndoKeeper {
    pub(crate) journal: Journal,
    pub(super) read_within: Duration,
    acknowledge: UndoAcknowledge,
    rules: BTreeMap<String, UndoBlock>,
    /// The last undo's report, with who asked for it.
    last: Mutex<Option<(String, Value)>>,
    /// Codes by the call they stand for.
    codes: Mutex<HashMap<String, (String, Instant)>>,
}

impl UndoKeeper {
    /// The keeper `config` asks for, or `None` while undo is off.
    pub(crate) fn of(config: &UndoConfig) -> Option<Self> {
        config.enabled.then(|| Self {
            journal: Journal::new(
                Limits {
                    keep_for: config.keep_for,
                    max_records: config.max_records,
                    settle: config.settle,
                    ..Limits::default()
                },
                short_id(),
            ),
            read_within: config.read_within,
            acknowledge: config.acknowledge,
            rules: config.rules.clone(),
            last: Mutex::default(),
            codes: Mutex::default(),
        })
    }

    /// Keep `report` as the last undo's, asked for by `asker`.
    pub(crate) fn set_last(&self, asker: &str, report: Value) {
        *self.last.lock() = Some((asker.to_owned(), report));
    }

    /// The last undo's report, if `asker` asked for it.
    pub(crate) fn last(&self, asker: &str) -> Option<Value> {
        self.last
            .lock()
            .as_ref()
            .filter(|(who, _)| who == asker)
            .map(|(_, report)| report.clone())
    }

    /// How long a write is kept.
    pub(crate) fn keep_for(&self) -> Duration {
        self.journal.limits().keep_for
    }

    /// The operator's rules for a tool.
    pub(super) fn rules(&self, server: &str, tool: &str) -> Option<&UndoBlock> {
        self.rules.get(&format!("{server}:{tool}"))
    }

    /// Whether `mark` needs the caller's word before the call is sent.
    /// `known_write`: a rule or the tool's own declaration says it writes.
    pub(super) fn asks(&self, mark: &Mark, known_write: bool) -> bool {
        match self.acknowledge {
            UndoAcknowledge::Never => false,
            UndoAcknowledge::Irreversible => known_write && mark.promise == Promise::No,
            UndoAcknowledge::NotFullyUndoable => {
                !matches!(mark.promise, Promise::Yes | Promise::NothingToUndo)
            }
        }
    }

    /// Whether `code` was handed out for the call `key`. It is used up.
    pub(super) fn agreed(&self, key: &str, code: &str) -> bool {
        let mut codes = self.codes.lock();
        let good = codes
            .get(key)
            .is_some_and(|(held, at)| held == code && at.elapsed() < CODE_HOLDS);
        if good {
            codes.remove(key);
        }
        good
    }

    /// A code for the call `key`: the one already handed out, if it holds.
    pub(super) fn code_for(&self, key: String) -> String {
        let mut codes = self.codes.lock();
        codes.retain(|_, (_, at)| at.elapsed() < CODE_HOLDS);
        if let Some((held, _)) = codes.get(&key) {
            return held.clone();
        }
        if codes.len() >= MAX_CODES
            && let Some(oldest) = codes
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(key, _)| key.clone())
        {
            codes.remove(&oldest);
        }
        let code = short_id();
        codes.insert(key, (code.clone(), Instant::now()));
        code
    }
}

/// Eight characters of a fresh random id.
fn short_id() -> String {
    let id = crate::ids::new_v4().simple().to_string();
    id[..8].to_owned()
}

/// The name a session goes by here: holding a session's id lets its holder use
/// the session, so the id itself is neither kept nor shown.
pub(crate) fn session_name(id: &str) -> String {
    let digest = crate::hashing::sha256_hex(id.as_bytes());
    format!("s-{}", &digest[..12])
}

/// Whose writes these are: the credential, and the signed-in person behind
/// it when there is one. Compared only, never shown.
pub(crate) fn owner_key(
    principal: Option<&str>,
    identity: Option<&crate::key_server::oidc::VerifiedIdentity>,
) -> String {
    let principal = principal.unwrap_or_default();
    match identity {
        Some(person) => format!("{principal}\n{}\n{}", person.issuer(), person.subject()),
        None => principal.to_owned(),
    }
}
