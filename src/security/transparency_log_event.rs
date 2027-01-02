// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Appending a caller's event record: which fields it may carry, how its
//! caller key is written, and the hand-over to the chain.

use std::io;

use super::{AuditEnvelope, TransparencyLogger, identity, rotation, settle};

impl TransparencyLogger {
    /// Append an arbitrary governance/audit entry into the same tamper-evident
    /// hash chain. Callers supply their own domain fields (e.g. `actor_id`,
    /// `action`, `target_id`); the chain fields (`counter`, `prev_entry_hash`,
    /// `entry_hash`, and `sig`/`key_id` when signing is active) are added here.
    ///
    /// The reserved chain-field keys are rejected so a caller cannot forge them.
    /// Returns the entry's `entry_hash` so the caller can use it as a dedupe key.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if a reserved key is supplied, or if serialisation or
    /// the file write fails.
    pub fn append_event(
        &self,
        fields: serde_json::Map<String, serde_json::Value>,
        envelope: &AuditEnvelope,
    ) -> io::Result<String> {
        Self::reject_reserved_keys(&fields)?;
        self.append_core(fields, envelope, false)
            .map(|(_, hash)| hash)
    }

    /// Like [`Self::append_event`], but re-syncs chain state (`counter`,
    /// `last_entry_hash`) from the on-disk tail before appending. This is the
    /// cross-process-safe path: when an external OS lock serialises separate
    /// processes (e.g. a CLI and the server) writing the same log, each opened
    /// its own logger and cached a stale counter. Re-syncing under the lock
    /// picks up entries the other process appended, so the chain never forks.
    ///
    /// The underlying file is opened in append mode (`O_APPEND`), so the write
    /// still lands at the true end of file.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if a reserved key is supplied, or if the tail read,
    /// serialisation, or the file write fails.
    pub fn append_event_synced(
        &self,
        fields: serde_json::Map<String, serde_json::Value>,
        envelope: &AuditEnvelope,
    ) -> io::Result<String> {
        self.append_event_synced_row(fields, envelope)
            .map(|(_, hash)| hash)
    }

    /// Append a synced event and return its assigned counter and hash.
    pub(crate) fn append_event_synced_row(
        &self,
        fields: serde_json::Map<String, serde_json::Value>,
        envelope: &AuditEnvelope,
    ) -> io::Result<(u64, String)> {
        Self::reject_reserved_keys(&fields)?;
        self.append_core(fields, envelope, true)
    }

    /// A record's `caller_key` names the caller by a credential digest, so it
    /// is written keyed (`record_owner`); the in-process lookup keeps the raw
    /// key. With no record key installed the append fails, closed: the field
    /// is never written unkeyed and never silently dropped.
    fn keyed_caller_key(
        &self,
        mut fields: serde_json::Map<String, serde_json::Value>,
    ) -> io::Result<serde_json::Map<String, serde_json::Value>> {
        let Some(serde_json::Value::String(caller_key)) = fields.get("caller_key") else {
            return Ok(fields);
        };
        let Some(key) = self.record_key.as_deref() else {
            return Err(io::Error::other(
                "a caller_key record needs the record key, and this logger has none",
            ));
        };
        let keyed = crate::gateway::record_principal::record_owner(caller_key, key);
        fields.insert("caller_key".into(), keyed.into());
        Ok(fields)
    }

    pub(super) fn reject_reserved_keys(
        fields: &serde_json::Map<String, serde_json::Value>,
    ) -> io::Result<()> {
        // D6: only the logger writes segment records, so a caller cannot
        // forge a seal, an open or an expiry; nor the id record, which would
        // become the log's newest identity.
        if let Some(event) = fields.get("event").and_then(serde_json::Value::as_str)
            && (event.starts_with(rotation::SEGMENT_EVENT_PREFIX)
                || identity::RESERVED_EVENTS.contains(&event)
                || settle::RESERVED_EVENTS.contains(&event))
        {
            return Err(io::Error::other(format!(
                "transparency log: event '{event}' is written only by the logger"
            )));
        }
        // Settle records own the `settle.` kinds: a reader of one never sees
        // another writer's record (a non-string kind matches no reader).
        if let Some(kind) = fields.get("kind").and_then(serde_json::Value::as_str)
            && kind.starts_with(settle::KIND_PREFIX)
        {
            return Err(io::Error::other(format!(
                "transparency log: kind '{kind}' is written only by settle"
            )));
        }
        Self::reject_reserved_fields(fields)
    }

    /// The chain, envelope and segment fields: the one list settle's refusal
    /// and its caller view both read.
    pub(crate) fn reserved_field_names() -> impl Iterator<Item = &'static str> {
        const CHAIN: [&str; 5] = ["counter", "prev_entry_hash", "entry_hash", "sig", "key_id"];
        CHAIN
            .into_iter()
            .chain(AuditEnvelope::RESERVED)
            .chain(rotation::RESERVED_SEGMENT_FIELDS)
    }

    /// The chain, envelope and segment fields no caller may supply, whatever
    /// the record's event.
    pub(super) fn reject_reserved_fields(
        fields: &serde_json::Map<String, serde_json::Value>,
    ) -> io::Result<()> {
        for reserved in Self::reserved_field_names() {
            if fields.contains_key(reserved) {
                return Err(io::Error::other(format!(
                    "transparency log: reserved chain field '{reserved}' cannot be supplied by caller"
                )));
            }
        }
        Ok(())
    }

    /// Chain one entry from caller-supplied domain `fields`, returning its
    /// assigned counter and `entry_hash`. Shared by [`Self::log_invocation`],
    /// [`Self::append_event`],
    /// and [`Self::append_event_synced`] so the chain logic exists exactly once.
    ///
    /// When `resync` is set, the in-memory `counter`/`last_entry_hash` are first
    /// refreshed from the on-disk tail (for cross-process appends). In-memory
    /// state is advanced only **after** a successful write+flush, so a failed
    /// write leaves no counter gap.
    pub(super) fn append_core(
        &self,
        fields: serde_json::Map<String, serde_json::Value>,
        envelope: &AuditEnvelope,
        resync: bool,
    ) -> io::Result<(u64, String)> {
        let fields = self.keyed_caller_key(fields)?;
        let result = self.append_chained(fields, envelope, resync);
        // An oversized record is refused for that call only: it is an
        // invalid record, not a log failure, so it never degrades (D6 2.1).
        if !result.as_ref().is_err_and(rotation::is_oversized) {
            self.record_append(result.as_ref().err());
        }
        result
    }

    fn append_chained(
        &self,
        mut fields: serde_json::Map<String, serde_json::Value>,
        envelope: &AuditEnvelope,
        resync: bool,
    ) -> io::Result<(u64, String)> {
        envelope.write_into(&mut fields);
        #[cfg(test)]
        {
            self.append_attempts
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if self.injected_fault(&fields) {
                return Err(io::Error::other("injected transparency append failure"));
            }
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("transparency log mutex poisoned"))?;
        // Rotation and the disk-full path run under `Inner` (and the lease
        // held since open), so `record_append` sees only the final result.
        self.append_locked(&mut inner, fields, resync)
    }
}
