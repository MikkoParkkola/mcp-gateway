// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7116.MIN.1: one invocation record with extra attribution fields.
//!
//! The three D1 writers (meta invoke, direct route, meta pre-dispatch refusal)
//! hand their attribution here as a JSON map, so no public signature changes.

use std::io;

use serde_json::{Map, Value};

use super::{CorrelationKey, CorrelationSource, TransparencyLogger};
use crate::gateway::session_id::session_fp;
use crate::security::audit::{AuditEnvelope, AuditWho, InvocationTarget};

/// Most tenant hashes one record carries; past it the record keeps the first
/// `MAX_RECORDED_TENANTS` sorted hashes and says how many there were in
/// `tenants_total`. Bounds what attribution adds to a record (about 19 KiB),
/// so a wide tenant set cannot push a record past the append limit.
pub(crate) const MAX_RECORDED_TENANTS: usize = 1024;

/// The `route` of a settlement record ([`TransparencyLogger::log_task_settlement`]).
const TASK_RECOVERY_ROUTE: &str = "task_recovery";
/// The `route` of a gateway-run task's settlement record.
const TASK_SETTLEMENT_ROUTE: &str = "task_settlement";
/// Its `correlation_source`: the `session_id` field holds the gateway task id.
const TASK_ID_CORRELATION: &str = "task_id";

impl<'a> CorrelationKey<'a> {
    /// MIK-7215.CONTROL.3/.3a: the caller's W3C trace id, then the session
    /// id, then the id minted for this invocation. The modern HTTP route
    /// carries "no session" as `""`; an empty id is no key, or every
    /// stateless call would correlate as one (MIK-7640).
    pub(crate) fn ladder(otel: Option<&'a str>, session: Option<&'a str>, minted: &'a str) -> Self {
        match (otel, session.filter(|session| !session.is_empty())) {
            (Some(id), _) => Self {
                id,
                source: CorrelationSource::OtelTraceId,
            },
            (None, Some(id)) => Self {
                id,
                source: CorrelationSource::SessionId,
            },
            (None, None) => Self {
                id: minted,
                source: CorrelationSource::TraceId,
            },
        }
    }
}

/// What an invocation entry says about the call, beside the hashes.
struct Record<'a> {
    route: &'a str,
    correlation_source: &'a str,
    session_id: String,
    server: &'a str,
    tool: Option<&'a str>,
}

/// The invocation fields an `extra` key may not name, whether or not this
/// call's record carries them.
const INVOCATION_FIELDS: [&str; 10] = [
    "caller",
    "correlation_source",
    // Written only by the writer, from its own argument: a caller's
    // attribution can never forge or overwrite the decision.
    crate::security::decision_record::FIELD,
    "request_hash",
    "response_hash",
    "route",
    "server",
    "session_id",
    "timestamp",
    "tool",
];

impl TransparencyLogger {
    /// Append one entry covering the completed `request → response` pair.
    ///
    /// Hash-chain guarantees:
    /// - `prev_entry_hash` of this entry equals the `entry_hash` of the
    ///   previous entry (or `"genesis"` for the very first entry).
    /// - `entry_hash` is the SHA-256 of the canonical JSON of the entry
    ///   **without** `entry_hash`, `sig`, and `key_id`.
    /// - `sig` (when a non-empty `shared_secret` is configured) is
    ///   `hmac_sha256(shared_secret, raw_entry_hash_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if serialisation or the file write fails.
    pub fn log_invocation(
        &self,
        session_id: &str,
        caller: &str,
        server: &str,
        tool: &str,
        request_hash: &str,
        response_hash: &str,
    ) -> io::Result<()> {
        self.log_invocation_correlated(
            CorrelationKey {
                id: session_id,
                source: CorrelationSource::SessionId,
            },
            &AuditEnvelope::ok(AuditWho::from_actor_id(caller)),
            InvocationTarget::meta(server, tool),
            request_hash,
            Some(response_hash),
        )
    }

    /// As [`Self::log_invocation`], but records which rung of the correlation
    /// chain supplied `session_id`.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if serialisation or the file write fails.
    pub fn log_invocation_correlated(
        &self,
        key: CorrelationKey<'_>,
        envelope: &AuditEnvelope,
        target: InvocationTarget<'_>,
        request_hash: &str,
        response_hash: Option<&str>,
    ) -> io::Result<()> {
        self.log_invocation_attributed(
            key,
            envelope,
            target,
            request_hash,
            response_hash,
            serde_json::Map::new(),
            None,
        )
    }

    /// As [`Self::log_invocation_correlated`], with `extra` fields (`tenants`,
    /// `data_classes`, ...) inside the chained, signed record.
    ///
    /// # Errors
    ///
    /// As [`Self::log_invocation_correlated`], and when an `extra` key is a
    /// chain, envelope or invocation field: attribution never overwrites what
    /// the record says about the call.
    #[expect(
        clippy::too_many_arguments,
        reason = "the record's parts, each owned by a different stage of the call"
    )]
    pub(crate) fn log_invocation_attributed(
        &self,
        key: CorrelationKey<'_>,
        envelope: &AuditEnvelope,
        target: InvocationTarget<'_>,
        request_hash: &str,
        response_hash: Option<&str>,
        extra: Map<String, Value>,
        decision: Option<&crate::security::decision_record::Decision>,
    ) -> io::Result<()> {
        let fp = (key.source == CorrelationSource::SessionId).then(|| session_fp(key.id));
        let record = Record {
            route: target.route.as_str(),
            correlation_source: key.source.as_str(),
            session_id: fp.unwrap_or_else(|| key.id.into()),
            server: target.server,
            tool: target.tool,
        };
        self.append_record(
            record,
            envelope,
            request_hash,
            response_hash,
            extra,
            decision,
        )
    }

    /// The settlement record of a task: route `task_recovery` for a recovered
    /// upstream task, `task_settlement` for a task the gateway ran itself whose
    /// settlement refused or rewrote the answer. Joined to its task by
    /// `task_id`, which is also its correlation key. Crate-private record
    /// strings: the public `InvocationRoute` and `CorrelationSource` stay as
    /// they are.
    ///
    /// # Errors
    ///
    /// As [`Self::log_invocation_attributed`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn log_task_settlement(
        &self,
        route: TaskSettlementRoute,
        task_id: &str,
        envelope: &AuditEnvelope,
        server: &str,
        tool: &str,
        request_hash: &str,
        response_hash: Option<&str>,
        mut extra: Map<String, Value>,
    ) -> io::Result<()> {
        extra.insert("task_id".into(), task_id.into());
        let record = Record {
            route: match route {
                TaskSettlementRoute::Recovery => TASK_RECOVERY_ROUTE,
                TaskSettlementRoute::Settlement => TASK_SETTLEMENT_ROUTE,
            },
            correlation_source: TASK_ID_CORRELATION,
            session_id: task_id.into(),
            server,
            tool: Some(tool),
        };
        // A settlement carries no decision of its own: the submission record
        // it joins by `task_id` holds the one the call was decided by.
        self.append_record(record, envelope, request_hash, response_hash, extra, None)
    }

    fn append_record(
        &self,
        record: Record<'_>,
        envelope: &AuditEnvelope,
        request_hash: &str,
        response_hash: Option<&str>,
        mut extra: Map<String, Value>,
        decision: Option<&crate::security::decision_record::Decision>,
    ) -> io::Result<()> {
        Self::reject_reserved_keys(&extra)?;
        // MIK-7646: the overflow count is derived here alone, never supplied.
        if extra.contains_key("tenants_total") {
            return Err(io::Error::other(
                "attribution field `tenants_total` is written only by the writer",
            ));
        }
        cap_tenants(&mut extra);

        // Domain fields for an invocation entry. `counter`, `prev_entry_hash`,
        // `entry_hash`, and `sig`/`key_id` are added by `append_core`.
        let mut fields = Map::new();
        // `caller` is kept for one major version as a copy of `who.account`.
        fields.insert("caller".into(), envelope.who.account().into());
        fields.insert(
            "correlation_source".into(),
            record.correlation_source.into(),
        );
        fields.insert("request_hash".into(), request_hash.into());
        // A failed call has no response to hash.
        if let Some(response_hash) = response_hash {
            fields.insert("response_hash".into(), response_hash.into());
        }
        fields.insert("route".into(), record.route.into());
        fields.insert("server".into(), record.server.into());
        fields.insert("session_id".into(), record.session_id.into());
        // Undated on a clock before 1970, never a 1969 stamp (MIK-8202).
        crate::clock::stamp_audit_row(&mut fields);
        if let Some(tool) = record.tool {
            fields.insert("tool".into(), tool.into());
        }
        if let Some(name) = extra
            .keys()
            .find(|k| INVOCATION_FIELDS.contains(&k.as_str()))
        {
            return Err(io::Error::other(format!(
                "attribution field `{name}` would overwrite an invocation field"
            )));
        }
        fields.extend(extra);
        if let Some(decision) = decision {
            fields.insert(
                crate::security::decision_record::FIELD.into(),
                serde_json::to_value(decision).map_err(io::Error::other)?,
            );
        }

        self.append_core(fields, envelope, false).map(|(_, _)| ())
    }
}

/// Sort `tenants` and keep at most [`MAX_RECORDED_TENANTS`], naming the true
/// count in `tenants_total` when any were dropped.
fn cap_tenants(extra: &mut Map<String, Value>) {
    let Some(Value::Array(tenants)) = extra.get_mut("tenants") else {
        return;
    };
    tenants.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let total = tenants.len();
    if total > MAX_RECORDED_TENANTS {
        tenants.truncate(MAX_RECORDED_TENANTS);
        extra.insert("tenants_total".into(), total.into());
    }
}

/// Which settlement a task settlement record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskSettlementRoute {
    /// A recovered upstream task (`task_recovery`).
    Recovery,
    /// A task the gateway ran itself (`task_settlement`).
    Settlement,
}
