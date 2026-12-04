// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One meta call's invocation record: built where the call ends as an owned
//! value, counted and its log entry built in the request's scopes, then
//! appended (inline, or by the request's audit owner's job).

use serde_json::{Map, Value};
use std::collections::BTreeSet;

use super::{DispatchNotes, sha256_of};
use crate::gateway::meta_mcp::{MetaMcp, MetaMcpCallerContext};
use crate::security::audit::{
    AuditEnvelope, AuditFailurePolicy, AuditOutcome, AuditWho, InvocationTarget,
};
use crate::security::transparency_log::CorrelationKey;
use crate::{Error, Result};

#[cfg(test)]
thread_local! {
    /// How many response hashes the record builder took on this thread: a
    /// row pins that a call with no log takes none.
    pub(crate) static RESPONSE_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The delivered value's hash for its record; counted in tests.
fn response_hash(delivered: &Value) -> String {
    #[cfg(test)]
    RESPONSE_HASHES.with(|taken| taken.set(taken.get() + 1));
    sha256_of(delivered)
}

#[cfg(test)]
thread_local! {
    /// How many request hashes and argument parses `RecordArgs` made on this
    /// thread: rows pin that a record needing neither makes none.
    pub(crate) static REQUEST_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static ARGUMENT_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where a record's log entry gets its request hash.
#[derive(Clone, Copy)]
pub(crate) enum RequestHash {
    /// Hash the arguments now, from the borrow.
    Derive,
    /// The replay facts the entry is written with carry one: hash nothing.
    Carried,
}

/// The parts of a call's arguments its record reads later, taken from the
/// borrow as the record is built, so the record holds no copy of the
/// arguments (the bound of two deep copies per call). Each part is taken only when a
/// later step will read it.
pub(crate) struct RecordArgs {
    /// `server` as text; absent or not text reads as empty, which is how the
    /// counters and the log entry read it.
    server: String,
    /// `tool` as text: `None` when absent or not text, kept apart from empty.
    tool: Option<String>,
    /// The `_meta` OpenTelemetry trace id, for the entry's correlation key.
    otel_trace_id: Option<String>,
    request_hash: Option<String>,
    /// The tenants the call's own arguments name.
    tenants: Option<BTreeSet<String>>,
}

impl RecordArgs {
    /// The server and the tool, which every record counts.
    pub(crate) fn named(args: &Value) -> Self {
        Self {
            server: args
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            tool: args.get("tool").and_then(Value::as_str).map(str::to_owned),
            otel_trace_id: None,
            request_hash: None,
            tenants: None,
        }
    }

    /// Adds what only a log entry reads: the trace id, and the request hash
    /// unless `hash` says the facts carry one.
    pub(crate) fn for_log(mut self, args: &Value, hash: RequestHash) -> Self {
        let meta = args.get("_meta");
        self.otel_trace_id = meta
            .and_then(crate::protocol::trace::TraceContext::from_meta)
            .and_then(|context| context.trace_id().map(str::to_string));
        if matches!(hash, RequestHash::Derive) {
            #[cfg(test)]
            REQUEST_HASHES.with(|taken| taken.set(taken.get() + 1));
            self.request_hash = Some(sha256_of(args));
        }
        self
    }

    /// Adds the tenants the arguments name, from one parse.
    pub(crate) fn with_tenants(mut self, owner: &MetaMcp, args: &Value) -> Self {
        #[cfg(test)]
        ARGUMENT_PARSES.with(|taken| taken.set(taken.get() + 1));
        let parsed = crate::gateway::meta_mcp_helpers::parse_tool_arguments(args);
        self.tenants = Some(owner.request_tenants(parsed.as_ref().unwrap_or(&Value::Null)));
        self
    }
}

/// What a delivered call notes about its reads once its record is written:
/// the dispatch's reading and whether a backend answered. `None` notes nothing.
pub(crate) type DeliveredReading =
    Option<(Option<crate::security::tenant_reads::ReadAttribution>, bool)>;

/// The scan's verdict on the answer a record describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnswerVerdict {
    /// Delivered as dispatched, or rewritten but still delivered.
    Delivered,
    /// Refused by the response firewall.
    Refused,
}

/// One call's invocation record, built where the call finished and owned
/// until it is written: everything read from the call's scopes and its
/// caller is taken here, so the write needs neither.
pub(crate) struct InvocationRecord {
    withheld: Option<AuditOutcome>,
    /// The class of the dispatch's own result, before any scan verdict.
    answered: Option<AuditOutcome>,
    denial: Option<crate::security::security_metrics::DenialReason>,
    firewall: bool,
    response_hash: Option<String>,
    /// The delivered value, kept only for a cache or replay attribution.
    delivered: Option<Value>,
    succeeded: bool,
    args: RecordArgs,
    session_id: Option<String>,
    trace_id: String,
    who: AuditWho,
    credential_kind: crate::security::audit::CredentialKind,
    recorded: Option<super::super::super::grant_audit::RecordedSet>,
    reading: DeliveredReading,
    notes: DispatchNotes,
    /// The revision stamp of the generation the request was pinned to,
    /// which the record names whenever it is written.
    pin: Option<crate::config_reload::Stamp>,
}

/// What an audit job hands back to the request that awaits it: the write's
/// verdict, and what only the request can settle with it (the replay facts
/// for its lease, the delivered reading for its read scope).
pub(crate) struct Appended {
    written: Result<()>,
    facts: Option<super::super::super::admission::ReplayAudit>,
    args: RecordArgs,
    reading: DeliveredReading,
}

impl Appended {
    /// Nothing was appended (no log, or no class), so nothing failed. Takes
    /// the record's own arguments: no copy of them is made.
    fn unwritten(args: RecordArgs, reading: DeliveredReading) -> Self {
        Self {
            written: Ok(()),
            facts: None,
            args,
            reading,
        }
    }
}

/// A counted record, with its log entry built or with nothing to append.
#[expect(
    clippy::large_enum_variant,
    reason = "`Done` is the by-value fast path of a record with nothing to append; boxing it would cost a heap allocation on every call with no log"
)]
pub(crate) enum Prepared {
    Done(Appended),
    Append(Box<Entry>),
}

impl Prepared {
    /// The record's outcome when it has nothing to append (no log, or no
    /// class), so the request settles it at once; else the entry to append.
    #[expect(
        clippy::result_large_err,
        reason = "both arms hand the record over by value; a boxed error would cost one heap allocation on every logged call"
    )]
    pub(crate) fn done(self) -> std::result::Result<Appended, Self> {
        match self {
            Self::Done(appended) => Ok(appended),
            append @ Self::Append(_) => Err(append),
        }
    }
}

/// One invocation record's log entry, built and owned: the append needs
/// nothing more from the request.
pub(crate) struct Entry {
    log: std::sync::Arc<crate::security::TransparencyLogger>,
    args: RecordArgs,
    session_id: Option<String>,
    who: AuditWho,
    trace_id: String,
    facts: super::super::super::admission::ReplayAudit,
    attribution: Map<String, Value>,
    decision: Box<crate::security::decision_record::Decision>,
    recorded: Option<super::super::super::grant_audit::RecordedSet>,
    reading: DeliveredReading,
}

impl MetaMcp {
    /// Record `result` and hand it on, or withhold it when the record cannot be
    /// written under [`AuditFailurePolicy::FailClosed`] (D1-f). Under an open
    /// [`super::super::audit_owner`] (HTTP `/mcp`) `result` passes straight on and the
    /// owner writes the record after the answer's scan (D2.3).
    ///
    /// `request_hash` covers `args` as the caller sent them, gateway directives
    /// included; `response_hash` covers the value returned to the caller
    /// (D1-d.1). A failed call has no response hash. `notes` carries
    /// the backend failure code a call converted to a tool result, and the
    /// tenant attribution its gates saw.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call's finished parts, before they become one owned record"
    )]
    pub(in crate::gateway::meta_mcp::invoke) async fn audit_invocation(
        &self,
        args: &Value,
        session_id: Option<&str>,
        caller: &MetaMcpCallerContext<'_>,
        trace_id: &str,
        result: Result<Value>,
        notes: DispatchNotes,
        reading: DeliveredReading,
    ) -> Result<Value> {
        let mut notes = notes;
        let withheld = super::super::denial::withheld(args, notes.not_found);
        // A withheld target's record carries the memo's code, so its check.
        if withheld.is_some()
            && let Some(refusal) = args
                .get("server")
                .and_then(Value::as_str)
                .zip(args.get("tool").and_then(Value::as_str))
                .and_then(|(server, tool)| {
                    crate::gateway::meta_mcp::visible::memo::denial(server, tool)
                })
        {
            notes.refused_by_memo(refusal);
        }
        // Derived, not copied (fix note (1)). A log entry is built for a
        // record with a class; a held record may still be classed by the
        // answer's scan, so it takes the entry's parts whenever a log exists.
        let logged = self.transparency_logger.is_some()
            && (withheld.is_some()
                || AuditOutcome::from_result(&result).is_some()
                || super::super::audit_owner::is_open());
        // The settle notes tenants only for an answered, delivered call in a
        // read scope (cache_reads.rs).
        let read_scoped = result.is_ok()
            && reading.as_ref().is_some_and(|(_, responded)| *responded)
            && crate::security::tenant_reads::in_read_scope();
        let mut record_args = RecordArgs::named(args);
        if logged {
            record_args = record_args.for_log(args, RequestHash::Derive);
        }
        if logged || read_scoped {
            record_args = record_args.with_tenants(self, args);
        }
        let record = InvocationRecord {
            withheld,
            answered: AuditOutcome::from_result(&result),
            denial: crate::security::security_metrics::meta_denial(&result),
            firewall: matches!(result, Err(Error::ResponseFirewallRefused)),
            // Hashed only when a log will write it, as before the record moved.
            response_hash: self
                .transparency_logger
                .as_ref()
                .and(result.as_ref().ok())
                .map(response_hash),
            delivered: notes.cached.and(result.as_ref().ok()).cloned(),
            succeeded: result.is_ok(),
            args: record_args,
            session_id: session_id.map(str::to_owned),
            trace_id: trace_id.to_owned(),
            who: AuditWho::from_caller(caller),
            credential_kind: caller.credential_kind,
            recorded: super::super::super::grant_audit::open_slot_recorded(),
            reading,
            notes,
            pin: caller
                .generation
                .map(|pinned| pinned.stamp().clone()),
        };
        let Some(record) = super::super::audit_owner::defer(record) else {
            return result;
        };
        // Boxed: the record and its write would grow every dispatch future.
        Box::pin(self.write_record(record, AnswerVerdict::Delivered, caller.execution))
            .await
            .and(result)
    }

    /// Write `record` once, under the verdict of the answer's scan, and settle
    /// it on the caller's side (`lease`, the delivered reading). `Err` only
    /// when the write failed under fail-closed.
    pub(crate) async fn write_record(
        &self,
        record: InvocationRecord,
        verdict: AnswerVerdict,
        lease: Option<&super::super::super::admission::SyncLease>,
    ) -> Result<()> {
        let prepared = self.prepare_record(record, verdict);
        let appended = self.append_prepared(prepared).await;
        Self::settle_record(appended, lease)
    }

    /// Count `record` and build its log entry, under the verdict of the
    /// answer's scan, in the request's own context: the counters, the denial
    /// metric and the decision read what the request's scopes hold (the
    /// recorder, the token on the call). A refused answer is classed as
    /// `Err(ResponseFirewallRefused)`: `denied`, no response hash, a block and
    /// a firewall catch on the counters. Only the append is left to do.
    pub(crate) fn prepare_record(
        &self,
        record: InvocationRecord,
        verdict: AnswerVerdict,
    ) -> Prepared {
        let InvocationRecord {
            mut withheld,
            mut answered,
            mut denial,
            mut firewall,
            mut response_hash,
            mut delivered,
            succeeded,
            mut args,
            session_id,
            trace_id,
            who,
            credential_kind,
            recorded,
            reading,
            mut notes,
            pin,
        } = record;
        if verdict == AnswerVerdict::Refused {
            let refusal: Result<Value> = Err(Error::ResponseFirewallRefused);
            answered = AuditOutcome::from_result(&refusal);
            denial = crate::security::security_metrics::meta_denial(&refusal);
            (firewall, response_hash, delivered) = (true, None, None);
            notes.refused_by_answer_scan();
            // D2.1: the scan's refusal is the call's audit input, over a
            // withheld target's code; the notes keep the earlier check.
            withheld = None;
        }
        let reading = (verdict == AnswerVerdict::Delivered && succeeded)
            .then_some(reading)
            .flatten();
        // D4: counted before the log check, so auth off still counts.
        // The record's class is worked out once, the refusal
        // rule applied, and both counts take it.
        let class = withheld.or(answered).map(|outcome| notes.outcome(outcome));
        super::super::denial::count_meta_denial(withheld.is_some(), class, denial);
        self.count_invocation(
            &args.server,
            args.tool.as_deref(),
            &who,
            firewall,
            &notes,
            class,
        );
        let Some(log) = self.transparency_logger.as_ref() else {
            return Prepared::Done(Appended::unwritten(args, reading));
        };
        let Some(outcome) = class else {
            return Prepared::Done(Appended::unwritten(args, reading));
        };
        // Boxed: held across the write, it would grow every dispatch future.
        let decision = Box::new(notes.decided(self, pin.as_ref(), outcome, credential_kind));
        // The tenants the tool's own arguments name, parsed as the record was
        // built; the settle may still read them, so the entry takes a copy.
        let tenants = args.tenants.clone().unwrap_or_default();
        let mut attribution = notes.attribution(self, tenants, delivered.as_ref());
        if let Some(id) = notes.upstream_task {
            attribution.insert("task_id".into(), id.into());
        }
        let facts = super::super::super::admission::ReplayAudit::new(outcome, response_hash);
        // Taken as the record was built (a log exists here); the entry then
        // writes the facts' hash and keeps none of its own.
        let facts = match args.request_hash.take() {
            Some(hash) => facts.with_request_hash(hash),
            None => facts,
        };
        Prepared::Append(Box::new(Entry {
            log: std::sync::Arc::clone(log),
            args,
            session_id,
            who,
            trace_id,
            facts,
            attribution,
            decision,
            recorded,
            reading,
        }))
    }

    /// Append a prepared record: the audit job, which reads none of the
    /// request's scopes, so it can run to its end on its own.
    pub(crate) async fn append_prepared(&self, prepared: Prepared) -> Appended {
        let entry = match prepared {
            Prepared::Done(appended) => return appended,
            Prepared::Append(entry) => *entry,
        };
        let Entry {
            log,
            args,
            session_id,
            who,
            trace_id,
            facts,
            attribution,
            decision,
            recorded,
            reading,
        } = entry;
        let written = self
            .write_invocation(
                &log,
                &args,
                session_id.as_deref(),
                who,
                &trace_id,
                &facts,
                attribution,
                decision,
                recorded,
            )
            .await;
        Appended {
            written,
            facts: Some(facts),
            args,
            reading,
        }
    }

    /// Settle an appended record on the caller's side, once its job ended.
    /// Returns the write's verdict.
    pub(crate) fn settle_record(
        appended: Appended,
        lease: Option<&super::super::super::admission::SyncLease>,
    ) -> Result<()> {
        let Appended {
            written,
            facts,
            args,
            reading,
        } = appended;
        // #2472: a replay of this execution is recorded with these facts, but
        // only once they describe what was delivered (#2521): a failed write
        // withholds the value, so a replay must not record it as delivered.
        if written.is_ok()
            && let (Some(lease), Some(facts)) = (lease, facts)
        {
            lease.note_audit(facts);
        }
        if written.is_ok() {
            Self::note_reading(args.tenants, reading);
        }
        written
    }

    // Only a delivered call counts: its own reading, and the tenants its
    // arguments name when a backend answered it, with or without a log.
    fn note_reading(tenants: Option<BTreeSet<String>>, reading: DeliveredReading) {
        if let Some((reading, responded)) = reading {
            Self::note_delivered_reading(tenants, reading, responded);
        }
    }

    /// Write one meta invocation record with `facts` (outcome and response
    /// hash) and `attribution`. `Err` only when the write failed under
    /// [`AuditFailurePolicy::FailClosed`] (D1-f).
    #[allow(clippy::too_many_arguments)]
    #[expect(
        clippy::too_many_arguments,
        reason = "the record's parts, each owned by a different stage of the call"
    )]
    pub(super) async fn write_invocation(
        &self,
        log: &std::sync::Arc<crate::security::TransparencyLogger>,
        args: &RecordArgs,
        session_id: Option<&str>,
        who: AuditWho,
        trace_id: &str,
        facts: &super::super::super::admission::ReplayAudit,
        attribution: Map<String, Value>,
        decision: Box<crate::security::decision_record::Decision>,
        recorded: Option<super::super::super::grant_audit::RecordedSet>,
    ) -> Result<()> {
        let server = args.server.as_str();
        let tool = args.tool.as_deref().unwrap_or_default();
        let outcome = facts.outcome();
        let response_hash = facts.response_hash().map(str::to_string);
        // See `CorrelationKey::ladder`.
        let otel_trace_id = args.otel_trace_id.clone();
        let key = CorrelationKey::ladder(otel_trace_id.as_deref(), session_id, trace_id);
        let envelope = AuditEnvelope {
            trace_id: Some(trace_id.to_string()),
            otel_trace_id: otel_trace_id.clone(),
            outcome,
            who,
        };
        // F20: on the blocking pool, bounded; a stalled disk answers 503
        // instead of pinning a runtime worker.
        let (key_id, key_source) = (key.id.to_string(), key.source);
        // A replay records the hash its first execution's record
        // carried; facts with none take the hash `args` derived from the
        // arguments (`RequestHash::Derive`), so one is always written.
        let request_hash = facts
            .request_hash()
            .or(args.request_hash.as_deref())
            .unwrap_or_default()
            .to_owned();
        let (srv, tl) = (server.to_string(), tool.to_string());
        // The open slot's set, taken by the caller where the slot is open: the
        // blocking op below has no task-locals.
        let call_trace = trace_id.to_string();
        let written = log
            .append_bounded(move |log| {
                let landed = log.log_invocation_attributed(
                    CorrelationKey {
                        id: &key_id,
                        source: key_source,
                    },
                    &envelope,
                    InvocationTarget::meta(&srv, &tl),
                    &request_hash,
                    response_hash.as_deref(),
                    attribution,
                    Some(decision.as_ref()),
                );
                // Inside the op, after the write returned Ok: a caller timeout
                // cannot skip it, and a failed write never adds the id. The
                // call's grant decisions read this set in their own later append.
                if landed.is_ok()
                    && let Some(recorded) = &recorded
                {
                    recorded.add(&call_trace);
                }
                landed
            })
            .await;
        match written {
            Ok(()) => Ok(()),
            Err(error) if log.failure_policy() == AuditFailurePolicy::FailClosed => {
                tracing::error!(server, tool, trace_id, %error, "invocation audit write failed; result withheld");
                Err(Error::AuditUnavailable)
            }
            Err(error) => {
                tracing::warn!(server, tool, trace_id, %error, "Transparency log write failed (non-fatal)");
                Ok(())
            }
        }
    }
}
