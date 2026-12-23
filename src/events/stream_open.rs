// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Opening an `events/stream`: every refusal, in order, before any frame
//! exists; then the first frame, judged and checked, and the task.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::EventsHub;
use super::rpc::Caller;
use super::services::AccessVerdict;
use super::stream::{HEARTBEAT_CEILING_MS, HEARTBEAT_DEFAULT_MS, Opened, StreamGate, StreamOpen};
use super::stream_frames::Frames;
use super::stream_limits::{Limits, MAX_AGE, Reason};
use super::stream_task::{Check, Schemas, Seen, StreamReader};
use super::types::RpcError;

/// The request's params, type-checked.
struct Params {
    name: String,
    arguments: Option<Value>,
    cursor: Option<String>,
    heartbeat_ms: Option<u64>,
}

/// An optional non-negative integer field.
fn millis(params: &Value, field: &str) -> Result<Option<u64>, RpcError> {
    match params.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| RpcError::invalid(field)),
    }
}

fn parse(params: Option<&Value>) -> Result<Params, RpcError> {
    let params = params.ok_or_else(|| RpcError::invalid("name"))?;
    let name = params.get("name").and_then(Value::as_str);
    let name = name.ok_or_else(|| RpcError::invalid("name"))?.to_owned();
    let arguments = params.get("arguments").filter(|a| !a.is_null()).cloned();
    if arguments.as_ref().is_some_and(|a| !a.is_object()) {
        return Err(RpcError::invalid("arguments"));
    }
    // Absent and null are one thing: start from now.
    let cursor = match params.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor.clone()),
        Some(_) => return Err(RpcError::invalid("cursor")),
    };
    // Type-checked here, with the other fields, by the rule poll shares, so
    // a malformed `maxAgeMs` is refused before the type is looked up.
    super::delivery::max_age(params)?;
    Ok(Params {
        name,
        arguments,
        cursor,
        heartbeat_ms: millis(params, "heartbeatMs")?,
    })
}

/// The `Mcp-Param-*` headers must be exactly the mirrors the type's schema
/// asks for of these arguments: same names, same values, neither side more.
fn param_headers_match(
    input_schema: &Value,
    arguments: &Value,
    presented: &[(String, String)],
) -> Result<(), RpcError> {
    let fold = |(name, value): &(String, String)| (name.to_ascii_lowercase(), value.clone());
    let mut want: Vec<_> = crate::protocol::param_headers::mirror_headers(input_schema, arguments)
        .iter()
        .map(fold)
        .collect();
    let mut got: Vec<_> = presented.iter().map(fold).collect();
    want.sort();
    got.sort();
    if want == got {
        Ok(())
    } else {
        Err(RpcError::header_mismatch())
    }
}

/// The error a refusal at open carries for what the full check found.
fn refusal(reason: Reason) -> RpcError {
    match reason {
        Reason::Removed => RpcError::not_found(),
        Reason::Schema(feature) => RpcError::schema_changed(feature),
        Reason::Revoked | Reason::Expired | Reason::Blocked | Reason::Graceful => {
            RpcError::forbidden()
        }
    }
}

impl EventsHub {
    /// The interval granted for a suggestion: clamped to the bounds, thirty
    /// seconds when the client suggests none.
    fn granted_heartbeat(&self, suggested: Option<u64>) -> u64 {
        let floor = self.streams.floor_ms();
        suggested
            .unwrap_or(HEARTBEAT_DEFAULT_MS)
            .clamp(floor, HEARTBEAT_CEILING_MS.max(floor))
    }

    /// When `caller`'s credential ends, on the runtime's clock.
    fn expiry(caller: &Caller) -> Result<Option<Instant>, RpcError> {
        let Some(ends) = caller.credential.expires_at else {
            return Ok(None);
        };
        let now = crate::clock::utc_now().map_err(|_| RpcError::clock_unreadable())?;
        let left = (ends - now).to_std().map_err(|_| RpcError::forbidden())?;
        // A credential that ends beyond what the clock can count has no
        // deadline of its own; the hourly recycle still ends the stream.
        Ok(Instant::now().checked_add(left))
    }

    /// Open an `events/stream` for `caller`: every refusal is answered here,
    /// before any frame exists; an admitted stream has its first frame built,
    /// judged and checked, and its task running.
    ///
    /// # Errors
    /// The refusal to answer as plain JSON; no stream was opened.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        caller: Caller,
        open: StreamOpen,
        gate: Arc<dyn StreamGate>,
        stop: watch::Receiver<bool>,
    ) -> Result<Opened, RpcError> {
        let params = parse(open.params.as_ref())?;
        // Invisible and missing are one answer, whatever the headers say.
        let descriptor = self.visible(&caller, &params.name)?;
        let no_arguments = serde_json::json!({});
        let raw = params.arguments.as_ref().unwrap_or(&no_arguments);
        param_headers_match(&descriptor.input_schema, raw, &open.param_headers)?;
        // The one predicate poll uses: a type the tap does not deliver has
        // no push either.
        super::delivery::tap_delivery(&descriptor)
            .map_err(|why| RpcError::unsupported_mode(&serde_json::json!("push"), Some(why)))?;
        let arguments = super::rpc::checked_arguments(&descriptor, params.arguments.as_ref())?;
        // Taken before the first read, so no insert falls between them.
        let head = self
            .tap_head(&params.name)
            .ok_or_else(RpcError::not_found)?;
        let interval = Duration::from_millis(self.granted_heartbeat(params.heartbeat_ms));
        let now = Instant::now();
        // One slot: the reader takes the first frame from `Opened` itself.
        let (tx, items) = mpsc::channel(1);
        let mut task = StreamReader {
            hub: Arc::clone(self),
            frames: Frames::new(
                open.id,
                u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            ),
            schemas: Schemas::of(&descriptor),
            seen: Seen::now(self, &params.name),
            backend: descriptor.scope.grant_backend().map(str::to_owned),
            limits: Limits {
                interval,
                expires: Self::expiry(&caller)?,
                recycle: now + MAX_AGE,
                last_send: now,
            },
            caller,
            name: params.name,
            arguments,
            gate,
            tx,
            stop,
            head,
            position: String::new(),
            told: String::new(),
            gap: false,
            retry: now,
            reclaim: None,
            count: None,
        };
        self.revalidatable(&task.caller)?;
        match task.recheck().await {
            Check::Pass => {}
            Check::Skip => return Err(RpcError::clock_unreadable()),
            Check::Close(reason) => return Err(refusal(reason)),
        }
        let principal = task.caller.principal.clone().unwrap_or_default();
        let per_principal = self.config.max_subscriptions_per_principal;
        let (body, reclaim, counted) = self.streams.admit(self, &principal, per_principal)?;
        task.reclaim = Some(reclaim);
        task.count = Some(counted);
        let cursor = params.cursor.as_deref();
        let truncated = self.first_position(&mut task, cursor, open.params.as_ref());
        let truncated = truncated.await?;
        // The opening confirmation tells the reader this place.
        task.told.clone_from(&task.position);
        let first = self.first_frame(&task, truncated).await?;
        tokio::spawn(task.run());
        Ok(Opened {
            first,
            items,
            place: Some(body),
            #[cfg(test)]
            _body: self.streams.body(),
        })
    }

    /// With authentication on, a stream needs a credential its checks can
    /// judge again: one that presented none would be waved through as
    /// "authentication off" on every later check.
    fn revalidatable(&self, caller: &Caller) -> Result<(), RpcError> {
        use crate::security::audit::CredentialKind as Kind;
        let services = self.runtime.services.get();
        let services = services.ok_or_else(RpcError::internal)?;
        let unchecked = matches!(caller.credential.kind, Kind::None | Kind::LocalTransport);
        if unchecked && services.live.generation().auth().enabled {
            return Err(RpcError::forbidden());
        }
        Ok(())
    }

    /// Set where `task` starts reading; whether the reader's place was lost.
    /// From now without a cursor. With one, from it, or from the oldest
    /// occurrence retained when the ring evicted past it. A cursor sent with
    /// `maxAgeMs` restarts from now: the rule poll shares. One ring snapshot
    /// places the reader and judges what a restart skips, so the gap flag and
    /// the cursor describe the same moment, and a busy ring cannot be chased.
    async fn first_position(
        &self,
        task: &mut StreamReader,
        cursor: Option<&str>,
        params: Option<&Value>,
    ) -> Result<bool, RpcError> {
        use super::delivery::{MaxAge, max_age, restart_at_head};
        let restart = match params {
            Some(params) => max_age(params)? == MaxAge::RestartAtHead,
            None => false,
        };
        let (caller, name, arguments) = (&task.caller, &task.name, &task.arguments);
        let Ok(mut reader) = self.tap_reader(caller, name, cursor) else {
            return Err(RpcError::forbidden());
        };
        // `max = 0` renders nothing: it only places the reader.
        let mut page = reader.page(self, arguments, 0).await;
        // A place that failed to seal would read back as "from the oldest
        // retained occurrence": the stream is refused instead.
        if !page.sealed() {
            return Err(RpcError::internal());
        }
        // An unreadable clock dates no page: a read with a cursor would answer
        // "more" without moving (a restart's scan would never end), and the
        // stream would be placed from that. Every open refuses it, a head open
        // too (stream policy; poll refuses it only for a read with a cursor);
        // the clock is read again by the next attempt.
        if !reader.dated() {
            return Err(RpcError::clock_unreadable());
        }
        if restart {
            let owed = !page.truncated && self.owes(task, &mut reader).await?;
            page = restart_at_head(page, owed);
        }
        task.position = page.start;
        Ok(page.truncated)
    }

    /// Whether an occurrence `task`'s reader may receive lies after the
    /// place `reader` was put at: its own verdict, judged frame by frame as
    /// delivery would judge it, with nothing recorded, over the pages of that
    /// one snapshot. The tap's `more` is not this: it counts what the tenant
    /// read verdict would withhold.
    async fn owes(
        &self,
        task: &StreamReader,
        reader: &mut super::tap::TapReader,
    ) -> Result<bool, RpcError> {
        loop {
            let page = reader.page(self, &task.arguments, 64).await;
            if !page.sealed() {
                return Err(RpcError::internal());
            }
            for item in page.occurrences {
                let Some(frame) = task.frames.event(&item.body, &item.cursor) else {
                    continue;
                };
                if task.gate.admits(frame, item.attribution).await {
                    return Ok(true);
                }
            }
            if !page.more {
                return Ok(false);
            }
        }
    }

    /// The confirmation that opens the stream: judged and recorded, then
    /// access checked once more, before the response is committed.
    async fn first_frame(&self, task: &StreamReader, truncated: bool) -> Result<String, RpcError> {
        let active = task.frames.active(&task.position, truncated);
        let judged = task.gate.judge(active, None).await;
        let judged = judged.ok_or_else(RpcError::forbidden)?;
        #[cfg(test)]
        self.streams.after_record.pause().await;
        match task.admitted().await {
            AccessVerdict::Admits => {}
            AccessVerdict::Undated => return Err(RpcError::clock_unreadable()),
            AccessVerdict::Refuses => return Err(RpcError::forbidden()),
        }
        // The credential's own end holds the opening frame as it holds every
        // later one: checked after the admission wait, right before the commit.
        if let Some(reason) = task.limits.due(Instant::now()) {
            return Err(refusal(reason));
        }
        (judged.0)().ok_or_else(RpcError::forbidden)
    }
}
