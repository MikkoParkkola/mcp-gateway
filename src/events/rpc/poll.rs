// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll` (SEP-3415): a caller reads a type's occurrences from the
//! tap, after its own cursor.

use std::time::Instant;

use serde_json::{Value, json};

use super::{Caller, checked_arguments};
use crate::events::EventsHub;
use crate::events::delivery::tap_delivery;
use crate::events::tap::{TapRead, Tapped};
use crate::events::types::{NOT_FOUND, RpcError};
use crate::gateway::outbound::{self, Admission, CallbackSend};

/// Events one page carries at most, and by default.
pub(crate) const MAX_EVENTS: usize = 128;
/// The `nextPollMs` every page suggests.
pub(crate) const NEXT_POLL_MS: u64 = 5000;
/// Poll-rate buckets kept before idle (full) ones are dropped.
pub(crate) const RATE_BUCKETS: usize = 1024;

impl EventsHub {
    /// `events/poll`: refusals cheapest first, the rate after the access
    /// gate, then one tap read judged per occurrence.
    pub(crate) async fn poll(
        &self,
        caller: &Caller,
        params: Option<&Value>,
    ) -> Result<Value, RpcError> {
        let principal = caller
            .principal
            .as_deref()
            .ok_or_else(RpcError::forbidden)?;
        let params = params.cloned().unwrap_or_else(|| json!({}));
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cursor = match params.get("cursor") {
            None | Some(Value::Null) => None,
            Some(Value::String(cursor)) => Some(cursor.as_str()),
            Some(_) => return Err(RpcError::invalid("cursor")),
        };
        let max = match params.get("maxEvents") {
            None | Some(Value::Null) => MAX_EVENTS,
            Some(n) => n
                .as_u64()
                .map(|n| usize::try_from(n).map_or(MAX_EVENTS, |n| n.min(MAX_EVENTS)))
                .ok_or_else(|| RpcError::invalid("maxEvents"))?,
        };
        let descriptor = match self.visible(caller, name) {
            Ok(descriptor) => descriptor,
            Err(e) if e.code == NOT_FOUND => return Err(self.unseen(caller, name, cursor).await),
            Err(e) => return Err(e),
        };
        tap_delivery(&descriptor).map_err(|why| RpcError::unsupported_delivery("poll", why))?;
        let arguments = checked_arguments(&descriptor, params.get("arguments"))?;
        if let Some(source) = self.source_offering(name) {
            source.authorize(principal, name, &arguments).await?;
        }
        self.runtime
            .poll_rates
            .take_bounded(principal, Instant::now(), RATE_BUCKETS)
            .map_err(|_| RpcError::exhausted("pollRate", None))?;
        let read = match self.read_max_age(caller, name, &arguments, &params).await? {
            Some(read) => read,
            None => self.read_after(caller, name, &arguments, cursor, max).await,
        };
        let page = match read {
            TapRead::Page(page) => page,
            TapRead::Denied {
                cursor_was_ours: true,
            } => return Err(RpcError::forbidden()),
            TapRead::Denied { .. } => return Err(RpcError::not_found()),
        };
        let events = self.judged(caller, page.occurrences).await?;
        Ok(json!({
            "resultType": "complete",
            "events": events,
            "cursor": page.cursor,
            "hasMore": page.more,
            "truncated": page.truncated,
            "nextPollMs": NEXT_POLL_MS,
        }))
    }

    /// The answer for a type `caller` cannot see: `Forbidden` when it presents
    /// its own cursor for it (its access was revoked), else the uniform
    /// `NotFound`, so nothing is probed.
    async fn unseen(&self, caller: &Caller, name: &str, cursor: Option<&str>) -> RpcError {
        if let Some(cursor) = cursor {
            let read = self
                .read_after(caller, name, &json!({}), Some(cursor), 0)
                .await;
            if let TapRead::Denied {
                cursor_was_ours: true,
            } = read
            {
                return RpcError::forbidden();
            }
        }
        RpcError::not_found()
    }

    /// Each occurrence judged for `caller` as a webhook delivery is: a
    /// crossing one is left out and its refusal audited (the page cursor
    /// still passes it, so it never wedges the poller). A tenant record the
    /// fail-closed log refuses fails the whole poll: no page, no cursor.
    async fn judged(
        &self,
        caller: &Caller,
        occurrences: Vec<Tapped>,
    ) -> Result<Vec<Value>, RpcError> {
        let services = self
            .runtime
            .services
            .get()
            .cloned()
            .ok_or_else(RpcError::internal)?;
        let keys = services.attribution_keys();
        let key = caller.read_key.as_deref();
        let mut events = Vec::with_capacity(occurrences.len());
        for tapped in occurrences {
            let body: Value =
                serde_json::from_slice(&tapped.body).map_err(|_| RpcError::internal())?;
            let attribution = tapped
                .attribution
                .as_ref()
                .filter(|_| tapped.attribution_keys == keys);
            let frame = match outbound::callback_frame(services.guard(), key, body, attribution) {
                Admission::Admitted(frame) => {
                    outbound::recorded(frame, services.audit.as_ref()).await
                }
                Admission::Blocked(evidence) => {
                    if let Some(log) = &services.audit {
                        outbound::audit_rejection(log, &evidence).await;
                    }
                    continue;
                }
            };
            if frame.is_withheld() {
                return Err(RpcError::internal());
            }
            // The poll answer is this frame's sink: it commits once handed over.
            let sent =
                outbound::send_callback(frame, key.unwrap_or_default(), |bytes| async move {
                    CallbackSend::Sent(Ok(bytes))
                });
            let bytes = sent.await.map_err(|_| RpcError::internal())?;
            let mut event: Value =
                serde_json::from_slice(&bytes).map_err(|_| RpcError::internal())?;
            // A poll event carries no cursor of its own: the page's resumes.
            if let Some(event) = event.as_object_mut() {
                event.remove("cursor");
            }
            events.push(event);
        }
        Ok(events)
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "../poll_tests.rs"]
mod tests;
