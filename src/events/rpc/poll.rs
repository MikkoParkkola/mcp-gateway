// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll` (SEP-3415): a caller reads a type's occurrences from the
//! tap, after its own cursor.

use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};

use super::{Caller, checked_arguments};
use crate::events::delivery::{MaxAge, max_age, restart_at_head, tap_delivery};
use crate::events::tap::{PAGE_BYTES, TapPage, TapRead, Tapped};
use crate::events::types::{EventDescriptor, FORBIDDEN, RpcError};
use crate::events::{EventsHub, Services};
use crate::gateway::outbound::{self, Admission, CallbackSend, OutboundFrame};
use crate::security::tenant_reads::ReadAttribution;

/// Events one page carries at most, and by default.
pub(crate) const MAX_EVENTS: usize = 128;
/// The `nextPollMs` every page suggests.
pub(crate) const NEXT_POLL_MS: u64 = 5000;
/// Poll-rate buckets kept before idle (full) ones are dropped.
pub(crate) const RATE_BUCKETS: usize = 1024;

/// A page as this caller receives it.
struct Filled {
    /// Each admitted occurrence's judged frame, committed once the page is whole.
    frames: Vec<OutboundFrame>,
    /// Resumes right after the last occurrence this poll consumed.
    cursor: String,
    /// An occurrence this caller may receive lies after `cursor`.
    more: bool,
    /// Occurrences after the given cursor were lost (the tap's own flag).
    truncated: bool,
}

impl EventsHub {
    /// `events/poll`: every parameter checked first, then the type, the
    /// caller's standing on it, and the rate; then one page, each
    /// occurrence judged as a webhook delivery is.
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
        let aged = max_age(&params)?;
        let Some(descriptor) = self.listed(caller, name) else {
            return Err(self.unseen(caller, name, cursor));
        };
        let refused = |why| RpcError::unsupported_mode(&json!("poll"), Some(why));
        tap_delivery(&descriptor).map_err(refused)?;
        let arguments = checked_arguments(&descriptor, params.get("arguments"))?;
        if let Some(source) = self.source_offering(name) {
            match source.authorize(principal, name, &arguments).await {
                Err(e) if e.code == FORBIDDEN => return Err(self.unseen(caller, name, cursor)),
                other => other?,
            }
        }
        self.runtime
            .poll_rates
            .take_bounded(principal, Instant::now, RATE_BUCKETS)
            .map_err(|_| RpcError::exhausted("pollRate", None))?;
        let (frames, cursor, more, truncated) = if aged == MaxAge::RestartAtHead {
            let page = self.restarted(caller, name, &arguments, cursor).await?;
            (Vec::new(), page.cursor, false, page.truncated)
        } else {
            let page = self.fill(caller, name, &arguments, cursor, max).await?;
            (page.frames, page.cursor, page.more, page.truncated)
        };
        let events = delivered(caller, frames).await?;
        Ok(json!({
            "resultType": "complete",
            "events": events,
            "cursor": cursor,
            "hasMore": more,
            "truncated": truncated,
            "nextPollMs": NEXT_POLL_MS,
        }))
    }

    /// The catalogue entry `name` when `caller` may see it: the catalogue's
    /// visibility alone, never subscribe's upstream-eligibility refusal.
    fn listed(&self, caller: &Caller, name: &str) -> Option<EventDescriptor> {
        self.catalogue()
            .into_iter()
            .find(|d| d.name == name && caller.sees(self, d))
    }

    /// The refusal for a caller who may not read `name`: `Forbidden` when it
    /// presents a cursor sealed for it on `name` (its access was withdrawn),
    /// else the uniform `NotFound`, so nothing is probed. Reads no ring.
    fn unseen(&self, caller: &Caller, name: &str, cursor: Option<&str>) -> RpcError {
        if cursor.is_some_and(|c| self.tap_cursor_owned(caller, name, c)) {
            return RpcError::forbidden();
        }
        RpcError::not_found()
    }
}

/// A tap refusal as the caller's answer: its own cursor, `Forbidden`.
fn denied(read: TapRead) -> Result<TapPage, RpcError> {
    match read {
        TapRead::Page(page) => Ok(page),
        TapRead::Denied {
            cursor_was_ours: true,
        } => Err(RpcError::forbidden()),
        TapRead::Denied { .. } => Err(RpcError::not_found()),
    }
}

/// `tapped` judged for the caller under `key` as a webhook delivery is,
/// with the pre-redaction attribution that verdict used.
fn verdict<'a>(
    services: &Services,
    key: Option<&str>,
    tapped: &'a Tapped,
) -> Result<(Admission, Option<&'a ReadAttribution>), RpcError> {
    let keys = services.attribution_keys();
    let attribution = tapped
        .attribution
        .as_ref()
        .filter(|_| tapped.attribution_keys == keys);
    let body: Value = serde_json::from_slice(&tapped.body).map_err(|_| RpcError::internal())?;
    let admission = outbound::callback_frame(services.guard(), key, body, attribution);
    Ok((admission, attribution))
}

/// `tapped` judged for the caller under `key` as a webhook delivery is:
/// `None` when it is withheld, its refusal audited; else its frame, not yet
/// recorded, and the pre-redaction attribution the verdict used. A refusal
/// the fail-closed log cannot record fails the poll.
async fn admitted<'a>(
    services: &Services,
    key: Option<&str>,
    tapped: &'a Tapped,
) -> Result<Option<(OutboundFrame, Option<&'a ReadAttribution>)>, RpcError> {
    let (admission, attribution) = verdict(services, key, tapped)?;
    match admission {
        Admission::Blocked(evidence) => {
            if let Some(log) = &services.audit
                && !outbound::audit_rejection(log, &evidence).await
            {
                return Err(RpcError::internal());
            }
            Ok(None)
        }
        Admission::Admitted(frame) => Ok(Some((frame, attribution))),
    }
}

impl EventsHub {
    fn services_now(&self) -> Result<Arc<Services>, RpcError> {
        self.runtime
            .services
            .get()
            .cloned()
            .ok_or_else(RpcError::internal)
    }

    /// Up to `max` occurrences after `cursor` that the caller may receive.
    /// A tenant-withheld one is skipped like one the source does not match:
    /// audited, passed by the cursor, never counted, and read past while the
    /// page has room. `more` only when an occurrence the caller may receive
    /// lies beyond the page; that one is judged but neither recorded nor
    /// committed, so the next poll delivers and records it once.
    async fn fill(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        cursor: Option<&str>,
        max: usize,
    ) -> Result<Filled, RpcError> {
        let services = self.services_now()?;
        let key = caller.read_key.as_deref();
        let read = self.read_after(caller, name, arguments, cursor, max + 1);
        let mut page = denied(read.await)?;
        let mut filled = Filled {
            frames: Vec::new(),
            cursor: page.start.clone(),
            more: false,
            truncated: page.truncated,
        };
        let mut bytes = 0_usize;
        loop {
            let (tap_more, after) = (page.more, page.cursor.clone());
            let read_any = !page.occurrences.is_empty();
            for tapped in &page.occurrences {
                let Some((frame, attribution)) = admitted(&services, key, tapped).await? else {
                    filled.cursor.clone_from(&tapped.cursor);
                    continue;
                };
                let over_bytes =
                    !filled.frames.is_empty() && bytes + tapped.body.len() > PAGE_BYTES;
                if filled.frames.len() >= max || over_bytes {
                    filled.more = true;
                    return Ok(filled);
                }
                let frame = outbound::recorded(frame, services.audit.as_ref()).await;
                if frame.is_withheld() {
                    return Err(RpcError::internal());
                }
                crate::security::tenant_reads::note_redacted_page(attribution);
                bytes += tapped.body.len();
                filled.frames.push(frame);
                filled.cursor.clone_from(&tapped.cursor);
            }
            if !tap_more || !read_any {
                // The tap's own cursor also passes what the source did not
                // match; an empty `more` page (an unreadable clock) says come back.
                if tap_more {
                    filled.more = true;
                } else {
                    filled.cursor = after;
                }
                return Ok(filled);
            }
            let room = max + 1 - filled.frames.len().min(max);
            page = denied(
                self.read_after(caller, name, arguments, Some(&after), room)
                    .await,
            )?;
            filled.truncated |= page.truncated;
        }
    }

    /// The `maxAgeMs` answer for a non-null `cursor`: the head, truncated
    /// when occurrences were lost or one the caller may receive was skipped.
    async fn restarted(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        cursor: Option<&str>,
    ) -> Result<TapPage, RpcError> {
        let page = denied(self.read_after(caller, name, arguments, cursor, 0).await)?;
        let owed = page.more && self.owes(caller, name, arguments, &page.start).await?;
        Ok(restart_at_head(page, owed))
    }

    /// Whether an occurrence the caller may receive lies after `after`:
    /// judged only, nothing recorded, audited or committed.
    async fn owes(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        after: &str,
    ) -> Result<bool, RpcError> {
        let services = self.services_now()?;
        let key = caller.read_key.as_deref();
        let mut after = after.to_owned();
        loop {
            let read = self.read_after(caller, name, arguments, Some(&after), MAX_EVENTS);
            let page = denied(read.await)?;
            for tapped in &page.occurrences {
                if let (Admission::Admitted(_), _) = verdict(&services, key, tapped)? {
                    return Ok(true);
                }
            }
            if !page.more || page.occurrences.is_empty() {
                return Ok(false);
            }
            after = page.cursor;
        }
    }
}

/// Each judged frame written through its sink, which commits its read
/// reservation, as the page's events: the page cursor resumes, so an event
/// carries none.
async fn delivered(caller: &Caller, frames: Vec<OutboundFrame>) -> Result<Vec<Value>, RpcError> {
    let key = caller.read_key.as_deref().unwrap_or_default();
    let mut events = Vec::with_capacity(frames.len());
    for frame in frames {
        let sent =
            outbound::send_callback(
                frame,
                key,
                |bytes| async move { CallbackSend::Sent(Ok(bytes)) },
            );
        let bytes = sent.await.map_err(|_| RpcError::internal())?;
        let mut event: Value = serde_json::from_slice(&bytes).map_err(|_| RpcError::internal())?;
        if let Some(event) = event.as_object_mut() {
            event.remove("cursor");
        }
        events.push(event);
    }
    Ok(events)
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "../poll_tests.rs"]
mod tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "../poll_snapshot_tests.rs"]
mod snapshot_tests;
