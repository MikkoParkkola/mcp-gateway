// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll` (SEP-3415): a caller reads a type's occurrences from the
//! tap, after its own cursor.

use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};

use super::{Caller, checked_arguments};
use crate::events::delivery::{MaxAge, max_age, restart_at_head, tap_delivery};
use crate::events::tap::{PAGE_BYTES, TapPage, TapRead, TapReader, Tapped};
use crate::events::types::{EventDescriptor, FORBIDDEN, RpcError};
use crate::events::{EventsHub, Services};
use crate::gateway::outbound::{self, Admission, CallbackSend, OutboundFrame};
use crate::security::tenant_reads::{ReadAttribution, ReadVerdict, RejectionEvidence};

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
fn refusal(read: &TapRead) -> RpcError {
    match read {
        TapRead::Denied {
            cursor_was_ours: true,
        } => RpcError::forbidden(),
        _ => RpcError::not_found(),
    }
}

/// `page` as this poll may answer from it: never a cursor that failed to
/// seal (R6), and never an empty `more` page, which only an unreadable
/// clock gives a read of `max >= 1` (R3). Both fail the poll, no cursor.
fn checked(page: TapPage) -> Result<TapPage, RpcError> {
    if page.occurrences.is_empty() && page.more {
        return Err(RpcError::clock_unreadable());
    }
    let unsealed = [&page.cursor, &page.start, &page.head]
        .into_iter()
        .chain(page.occurrences.iter().map(|t| &t.cursor))
        .any(String::is_empty);
    if unsealed {
        return Err(RpcError::internal());
    }
    Ok(page)
}

/// The pre-redaction attribution of `tapped`, while its `arg_keys` are
/// still the policy.
fn attribution<'a>(services: &Services, tapped: &'a Tapped) -> Option<&'a ReadAttribution> {
    let keys = services.attribution_keys();
    tapped
        .attribution
        .as_ref()
        .filter(|_| tapped.attribution_keys == keys)
}

/// The refusal of an occurrence a judging guard cannot attribute: its
/// pre-redaction reads were never taken, so no marker may stand for them (R2).
fn unattributed(key: Option<&str>) -> RejectionEvidence {
    RejectionEvidence {
        caller_key: key.map(str::to_owned),
        verdict: ReadVerdict::Unattributable,
        attribution: ReadAttribution {
            uninspected: true,
            ..ReadAttribution::default()
        },
    }
}

/// Record a withheld occurrence's refusal; a refusal the fail-closed log
/// cannot record fails the poll.
async fn audited(services: &Services, evidence: &RejectionEvidence) -> Result<(), RpcError> {
    if let Some(log) = &services.audit
        && !outbound::audit_rejection(log, evidence).await
    {
        return Err(RpcError::internal());
    }
    Ok(())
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
    let attribution = attribution(services, tapped);
    if attribution.is_none() && outbound::judges(services.guard()) {
        audited(services, &unattributed(key)).await?;
        return Ok(None);
    }
    let body: Value = serde_json::from_slice(&tapped.body).map_err(|_| RpcError::internal())?;
    match outbound::callback_frame(services.guard(), key, body, attribution) {
        Admission::Blocked(evidence) => {
            audited(services, &evidence).await?;
            Ok(None)
        }
        Admission::Admitted(frame) => Ok(Some((frame, attribution))),
    }
}

/// The verdict [`admitted`] would reach on `tapped`, reserving, recording
/// and committing nothing (R4): the look-ahead's. Evidence when withheld.
fn ahead(
    services: &Services,
    key: Option<&str>,
    tapped: &Tapped,
) -> Result<Option<RejectionEvidence>, RpcError> {
    let attribution = attribution(services, tapped);
    if attribution.is_none() && outbound::judges(services.guard()) {
        return Ok(Some(unattributed(key)));
    }
    let body: Value = serde_json::from_slice(&tapped.body).map_err(|_| RpcError::internal())?;
    Ok(outbound::peek_callback(
        services.guard(),
        key,
        &body,
        attribution,
    ))
}

impl EventsHub {
    fn services_now(&self) -> Result<Arc<Services>, RpcError> {
        self.runtime
            .services
            .get()
            .cloned()
            .ok_or_else(RpcError::internal)
    }

    /// The one ring snapshot this poll reads (R1); a refusal judged on the
    /// caller's own cursor only, once (R5).
    fn reader(
        &self,
        caller: &Caller,
        name: &str,
        cursor: Option<&str>,
    ) -> Result<TapReader, RpcError> {
        self.tap_reader(caller, name, cursor)
            .map_err(|read| refusal(&read))
    }

    /// Up to `max` occurrences after `cursor` that the caller may receive.
    /// A tenant-withheld one is skipped like one the source does not match:
    /// audited, passed by the cursor, never counted, and read past while the
    /// page has room. `more` only when an occurrence the caller may receive
    /// lies beyond the page; that one is judged by look-ahead, so nothing is
    /// reserved, recorded or committed for it and the next poll delivers it.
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
        if cursor.is_none() {
            // The head page is one empty page: it needs no continuation.
            let page = match self
                .read_after(caller, name, arguments, None, max + 1)
                .await
            {
                TapRead::Page(page) => checked(page)?,
                denied @ TapRead::Denied { .. } => return Err(refusal(&denied)),
            };
            return Ok(Filled {
                frames: Vec::new(),
                cursor: page.cursor,
                more: false,
                truncated: page.truncated,
            });
        }
        let mut reader = self.reader(caller, name, cursor)?;
        let mut page = checked(reader.page(self, arguments, max + 1).await)?;
        let mut filled = Filled {
            frames: Vec::new(),
            cursor: page.start.clone(),
            more: false,
            truncated: page.truncated,
        };
        let mut bytes = 0_usize;
        loop {
            for tapped in &page.occurrences {
                let full = filled.frames.len() >= max
                    || (!filled.frames.is_empty() && bytes + tapped.body.len() > PAGE_BYTES);
                if full {
                    let Some(evidence) = ahead(&services, key, tapped)? else {
                        filled.more = true;
                        return Ok(filled);
                    };
                    audited(&services, &evidence).await?;
                    filled.cursor.clone_from(&tapped.cursor);
                    continue;
                }
                let Some((frame, attribution)) = admitted(&services, key, tapped).await? else {
                    filled.cursor.clone_from(&tapped.cursor);
                    continue;
                };
                let frame = outbound::recorded(frame, services.audit.as_ref()).await;
                if frame.is_withheld() {
                    return Err(RpcError::internal());
                }
                if let Some(read) = attribution {
                    crate::security::tenant_reads::note_redacted_page(Some(read));
                }
                bytes += tapped.body.len();
                filled.frames.push(frame);
                filled.cursor.clone_from(&tapped.cursor);
            }
            if !page.more {
                // The tap's own cursor also passes what the source did not match.
                filled.cursor = page.cursor;
                return Ok(filled);
            }
            let room = max + 1 - filled.frames.len().min(max);
            page = checked(reader.page(self, arguments, room).await)?;
        }
    }

    /// The `maxAgeMs` answer for a non-null `cursor`: the head of the one
    /// snapshot it read, truncated when occurrences were lost or one the
    /// caller may receive was skipped. That verdict is a look-ahead's
    /// (nothing reserved or recorded); a withheld one is audited.
    async fn restarted(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        cursor: Option<&str>,
    ) -> Result<TapPage, RpcError> {
        let services = self.services_now()?;
        let key = caller.read_key.as_deref();
        let mut reader = self.reader(caller, name, cursor)?;
        let mut page = checked(reader.page(self, arguments, MAX_EVENTS).await)?;
        let truncated = page.truncated;
        let owed = 'owed: loop {
            for tapped in &page.occurrences {
                match ahead(&services, key, tapped)? {
                    None => break 'owed true,
                    Some(evidence) => audited(&services, &evidence).await?,
                }
            }
            if !page.more {
                break false;
            }
            page = checked(reader.page(self, arguments, MAX_EVENTS).await)?;
        };
        // Only the first page reports what was lost.
        page.truncated = truncated;
        Ok(restart_at_head(page, owed))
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
