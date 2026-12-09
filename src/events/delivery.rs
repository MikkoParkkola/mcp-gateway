// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which event types the occurrence tap delivers, and the one `maxAgeMs`
//! rule, shared by `events/poll` and `events/stream`.
//!
//! This file is owned by the `events/poll` change, which lands the same
//! names. Whichever of the two lands second takes that one's file whole.

use serde_json::{Value, json};

use super::EventsHub;
use super::rpc::Caller;
use super::tap::TapRead;
use super::types::{EventDescriptor, RpcError, SourceKind, Visibility};

/// Why a type has no tap delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoTap {
    /// Its occurrences belong to the owner of one record.
    OwnerScoped,
    /// Its source emits only while a subscription asks it to.
    DemandDriven,
}

/// Whether `descriptor`'s type is read from the tap (poll and push).
pub(crate) fn tap_delivery(descriptor: &EventDescriptor) -> Result<(), NoTap> {
    if descriptor.scope == Visibility::Owner {
        return Err(NoTap::OwnerScoped);
    }
    match descriptor.kind {
        SourceKind::Webhook | SourceKind::GatewayOperational => Ok(()),
        _ => Err(NoTap::DemandDriven),
    }
}

/// The `delivery` list of `descriptor`'s `events/list` entry.
pub(crate) fn delivery_modes(descriptor: &EventDescriptor) -> Value {
    if tap_delivery(descriptor).is_ok() {
        json!(["webhook", "poll", "push"])
    } else {
        json!(["webhook"])
    }
}

/// What `maxAgeMs` asks of a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaxAge {
    /// Absent, or sent without a cursor.
    Ignored,
    /// Sent with a cursor: no replay, restart from now.
    RestartAtHead,
}

/// Type-check `maxAgeMs` and say what it asks.
pub(crate) fn max_age(params: &Value) -> Result<MaxAge, RpcError> {
    let Some(value) = params.get("maxAgeMs").filter(|v| !v.is_null()) else {
        return Ok(MaxAge::Ignored);
    };
    if value.as_u64().is_none() {
        return Err(RpcError::invalid("maxAgeMs"));
    }
    let resumes = params.get("cursor").is_some_and(|c| !c.is_null());
    Ok(if resumes {
        MaxAge::RestartAtHead
    } else {
        MaxAge::Ignored
    })
}

/// A page read with `max = 0`, moved to the head it was judged on: the
/// reader restarts from now, truncated when that skipped anything owed.
pub(super) fn restart_at_head(read: TapRead) -> TapRead {
    let TapRead::Page(mut page) = read else {
        return read;
    };
    page.truncated = page.more || page.truncated;
    page.more = false;
    page.cursor.clone_from(&page.head);
    page.start.clone_from(&page.head);
    TapRead::Page(page)
}

impl EventsHub {
    /// The read a cursor sent with `maxAgeMs` gets: one `max = 0` read,
    /// restarted at its head. `None` when `maxAgeMs` asks nothing.
    pub(super) async fn read_max_age(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        params: &Value,
    ) -> Result<Option<TapRead>, RpcError> {
        if max_age(params)? == MaxAge::Ignored {
            return Ok(None);
        }
        let cursor = params.get("cursor").and_then(Value::as_str);
        let read = self.read_after(caller, name, arguments, cursor, 0).await;
        Ok(Some(restart_at_head(read)))
    }
}
