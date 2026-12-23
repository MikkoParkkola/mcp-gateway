// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One `events/stream` reader: what it holds, and the checks it runs before
//! every page and every heartbeat.

use std::sync::Arc;

use serde_json::Value;
use tokio::sync::{mpsc, watch};

use super::EventsHub;
use super::rpc::Caller;
use super::services::AccessVerdict;
use super::stream::{Item, StreamGate};
use super::stream_frames::Frames;
use super::stream_limits::{Exit, Limits, Reason, race};
use super::types::EventDescriptor;

/// What a stream's last full check saw of the signals that end access: a
/// published config (which carries the API keys, profiles and roles), a
/// credential revocation, and a withdrawal of the type. Before each frame
/// the stream compares them with the live ones, which costs a few loads, and
/// runs the full check only when one moved. A change no signal carries (an
/// in-place schema change, a backend-driven catalogue change, the source's
/// own refusal) is found by the full check that the first frame written
/// once the last check is `CATALOGUE_AGE` old starts; a slow check delays
/// the finding by its own duration. An idle stream is checked at its next
/// heartbeat.
pub(super) struct Seen {
    config: Option<Arc<crate::config_reload::Generation>>,
    credentials: watch::Receiver<u64>,
    withdrawn: u64,
    /// When the check that took these began: its age runs from the start,
    /// so a slow check cannot stretch the window.
    started: tokio::time::Instant,
}

/// How old the last full check may get before the next frame runs it again.
/// A constant: no signal could pick it, and nobody needs to tune it.
const CATALOGUE_AGE: std::time::Duration = std::time::Duration::from_secs(1);

impl Seen {
    /// The signals as they stand now.
    pub(super) fn now(hub: &EventsHub, name: &str) -> Self {
        let credentials = super::CREDENTIALS_CHANGED.subscribe();
        Self {
            config: hub
                .runtime
                .services
                .get()
                .map(|services| services.live.generation()),
            credentials,
            withdrawn: hub.tap_generation(name),
            started: tokio::time::Instant::now(),
        }
    }

    /// Whether any signal moved since `self` was taken, or `self` is
    /// `CATALOGUE_AGE` old.
    pub(super) fn moved(&self, hub: &EventsHub, name: &str) -> bool {
        let config = hub
            .runtime
            .services
            .get()
            .map(|services| services.live.generation());
        let same_config = match (&self.config, &config) {
            (Some(seen), Some(live)) => Arc::ptr_eq(seen, live),
            (None, None) => true,
            _ => false,
        };
        !same_config
            || self.credentials.has_changed().unwrap_or(true)
            || self.withdrawn != hub.tap_generation(name)
            || self.started.elapsed() >= CATALOGUE_AGE
    }
}

/// The two schemas a stream was opened under, as canonical bytes: a change
/// to either ends the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Schemas {
    input: Vec<u8>,
    payload: Vec<u8>,
}

impl Schemas {
    pub(super) fn of(descriptor: &EventDescriptor) -> Self {
        Self {
            input: super::rpc::canonical(&descriptor.input_schema),
            payload: super::rpc::canonical(&descriptor.payload_schema),
        }
    }

    /// Which schema differs from `now`, if either does.
    fn changed(&self, now: &Self) -> Option<&'static str> {
        if self.input != now.input {
            Some("inputSchema")
        } else if self.payload != now.payload {
            Some("payloadSchema")
        } else {
            None
        }
    }
}

/// What the full check says.
pub(super) enum Check {
    /// Go on, reading the type under this backend grant.
    Pass,
    /// The clock could not be read: write nothing now, keep the stream.
    Skip,
    Close(Reason),
}

/// One reader's state. The task that owns it holds no slot of its own: the
/// response body owns the stream's slot (a `Place`), and the
/// task keeps a second handle to it only to give it back at its write deadline.
pub(super) struct StreamReader {
    pub hub: Arc<EventsHub>,
    pub caller: Caller,
    pub name: String,
    pub arguments: Value,
    pub gate: Arc<dyn StreamGate>,
    pub frames: Frames,
    pub tx: mpsc::Sender<Item>,
    pub stop: watch::Receiver<bool>,
    /// The type's head: changes on every insert.
    pub head: watch::Receiver<u64>,
    pub schemas: Schemas,
    /// The signals the last full check saw; see [`Seen`].
    pub seen: Seen,
    /// The backend whose grant the type's scope asks for, if any.
    pub backend: Option<String>,
    /// Where the next read starts: after the last occurrence consumed, even
    /// one the judge withheld, so it can pass occurrences hidden from the
    /// reader. Never what a heartbeat reports: that is `told`.
    pub position: String,
    /// The place the reader was last told: the opening confirmation, an event
    /// frame, a heartbeat or a gap confirmation, moved only once that frame
    /// was written. A heartbeat carries it sealed afresh, so a heartbeat
    /// never shows how far this stream's reads went past hidden occurrences.
    pub told: String,
    /// A gap is owed to the reader: a confirmation at `position`, before the
    /// next occurrence or in place of the next heartbeat.
    pub gap: bool,
    pub limits: Limits,
    /// No heartbeat is attempted before this: set when one could not be
    /// dated, so an unreadable clock is retried an interval later.
    pub retry: tokio::time::Instant,
    /// The stream's place under the caps, which its response body holds. The
    /// task gives it back only when it gives up on a reader at the write
    /// deadline: a body nobody polls would otherwise keep it for ever.
    pub reclaim: Option<super::stream::Place>,
    /// The task, counted for `stream_tasks`. The count ends when the close is
    /// queued, not when the task returns: after that the task only waits for
    /// the body, and may still reclaim the place when the wait runs out.
    pub count: Option<super::stream::TaskCount>,
}

impl StreamReader {
    /// Give the stream's place back now: the reader took nothing through the
    /// write deadline.
    pub(super) fn reclaim_place(&self) {
        if let Some(place) = &self.reclaim {
            place.reclaim();
        }
    }

    /// When the next heartbeat is due.
    pub(super) fn beat_due(&self) -> tokio::time::Instant {
        self.limits.next_beat().max(self.retry)
    }

    /// Nothing could be dated now: try again an interval from now. Every
    /// caller already holds room in the channel, which says the reader has
    /// drained what it was sent; the write deadline restarts too, so a long
    /// unreadable clock does not make that reader look stalled. A reader
    /// that really stalls still fills the channel and meets the deadline at
    /// its next wait for room.
    pub(super) fn defer(&mut self) {
        let now = tokio::time::Instant::now();
        self.retry = now + self.limits.interval;
        self.limits.last_send = now;
    }

    /// [`Self::recheck`], ended early when the stream must close first (the
    /// reader left, the credential ended, a stop): a check that hangs holds
    /// up none of those.
    pub(super) async fn checked(&mut self) -> Result<Check, Exit> {
        let (limits, tx, mut stop) = (self.limits, self.tx.clone(), self.stop.clone());
        race(&limits, &tx, &mut stop, false, self.recheck()).await
    }

    /// The check before every page and every heartbeat: the type is still
    /// offered under the same schemas, the caller's live view still shows
    /// it, the credential is still admitted and the source still agrees.
    pub(super) async fn recheck(&mut self) -> Check {
        // Taken before anything is read, so a change during the check shows
        // at the next frame.
        let seen = Seen::now(&self.hub, &self.name);
        let catalogue = self.hub.catalogue();
        let Some(descriptor) = catalogue.into_iter().find(|d| d.name == self.name) else {
            return Check::Close(Reason::Removed);
        };
        if let Some(feature) = self.schemas.changed(&Schemas::of(&descriptor)) {
            return Check::Close(Reason::Schema(feature));
        }
        // The credential first: an unreadable clock is no verdict, and the
        // checks below read the clock too. Some refuse on one they cannot
        // read, which must never end a stream.
        match self.admitted().await {
            AccessVerdict::Admits => {}
            AccessVerdict::Undated => return Check::Skip,
            AccessVerdict::Refuses => return Check::Close(Reason::Revoked),
        }
        let Some(visible) = self.gate.visible().await else {
            return Check::Close(Reason::Revoked);
        };
        self.caller.visible_backends = visible;
        if !self.caller.sees(&self.hub, &descriptor) {
            return Check::Close(Reason::Revoked);
        }
        let Some(source) = self.hub.source(descriptor.kind) else {
            return Check::Close(Reason::Removed);
        };
        let principal = self.caller.principal.as_deref().unwrap_or_default();
        match source
            .authorize(principal, &self.name, &self.arguments)
            .await
        {
            Ok(()) => {
                self.seen = seen;
                Check::Pass
            }
            Err(refusal) if refusal.is_clock_unreadable() => Check::Skip,
            Err(_) => Check::Close(Reason::Revoked),
        }
    }

    /// The credential's live admission: the rule a stored subscription is
    /// delivered under.
    pub(super) async fn admitted(&self) -> AccessVerdict {
        let Some(services) = self.hub.runtime.services.get() else {
            return AccessVerdict::Refuses;
        };
        services
            .admission_of(&self.caller.credential, self.backend.as_deref())
            .await
    }
}
