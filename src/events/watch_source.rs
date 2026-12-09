// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `watch.<capability>.changed` (event-sources design §2): poll a read-only
//! REST capability and emit when its answer changes. The payload carries
//! digests and the JSON pointers that changed, never values: a subscriber
//! reads the new value through the capability, under its own authorization.
//!
//! One poller per lifecycle key. A credential-free capability shares one
//! poller among every principal watching the same arguments; a credentialed
//! one runs a poller per principal, under that principal's key, and its
//! occurrences carry the key so they reach that principal alone (MIK-7811).
//!
//! The source cannot see a caller's credential at subscribe (the trait gives
//! it the principal only), so the credential checks run against the stored
//! subscription: at every fan-out, and before every poll, where a holder that
//! no longer passes is revoked before the call is made.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::fanout::SourceEvent;
use super::records::{Subscription, WatchClass};
use super::store::{Held, Judged};
use super::types::{EventDescriptor, RpcError, SourceKind, Visibility};
use super::{EventSource, EventsHub};

const PREFIX: &str = "watch.";
const SUFFIX: &str = ".changed";
/// Seconds between polls when the subscription names none.
const DEFAULT_INTERVAL: u64 = 300;
/// The floor and ceiling of `interval`, in seconds.
const MIN_INTERVAL: u64 = 60;
const MAX_INTERVAL: u64 = 3600;
/// Consecutive failed polls before a poller backs off to [`MAX_INTERVAL`].
const BACKOFF_AFTER: u32 = 5;
/// Top-level keys left out of the digest when `fields` is absent: they
/// change on every call without the answer changing.
const VOLATILE: [&str; 4] = ["timestamp", "requestId", "request_id", "generatedAt"];

/// The capability `name` watches, if it is a watch type.
fn capability_of(name: &str) -> Option<&str> {
    name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)
}

/// Whether `catalogue` could not read `name`'s capability: partial, and the
/// capability not in it. Such an absence ends nothing (MIK-8037).
fn unread(catalogue: &Catalogue, name: &str) -> bool {
    !catalogue.complete && capability_of(name).is_none_or(|c| !catalogue.present.contains(c))
}

/// `watch.<capability>.changed` for `capability`.
pub(crate) fn event_name(capability: &str) -> String {
    format!("{PREFIX}{capability}{SUFFIX}")
}

/// Whether `name` is a REST watch event type.
fn is_watch(name: &str) -> bool {
    name.starts_with(PREFIX) && name.ends_with(SUFFIX)
}

/// Whether this source keys no row because the row carries a per-user
/// observation, which neither of its keys would check. The one test both of
/// its key routes ([`EventSource::row_key`] and [`EventSource::key_of_row`])
/// apply, so they cannot drift apart.
fn carries_observation(sub: &Subscription) -> bool {
    sub.obs_basis.is_some()
}

/// A poller's lifecycle key: the principal it runs for (none when shared),
/// the event name and the arguments. Serialized with sorted keys and every
/// integer kept, so arguments differing past 2^53 are two pollers.
fn poll_key(principal: Option<&str>, name: &str, arguments: &Value) -> String {
    match principal {
        Some(principal) => json!([principal, name, arguments]),
        None => json!([name, arguments]),
    }
    .to_string()
}

/// The holder a stored row polls as: its API key, unless it is a legacy
/// row whose bare key name binds no secret.
fn holder_of(row: &Subscription) -> Option<Holder> {
    let api_key = row
        .api_key
        .clone()
        .filter(|_| row.legacy_api_key_name.is_none())?;
    Some(Holder {
        principal: row.principal.clone(),
        api_key,
    })
}

impl WatchClass {
    /// The principal a poller keys on: named only for a keyed watch.
    fn principal_for(self, principal: &str) -> Option<&str> {
        (self == WatchClass::Keyed).then_some(principal)
    }
}

/// A running poller and the principal that opened it, against whose cap it
/// counts (shared or not). Stopped by its flag, not aborted: the stop can
/// come from inside the poller's own task (it revoked its last holder), and
/// an abort there would cut short the core's lifecycle bookkeeping it is
/// running. A poller that ends on its own sets the flag too.
struct Poller {
    stop: Arc<AtomicBool>,
    owner: String,
}

/// The running pollers by key, shared with each poller so a retiring one
/// takes its own entry out (MIK-8179 STARTED.3).
type Pollers = Arc<parking_lot::Mutex<HashMap<String, Poller>>>;

/// The REST capability watch source.
pub(crate) struct WatchSource {
    hub: Weak<EventsHub>,
    host: Arc<dyn WatchHost>,
    max_pollers: usize,
    max_per_principal: usize,
    pollers: Pollers,
}

impl WatchSource {
    pub(crate) fn new(hub: &Arc<EventsHub>, host: Arc<dyn WatchHost>) -> Self {
        Self {
            hub: Arc::downgrade(hub),
            host,
            max_pollers: hub.config.watch.max_pollers,
            max_per_principal: hub.config.watch.max_pollers_per_principal,
            pollers: Arc::default(),
        }
    }

    /// The watchable target named `name`: read-only now. A target that left
    /// the catalogue or was reclassified is `None`.
    fn target(&self, name: &str) -> Option<Target> {
        self.host
            .targets()
            .into_iter()
            .find(|t| t.read_only && event_name(&t.capability) == name)
    }
}

#[async_trait::async_trait]
impl EventSource for WatchSource {
    fn kind(&self) -> SourceKind {
        SourceKind::RestWatch
    }

    fn descriptors(&self) -> Vec<EventDescriptor> {
        self.host
            .targets()
            .into_iter()
            .filter(|t| t.read_only)
            .map(|t| EventDescriptor {
                name: event_name(&t.capability),
                description: format!(
                    "The answer of the read-only capability {} changed. Polled every \
                     `interval` seconds (default {DEFAULT_INTERVAL}, {MIN_INTERVAL} to \
                     {MAX_INTERVAL}). Name `fields` (JSON pointers) to ignore parts that change \
                     on every call; without them the top-level keys {} are ignored. The \
                     payload names what changed, never the values: read them with the \
                     capability itself.",
                    t.capability,
                    VOLATILE.join(", "),
                ),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "arguments": t.input_schema,
                        "interval": {"type": "integer", "minimum": MIN_INTERVAL,
                                     "maximum": MAX_INTERVAL, "default": DEFAULT_INTERVAL},
                        "fields": {"type": "array", "items": {"type": "string"}},
                    },
                    "additionalProperties": false,
                }),
                payload_schema: json!({
                    "type": "object",
                    "properties": {
                        "capability": {"type": "string"},
                        "changed": {"type": "array", "items": {"type": "string"}},
                        "digest_before": {"type": "string"},
                        "digest_after": {"type": "string"},
                        "observed_at": {"type": "string"},
                    },
                    "additionalProperties": false,
                }),
                scope: Visibility::Backend(t.backend),
                kind: SourceKind::RestWatch,
            })
            .collect()
    }

    fn offers(&self, name: &str) -> bool {
        is_watch(name) && self.target(name).is_some()
    }

    /// The capability must still be watchable and the options valid. Where
    /// the principal already holds rows (every fan-out), each must still have
    /// a live API key that may invoke the capability; at subscribe no row
    /// exists yet, and the first poll judges the new one before any call.
    async fn authorize(
        &self,
        principal: &str,
        name: &str,
        arguments: &Value,
    ) -> Result<(), RpcError> {
        let catalogue = self.host.catalogue();
        let Some(target) = catalogue
            .targets
            .iter()
            .find(|t| t.read_only && event_name(&t.capability) == name)
            .cloned()
        else {
            // No catalogue read revokes a watch (MIK-8122): its poller holds
            // it, and this occurrence is skipped.
            return Err(RpcError::not_found());
        };
        // Refused at subscribe; at fan-out any code but FORBIDDEN only skips the
        // occurrence, so this never revokes (MIK-8122).
        if target.credential == CredentialUse::Account {
            return Err(RpcError {
                code: super::types::UNSUPPORTED,
                message: "Unsupported",
                data: Some(json!({"feature": "watch", "reason": "account_credential"})),
            });
        }
        options(arguments)?;
        let Some(hub) = self.hub.upgrade() else {
            return Err(RpcError::internal());
        };
        // ponytail: scans the store per check; an index by principal is the
        // upgrade if many watch rows make fan-out measurable.
        // Undated, never an empty row set the holder check passes (MIK-8202).
        let Ok(now) = crate::clock::utc_now() else {
            return Err(RpcError::clock_unreadable());
        };
        let rows = Self::rows(&hub, principal, name, arguments, now);
        if rows
            .iter()
            .any(|row| self.holder(row, &target, now).is_none())
        {
            // The key is judged against the capability's current definition,
            // which a mid-write read can change: skip, keep (MIK-8122). A
            // revoked credential is revoked at fan-out before this check.
            return Err(RpcError::not_found());
        }
        Ok(())
    }

    fn matches(
        &self,
        principal: &str,
        arguments: &Value,
        event: &SourceEvent,
        now: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        event
            .lifecycle_key
            .as_deref()
            .is_some_and(|key| self.lifecycle_key(principal, &event.name, arguments, now) == key)
    }

    /// Shared across principals for a credential-free capability; per
    /// principal otherwise, so one principal's credential never answers for
    /// another's subscription.
    fn lifecycle_key(
        &self,
        principal: &str,
        name: &str,
        arguments: &Value,
        now: chrono::DateTime<chrono::Utc>,
    ) -> String {
        let class = self.class_for(principal, name, arguments, now);
        poll_key(class.principal_for(principal), name, arguments)
    }

    /// The default key, refused to a row carrying a per-user observation, as
    /// [`Self::row_key`] refuses it: once the capability is offered, a key
    /// comes from here, and the observation would go unchecked.
    fn key_of_row(&self, sub: &Subscription, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
        if carries_observation(sub) {
            return None;
        }
        Some(self.lifecycle_key(&sub.principal, &sub.name, &sub.arguments, now))
    }

    fn row_key(&self, sub: &Subscription) -> Option<String> {
        // A row carrying a per-user observation is not this route's to key:
        // its observation would go unchecked here.
        if !is_watch(&sub.name) || carries_observation(sub) {
            return None;
        }
        // A row with no recorded class has no key until a catalogue read
        // names its class: a guess would key it under the wrong class for
        // good (MIK-8151).
        let class = sub.watch_class.or_else(|| self.watch_class(&sub.name))?;
        let alone = class.principal_for(sub.principal.as_str());
        Some(poll_key(alone, &sub.name, &sub.arguments))
    }

    fn pin_rows(&self, store: &super::store::Store) {
        self.pin_classes(store);
    }

    fn watch_class(&self, name: &str) -> Option<WatchClass> {
        self.target(name).as_ref().and_then(class_of_target)
    }

    async fn on_first_subscriber(
        &self,
        key: &str,
        principal: &str,
        name: &str,
        arguments: &Value,
    ) -> Result<(), RpcError> {
        // The key carries its class (a keyed key names its principal), and a
        // stored row's key is its own class's: a held watch restarts under
        // its own class whatever the catalogue says now (MIK-8122).
        let class = if key == poll_key(None, name, arguments) {
            WatchClass::Free
        } else {
            WatchClass::Keyed
        };
        let options = options(arguments)?;
        let mut pollers = self.pollers.lock();
        // An entry whose poller ended on its own is replaced, not joined.
        pollers.retain(|_, p| !p.stop.load(Ordering::Acquire));
        if pollers.contains_key(key) {
            return Ok(());
        }
        if pollers.len() >= self.max_pollers {
            return Err(RpcError::exhausted("watch_pollers", Some(self.max_pollers)));
        }
        if pollers.values().filter(|p| p.owner == principal).count() >= self.max_per_principal {
            return Err(RpcError::exhausted(
                "watch_pollers_per_principal",
                Some(self.max_per_principal),
            ));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let run = Run {
            stop: Arc::clone(&stop),
            pollers: Arc::downgrade(&self.pollers),
            hub: self.hub.clone(),
            host: Arc::clone(&self.host),
            key: key.to_owned(),
            name: name.to_owned(),
            options,
            charge: Charge::of(class),
        };
        pollers.insert(
            key.to_owned(),
            Poller {
                stop: {
                    tokio::spawn(run.forever());
                    stop
                },
                owner: principal.to_owned(),
            },
        );
        Ok(())
    }

    async fn on_last_subscriber(&self, key: &str) {
        if let Some(poller) = self.pollers.lock().remove(key) {
            poller.stop.store(true, Ordering::Release);
        }
    }
}

/// What one poll came to.
enum Step {
    Polled,
    Failed,
    /// The capability left, or no holder may poll it: the poller ends.
    Stop,
}

/// One poller's loop.
struct Run {
    /// Set when the last subscription for the key went away.
    stop: Arc<AtomicBool>,
    pollers: Weak<parking_lot::Mutex<HashMap<String, Poller>>>,
    hub: Weak<EventsHub>,
    host: Arc<dyn WatchHost>,
    key: String,
    name: String,
    options: Options,
    charge: Charge,
}

/// `base` stretched by up to a tenth, so pollers started together do not stay
/// in step. Never shrunk: two polls stay at least the interval apart, so the
/// 60 s floor holds for the polls, not only the setting.
fn jitter(base: Duration) -> Duration {
    #[allow(clippy::disallowed_methods, reason = "jitter: poll start spread")]
    let spread = rand::random::<f64>();
    base.mul_f64(1.0 + spread / 10.0)
}

impl Run {
    async fn forever(self) {
        self.poll_until_stopped().await;
        self.stop.store(true, Ordering::Release);
    }

    async fn poll_until_stopped(&self) {
        let mut wait = jitter(Duration::from_secs(2));
        let mut last = None;
        let mut failures = 0_u32;
        loop {
            tokio::time::sleep(wait).await;
            if self.stop.load(Ordering::Acquire) {
                return;
            }
            let Some(hub) = self.hub.upgrade() else {
                return;
            };
            wait = match self.once(&hub, &mut last).await {
                Step::Stop => return,
                Step::Polled => {
                    failures = 0;
                    jitter(self.options.interval)
                }
                Step::Failed => {
                    failures += 1;
                    if failures == BACKOFF_AFTER {
                        self.audit_backoff(&hub, failures).await;
                    }
                    if failures >= BACKOFF_AFTER {
                        jitter(Duration::from_secs(MAX_INTERVAL))
                    } else {
                        jitter(self.options.interval)
                    }
                }
            };
        }
    }

    /// The lifecycle key a row holds under this poller's sharing rule.
    fn key_of(&self, row: &Subscription) -> String {
        let alone = (self.charge == Charge::Holder).then_some(row.principal.as_str());
        poll_key(alone, &row.name, &row.arguments)
    }

    /// No holder is left: retire the key under the lock a subscribe commits
    /// under, so the next subscribe starts a fresh poller instead of finding
    /// the key started with nothing polling. A holder that committed while
    /// this poll read the store joined the key: the poller goes on.
    async fn retire(&self, hub: &EventsHub, now: chrono::DateTime<chrono::Utc>) -> Step {
        let mut started = hub.lifecycle.lock().await;
        if !self.holders(hub, now).is_empty() {
            return Step::Polled;
        }
        started.remove(&(SourceKind::RestWatch, self.key.clone()));
        self.stop.store(true, Ordering::Release);
        if let Some(pollers) = self.pollers.upgrade() {
            let mut pollers = pollers.lock();
            if pollers
                .get(&self.key)
                .is_some_and(|p| Arc::ptr_eq(&p.stop, &self.stop))
            {
                pollers.remove(&self.key);
            }
        }
        Step::Stop
    }

    /// The watched target and the catalogue generation it was read at, or
    /// `Polled` when there is nothing to call this poll: the catalogue is
    /// unread, or written since the read, or the capability is not watchable
    /// under this poller's class. In that last case this poller's rows are
    /// held, never withdrawn (MIK-8122); once the capability is watchable
    /// again they resume in the same poll.
    fn watched(&self, hub: &Arc<EventsHub>) -> Result<(Target, u64), Step> {
        // The classification is re-read every poll (MIK-7216.IDEM.1): a
        // capability removed, reclassified as side-effecting, or moved to
        // another credential class (a shared poller never calls under one
        // sharer's credential) is not called for.
        let watchable = |t: &Target| {
            t.read_only
                && event_name(&t.capability) == self.name
                && t.credential != CredentialUse::Account
                && (t.credential == CredentialUse::Free) == (self.charge == Charge::Global)
        };
        let read = self.host.catalogue();
        // A partial catalogue that could not read the capability decides
        // nothing; nor does one a write may have undone (MIK-8037).
        if let Some(target) = read.targets.iter().find(|&t| watchable(t)).cloned() {
            self.judge_rows(hub, None);
            return Ok((target, read.generation));
        }
        if unread(&read, &self.name) || self.host.catalogue_generation() != read.generation {
            return Err(Step::Polled);
        }
        self.judge_rows(hub, Some(&self.why_not_watchable(&read)));
        Err(Step::Polled)
    }

    async fn once(
        &self,
        hub: &Arc<EventsHub>,
        last: &mut Option<(BTreeMap<String, Value>, String)>,
    ) -> Step {
        let (target, generation) = match self.watched(hub) {
            Ok(found) => found,
            Err(step) => return step,
        };
        // No lease is judged on a clock before 1970: the poll is skipped,
        // nothing is called for and the poller is not retired (MIK-8202).
        let Ok(now) = crate::clock::utc_now() else {
            return Step::Polled;
        };
        let rows = self.holders(hub, now);
        let Some(services) = hub.runtime.services.get().cloned() else {
            return Step::Failed;
        };
        let mut chosen = None;
        let mut denied = Vec::new();
        let mut skipped = false;
        for row in rows {
            let passes = match services
                .admission(&row, Some(target.backend.as_str()))
                .await
            {
                super::services::AccessVerdict::Admits => true,
                super::services::AccessVerdict::Refuses => false,
                // The refusal may be the clock's: kept, not called for, and
                // judged again next poll; the poller is not retired (MIK-8202).
                super::services::AccessVerdict::Undated => {
                    skipped = true;
                    continue;
                }
            };
            // A refused credential, or no key to call with, revokes. A key
            // the current capability definition refuses is about the
            // catalogue, which a mid-write read can change: kept, skipped,
            // and judged again next poll (MIK-8122).
            let Some(holder) = passes.then(|| holder_of(&row)).flatten() else {
                denied.push(row);
                continue;
            };
            if !self.host.may_invoke(&holder, &target, now) {
                skipped = true;
            } else if chosen.is_none() {
                chosen = Some(holder);
            }
        }
        if !denied.is_empty() {
            // A reload since the read may be the denial's cause (the
            // capability gone from the live catalogue): nothing is revoked
            // or called, and the next poll decides afresh (MIK-8037).
            if self.host.catalogue_generation() != generation {
                return Step::Polled;
            }
            // Revoked before any call is made for them.
            for row in &denied {
                hub.revoke(row).await;
            }
        }
        let Some(holder) = chosen else {
            // Kept rows keep the poller: it retires only with no live row.
            return if skipped {
                Step::Polled
            } else {
                self.retire(hub, now).await
            };
        };
        let Ok(value) = self
            .host
            .poll(&holder, &target, &self.options.arguments, self.charge)
            .await
        else {
            return Step::Failed;
        };
        let after = projection(&value, self.options.fields.as_deref());
        let digest_after = digest(&after);
        if let Some((before, digest_before)) = last.as_ref()
            && *digest_before != digest_after
        {
            #[allow(
                clippy::disallowed_methods,
                reason = "id: a fresh upstream id per watch transition"
            )]
            let upstream_id = hex::encode(rand::random::<[u8; 16]>());
            hub.emit(SourceEvent {
                kind: SourceKind::RestWatch,
                name: self.name.clone(),
                backend: target.backend.clone(),
                scope: Visibility::Backend(target.backend.clone()),
                owner: None,
                // A fresh id per transition: a flap A->B->A is three
                // occurrences, and a restarted poller repeats none.
                upstream_id,
                occurred_at: now,
                data: json!({
                    "capability": target.capability,
                    "changed": changed(before, &after),
                    "digest_before": digest_before,
                    "digest_after": digest_after,
                    "observed_at": now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                }),
                lifecycle_key: Some(self.key.clone()),
                fence: None,
            });
        }
        *last = Some((after, digest_after));
        Step::Polled
    }

    /// One governance record when a poller backs off: a poll failure is not
    /// an event, but a poller that stopped answering is worth a trace.
    async fn audit_backoff(&self, hub: &EventsHub, failures: u32) {
        let Some(log) = hub.runtime.services.get().and_then(|s| s.audit.clone()) else {
            return;
        };
        let mut fields = Map::new();
        fields.insert("action".into(), "events.watch_backoff".into());
        crate::clock::stamp_audit_row(&mut fields);
        fields.insert("event_name".into(), self.name.clone().into());
        fields.insert("failures".into(), failures.into());
        let envelope = crate::security::audit::AuditEnvelope::gateway();
        let written = log
            .append_bounded(move |log| log.append_event(fields, &envelope).map(|_| ()))
            .await;
        if let Err(error) = written {
            tracing::warn!(%error, "events: watch backoff audit record not written");
        }
    }
}

impl EventsHub {
    /// Offer `watch.<capability>.changed` for the read-only capabilities
    /// `host` lists.
    pub(crate) fn install_watch_source(self: &Arc<Self>, host: Arc<dyn WatchHost>) {
        self.register_source(Arc::new(WatchSource::new(self, host)));
    }
}

mod host;
pub(crate) use host::{Catalogue, Charge, CredentialUse, Holder, PollFailed, Target, WatchHost};

mod shape;
use shape::{Options, changed, digest, options, projection};

mod hold;
use hold::class_of_target;

mod live;

#[cfg(tp5)]
#[cfg(test)]
#[path = "watch_source_tests.rs"]
mod tests;
