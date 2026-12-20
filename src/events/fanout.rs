// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Fan-out (design §3.2 steps 2-6): each source occurrence is matched to
//! live subscriptions, access is re-checked now, the body is built once and
//! scanned, and one outbox record per subscription is written.

use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::EventsHub;
use super::outbox::{DeadReason, Enqueued, OutboxRecord, OutboxState};
use super::records::Subscription;
use super::services::{AccessVerdict, Scan, Services, Subject};
use super::types::{SourceKind, Visibility};

/// The draft's SHOULD ceiling on a delivery body (design §6.5).
pub(crate) const MAX_BODY: usize = 262_144;

/// One occurrence from a source.
#[derive(Debug, Clone)]
pub(crate) struct SourceEvent {
    pub kind: SourceKind,
    pub name: String,
    /// The backend whose visibility gates the occurrence.
    pub backend: String,
    /// Who may receive this occurrence: a backend's callers, or the owner.
    pub scope: Visibility,
    /// The owner's digest, for sources whose occurrences belong to one owner;
    /// carried so fan-out needs no read of the record the source describes.
    pub owner: Option<String>,
    /// Stable per occurrence (design §3.6).
    pub upstream_id: String,
    pub occurred_at: DateTime<Utc>,
    pub data: Value,
    /// Set by a source whose upstream work is per lifecycle key (a
    /// credentialed watch): the occurrence then reaches only subscriptions
    /// holding this key (design §4, MIK-7811). The core enforces key
    /// equality only; a source whose work runs under one principal's
    /// credential must put that principal in its `lifecycle_key`, computed
    /// from the same canonical arguments on both sides.
    pub lifecycle_key: Option<String>,
    /// The fence binding of the vault grant the per-user listener run that
    /// observed this occurrence was fixed on; stamped into each record, so
    /// one observed under a grant that has since moved is never delivered.
    /// `None` from every other source.
    pub fence: Option<String>,
}

/// `evt_` + 32 hex of SHA-256 over kind, upstream id and the subscription's
/// handle (its keyed alias, MIK-8697):
/// stable across retries and restarts, distinct per subscription.
pub(crate) fn event_id(kind: SourceKind, upstream_id: &str, handle: &str) -> String {
    let digest = crate::hashing::sha256_hex_chunks(
        [kind.as_str(), upstream_id, handle]
            .into_iter()
            .flat_map(|part| [part.as_bytes(), &[0_u8][..]]),
    );
    format!("evt_{}", &digest[..32])
}

/// The `_meta` key the gateway's provenance receipt rides under: inside the
/// signed body, outside `payloadSchema` (design §3.6).
const PROVENANCE_KEY: &str = "io.github.mikkoparkkola/provenance";

/// Whether every configured capability directory was read by the startup
/// scan. A partial scan builds a partial catalogue, which proves nothing about
/// a route's absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogueScan {
    Complete,
    Partial,
}

/// The delivery body: exactly the protocol fields, the source's data and
/// the provenance receipt in `_meta`.
pub(crate) fn body(event_id: &str, event: &SourceEvent, data: &Value, receipt: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "eventId": event_id,
        "name": event.name,
        "timestamp": event.occurred_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "data": data,
        "cursor": null,
        "_meta": { PROVENANCE_KEY: receipt },
    }))
    .unwrap_or_default()
}

/// What `data` names before redaction, wrapped as the delivered envelope
/// carries it, and the `arg_keys` it was taken under: the capture a webhook
/// record and a tap reader share.
pub(super) fn attributed(
    services: &Services,
    data: &Value,
) -> (
    Option<crate::security::tenant_reads::ReadAttribution>,
    Vec<String>,
) {
    let attribution = services.attribute(&json!({ "data": data }));
    (attribution, services.attribution_keys())
}

/// Scan `data` for `principal`, redacting in place, and build the delivery
/// body: the one path a webhook record and a poll or stream reader share.
pub(super) fn rendered(
    services: &Services,
    event: &SourceEvent,
    event_id: &str,
    principal: &str,
    data: &mut Value,
    now: DateTime<Utc>,
) -> (Scan, Vec<u8>) {
    let scan = services.scan(
        data,
        &Subject {
            event_id,
            principal,
            backend: &event.backend,
            name: &event.name,
        },
    );
    let receipt = services.provenance(&event.backend, &event.name, now);
    (scan, body(event_id, event, data, &receipt))
}

impl EventsHub {
    /// Fan one occurrence out to every matching subscription.
    pub(super) async fn fan_out(self: &Arc<Self>, services: &Services, event: &SourceEvent) {
        // Only the gateway signs an ended notice.
        if event.name == super::outbox::ENDED_NAME {
            return;
        }
        let Some(source) = self.source(event.kind) else {
            return;
        };
        // Kept for poll and stream readers whether or not any subscription
        // matches; needs no clock.
        // MUTANT (proof only, never merged): after any forced stream abort no
        // occurrence reaches a reader; heartbeats go on.
        #[cfg(test)]
        if !self.stream_aborts_pending().is_empty() {
            return;
        }
        self.tap_record(source.as_ref(), event);
        // One reading judges every lease. A clock before 1970 reads none live:
        // nothing is delivered on a lease it cannot date, and the occurrence
        // is counted as a clock drop (MIK-8202).
        let Ok(now) = crate::clock::utc_now() else {
            self.count_clock_drop();
            return;
        };
        // Matched under the catalogue gate a route refresh holds while it
        // swaps the routes and judges the held set: no match against new
        // routes reaches a subscription they hold (MIK-8076). No I/O and no
        // await under it.
        let matching: Vec<Subscription> = {
            let _gate = self.catalogue_lock();
            self.store
                .subscriptions()
                .into_iter()
                .filter(|s| s.name == event.name && s.live(now))
                .filter(|s| self.store.held(&s.id).is_none())
                // A keyed occurrence belongs to its key's holders alone (MIK-7811).
                .filter(|s| {
                    // A row's own key first: a held watch keeps its class's
                    // key whatever the catalogue says now (MIK-8122).
                    match event.lifecycle_key.as_deref() {
                        // An unkeyed occurrence never reaches a row observed
                        // as one subscriber.
                        None => s.obs_basis.is_none(),
                        Some(key) => {
                            source
                                .row_key(s)
                                .or_else(|| source.key_of_row(s, now))
                                .as_deref()
                                == Some(key)
                        }
                    }
                })
                .filter(|s| source.matches(&s.principal, &s.arguments, event, now))
                .collect()
        };
        for sub in matching {
            match services.admission(&sub, event.scope.grant_backend()).await {
                AccessVerdict::Admits => {}
                // The refusal may be the clock's: the row is kept and this
                // occurrence, which cannot be dated, is dropped (MIK-8202).
                AccessVerdict::Undated => {
                    self.count_clock_drop();
                    continue;
                }
                AccessVerdict::Refuses => {
                    self.revoke(&sub).await;
                    continue;
                }
            }
            // An occurrence that carries its owner was authorized where it was
            // made: the record it describes may be gone (an expired task).
            if event.owner.is_some() {
                self.offer(services, event, &sub, now).await;
                continue;
            }
            match source.authorize_row(&sub).await {
                Ok(()) => {}
                // The source no longer lets the principal hold this: the
                // subscription ends, so its upstream work can stop.
                Err(refusal) if refusal.code == super::types::FORBIDDEN => {
                    self.revoke(&sub).await;
                    continue;
                }
                // The source could not judge on this clock: the row is kept
                // and this occurrence dropped and counted (MIK-8202).
                Err(refusal) if refusal.is_clock_unreadable() => {
                    self.count_clock_drop();
                    continue;
                }
                // Anything else (a store hiccup) skips this occurrence only.
                Err(_) => continue,
            }
            self.offer(services, event, &sub, now).await;
        }
        self.runtime.wake.notify_one();
    }

    /// Build, scan and write one subscription's record.
    /// `now` is the fan-out's one reading: it dates the provenance receipt,
    /// the record and any burial (MIK-8202).
    async fn offer(
        self: &Arc<Self>,
        services: &Services,
        event: &SourceEvent,
        sub: &Subscription,
        now: DateTime<Utc>,
    ) {
        // What the row is observed under now, stamped so its send can check
        // it still is; a row that cannot be observed gets none.
        let Ok(observed) = self.observed_now(sub, &services.live.get(), event.fence.as_deref())
        else {
            return;
        };
        // From the alias, so the eventId names no stored id (MIK-8697 §14.2).
        let id = event_id(event.kind, &event.upstream_id, &services.alias(&sub.id));
        let mut data = event.data.clone();
        // Attribution before redaction (MIN.2 row E1): what the source named.
        let tenants = services.tenants(&data);
        // Wrapped as the delivered envelope carries it, so an `arg_keys` entry
        // named `data` still binds the value to its key.
        let (attribution, attribution_keys) = attributed(services, &data);
        let (scan, bytes) = rendered(services, event, &id, &sub.principal, &mut data, now);
        let firewall = services.firewall_verdict(scan, data != event.data);
        let record = OutboxRecord {
            v: 1,
            event_id: id,
            subscription_id: sub.id.clone(),
            name: event.name.clone(),
            backend: event.backend.clone(),
            // Asks no backend grant at delivery: owner and operator events
            // are authorized by their source, not by a backend's grant.
            owner_scoped: event.scope.grant_backend().is_none(),
            callback_host: super::outbox::callback_host_of(&sub.url),
            tenants,
            attribution,
            attribution_keys,
            firewall: Some(firewall.to_owned()),
            body_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            attempt: 0,
            unsent: 0,
            next_attempt_at: now,
            first_attempt_at: None,
            created_at: now,
            state: OutboxState::Pending,
            last_status: None,
            dead_as: None,
            replayed: false,
            observed,
            ended_incarnation: None,
        };
        let refusal = if scan == Scan::Block {
            Some(DeadReason::FirewallBlocked)
        } else if bytes.len() > MAX_BODY {
            Some(DeadReason::TooLarge)
        } else {
            None
        };
        if let Some(reason) = refusal {
            let policy = self.dead_policy();
            let buried = record.clone();
            // Receipt order, as in the worker's burials: see `receipts`.
            let _ordered = self.receipts.lock().await;
            let settled = self
                .blocking(move |store| store.dead_letter(record, reason, now, policy))
                .await;
            let (evicted, receipt) = settled.map_or((Vec::new(), false), |s| (s.evicted, s.buried));
            if receipt {
                self.dead_lettered(services, &buried, reason).await;
            }
            services.audit_evictions(evicted).await;
            return;
        }
        let caps = self.outbox_caps();
        match self
            .blocking(move |store| store.enqueue(record, caps))
            .await
        {
            Some(Enqueued::Written | Enqueued::NoSubscription) => {}
            Some(dropped) => {
                self.runtime.count_drop();
                tracing::warn!(?dropped, subscription = %services.alias(&sub.id), "events: outbox full, occurrence dropped");
            }
            None => self.runtime.count_drop(),
        }
    }

    /// Delete every subscription to an event type a reload removed; their
    /// pending records go with them (design §9). Synchronous, inside the
    /// reload, so a later reload that restores the type cannot interleave.
    /// `false` when a subscription could not be removed.
    pub(crate) fn withdraw(&self, names: &[String]) -> bool {
        self.tap.withdraw(names);
        let judged: Vec<Subscription> = self
            .store
            .subscriptions()
            .into_iter()
            .filter(|sub| names.contains(&sub.name))
            .collect();
        self.withdraw_rows(&judged)
    }

    /// Delete each judged row. A row written since (a delivery status, a
    /// hold stamp) is the same subscription and still goes; a row re-made
    /// under the same id (a new grant, a new incarnation) is left to the
    /// cause that made it (design r3 G3). `false` when a subscription could not be removed.
    pub(crate) fn withdraw_rows(&self, judged: &[Subscription]) -> bool {
        let tail = super::tail_policy(&self.config);
        // A commanded removal: it happens on any clock (MIK-8202).
        let now = crate::clock::utc_now();
        #[cfg(test)]
        self.before_withdraw.pause_blocking();
        let mut all_removed = true;
        for sub in judged {
            let incarnation = sub.incarnation;
            if let Err(error) = self
                .store
                .remove_where(&sub.id, now, tail, |row| row.incarnation == incarnation)
            {
                tracing::warn!(%error, "events: withdrawn subscription not removed");
                all_removed = false;
            }
        }
        all_removed
    }

    /// Once the startup capability scan has registered the webhook routes:
    /// withdraw the subscriptions of backends removed while the gateway was
    /// down (MIK-7803), hold the webhook subscriptions the routes do not offer
    /// or serve (MIK-8057; nothing is sent to them, nothing deleted), and let
    /// the worker start. `false`, with the worker still held, when a removal
    /// failed: the caller retries.
    #[cfg(test)]
    pub(crate) fn reconcile_catalogue(&self, scan: CatalogueScan) -> bool {
        self.reconcile_catalogue_after(&|| scan)
    }

    /// [`Self::reconcile_catalogue`], with the scan given by `refresh`, run
    /// under the same catalogue gate first: the startup refresh of the
    /// webhook routes and the withdraw decision share one hold, so no other
    /// refresh lands between them (MIK-7944). A capability catalogue swap is
    /// not held off by this gate (MIK-8027).
    pub(crate) fn reconcile_catalogue_after(&self, refresh: &dyn Fn() -> CatalogueScan) -> bool {
        // Held through the snapshot and the withdrawal, so a capability reload
        // cannot restore a route in between and lose its subscriptions.
        let gate = self.catalogue_lock();
        let scan = refresh();
        // With webhooks off no route can come back, so a partial capability
        // scan proves nothing about them: their catalogue is complete (empty).
        let webhooks_on = self
            .sources
            .read()
            .iter()
            .any(|source| source.kind() == SourceKind::Webhook);
        // Backends are registered before the hub starts, so their catalogue is
        // complete whatever the capability scan did: a backend removed while
        // the gateway was down takes its subscriptions with it (MIK-7803).
        let judge = |_epoch: u64| {
            let offered = self.offered_names();
            self.withdraw(&self.absent_backend_names(&offered))
        };
        // Snapshot and withdraw under the registry's membership read guard,
        // which every register and remove takes for writing: no backend added
        // between them loses its rows (MIK-7897 LIFE.2). Order: catalogue gate,
        // then membership; the registry never takes the catalogue gate.
        #[allow(
            clippy::disallowed_methods,
            reason = "Background: the events source watches backends; no caller request"
        )]
        let withdrawn = match self.runtime.backends.get() {
            Some(registry) => registry.with_membership(judge),
            None => judge(0),
        };
        if !withdrawn {
            return false;
        }
        if !webhooks_on {
            // No route can be offered: every webhook row is held until it
            // lapses (MIK-8057).
            self.hold_unserved(&std::collections::BTreeMap::new());
        }
        let partial = scan == CatalogueScan::Partial && webhooks_on;
        let held = self.store.held_listing();
        let released = self.release_worker();
        // Logged once the catalogue gate is released.
        drop(gate);
        if partial {
            tracing::warn!(
                "events: the startup catalogue is partial (a capability directory could not \
                 be read) or its webhook refresh was refused; webhook subscriptions it does \
                 not serve are held, and resume when a reload serves them"
            );
        }
        if !held.is_empty() {
            let types: Vec<(&str, usize)> =
                held.iter().map(|t| (t.name.as_str(), t.count)).collect();
            tracing::info!(
                ?types,
                "events: webhook subscriptions held: their type is not offered or served now"
            );
        }
        released
    }

    /// Run [`Self::reconcile_catalogue_after`] until it succeeds, on the
    /// blocking pool, waiting `retry` between attempts; each attempt refreshes
    /// and recomputes from the stored state. Every failed attempt is
    /// logged, a join error with its cause: a retry that fails silently
    /// cannot be diagnosed (MIK-7891). `pass` names the startup pass in
    /// those logs, so a stuck deferred withdraw reads apart from the first
    /// pass (MIK-8027).
    pub(crate) async fn reconcile_until_done(
        self: &Arc<Self>,
        pass: &'static str,
        refresh: Arc<dyn Fn() -> CatalogueScan + Send + Sync>,
        retry: std::time::Duration,
    ) {
        for attempt in 1_u64.. {
            let (hub, refresh) = (Arc::clone(self), Arc::clone(&refresh));
            match tokio::task::spawn_blocking(move || hub.reconcile_catalogue_after(&*refresh))
                .await
            {
                Ok(true) => return,
                Ok(false) => tracing::warn!(
                    pass,
                    attempt,
                    retry_secs = retry.as_secs(),
                    "events: startup reconcile could not remove a stale subscription \
                     (cause in the preceding log line); the worker stays held, retrying"
                ),
                Err(error) => tracing::warn!(
                    pass,
                    attempt,
                    %error,
                    "events: startup reconcile task failed; the worker stays held, retrying"
                ),
            }
            tokio::time::sleep(retry).await;
        }
    }

    /// Stored `backend.<x>.<kind>` names whose backend `x` is gone. A backend
    /// always offers `tools_changed`, so its absence is the test; the upstream
    /// kinds depend on a listener that is not up yet at startup and are not
    /// judged by themselves.
    fn absent_backend_names(&self, offered: &std::collections::HashSet<String>) -> Vec<String> {
        self.store
            .subscriptions()
            .into_iter()
            .map(|sub| sub.name)
            .filter(|name| {
                name.strip_prefix(super::backend_source::NAME_PREFIX)
                    .and_then(|rest| rest.rsplit_once('.'))
                    .is_some_and(|(backend, _kind)| {
                        !offered.contains(&format!("backend.{backend}.tools_changed"))
                    })
            })
            .collect()
    }

    /// Reconciliation is over: the delivery worker may start.
    fn release_worker(&self) -> bool {
        self.runtime
            .reconciled
            .store(true, std::sync::atomic::Ordering::Release);
        self.runtime.wake.notify_one();
        true
    }

    /// Under the catalogue gate the caller holds: re-register the webhook
    /// routes of `capabilities` ([`super::reload::refresh_webhooks`]), then
    /// hold every stored webhook subscription they do not offer or serve and
    /// resume every one they serve again (MIK-8057, MIK-8076). Nothing is
    /// deleted.
    ///
    /// # Errors
    /// The live event type the reload would narrow (T52); the routes stay
    /// as they were, and the stored rows are judged against them.
    pub(crate) fn refresh_webhooks(
        &self,
        registry: &Arc<parking_lot::RwLock<crate::gateway::WebhookRegistry>>,
        capabilities: &[crate::capability::CapabilityDefinition],
    ) -> Result<(), String> {
        // What the catalogue offered before the refresh: a type it removes
        // is withdrawn from the tap even before its first insert lands.
        let before = self.offered_names();
        match super::reload::refresh_webhooks(registry, capabilities) {
            Ok(shapes) => {
                self.hold_unserved(&shapes);
                // A type the refresh removed loses its tap ring, so offering
                // it again cannot revive its old history or cursors.
                self.tap_prune(&before);
                Ok(())
            }
            // The routes left live may be ones no row was judged against yet,
            // as when a startup scan registered them: judge against those.
            Err(narrowed) => {
                self.hold_unserved(&super::reload::live_shapes(registry));
                Err(narrowed)
            }
        }
    }

    /// Judge every stored webhook subscription against `shapes`; a stamp
    /// that could not be written is logged and written by the next refresh.
    fn hold_unserved(&self, shapes: &std::collections::BTreeMap<String, super::reload::Shape>) {
        let judge = |sub: &Subscription| super::reload::judge(sub, shapes);
        if let Err(error) =
            self.store
                .apply_holds(&judge, crate::clock::utc_now(), self.hold_bound())
        {
            tracing::warn!(%error, "events: a held subscription's stamp was not written; retried at the next refresh");
        }
        // A held row keeps no key, a resumed one gets its key back (design
        // r3 K rule), without waiting for the sweep.
        self.reconcile_keys_soon(super::types::SourceKind::Webhook);
    }

    /// The longest a hold keeps a row: the maximum lease.
    pub(super) fn hold_bound(&self) -> chrono::Duration {
        chrono::Duration::from_std(self.config.max_ttl)
            .unwrap_or(crate::duration_bound::delta!(days, 1))
    }

    /// Serializes startup reconciliation with capability reloads.
    pub(crate) fn catalogue_lock(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.catalogue_gate.lock()
    }

    /// Delete subscription `refused`, the snapshot the access check refused,
    /// with its pending records (F9), unless a refresh has since re-bound it
    /// to another credential.
    ///
    /// Not on a clock that cannot be read (before 1970, MIK-8202): an access
    /// check then reads every expiring credential as expired, so the refusal
    /// may be the clock's, and a revocation deletes the row for good. Nothing
    /// is sent on such a clock; the next check on a readable one revokes a
    /// refusal that still stands.
    pub(super) async fn revoke(self: &Arc<Self>, refused: &Subscription) {
        let Ok(now) = crate::clock::utc_now() else {
            tracing::warn!(
                clock_unreadable = true,
                subscription = %self.handle(&refused.id).unwrap_or_default(),
                "events: refused subscription kept; the host clock reads before 1970"
            );
            return;
        };
        let tail = super::tail_policy(&self.config);
        let snapshot = refused.clone();
        let removed = self
            .blocking(move |store| {
                store.remove_where(&snapshot.id, Ok(now), tail, |row| {
                    // A re-grant under the same id is not the row judged.
                    row.incarnation == snapshot.incarnation
                        && row.credential_principal == snapshot.credential_principal
                        && row.binding == snapshot.binding
                        && row.api_key == snapshot.api_key
                })
            })
            .await;
        if removed == Some(true) {
            // Only on an actual removal, so a kept row or one a concurrent
            // run already removed is not announced.
            if refused
                .observed_identity
                .as_ref()
                .is_some_and(|stored| stored.verified().is_none())
            {
                tracing::warn!(
                    subscription = %self.handle(&refused.id).unwrap_or_default(),
                    "events: stored observed identity names nobody; the row is revoked"
                );
            }
            tracing::info!("events: subscription revoked, access no longer granted");
            self.reconcile_stops().await;
        }
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "fanout_tests.rs"]
mod tests;
