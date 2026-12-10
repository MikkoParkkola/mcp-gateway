// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The occurrence tap: a bounded in-memory ring per event type, so a poll or
//! stream reader can read occurrences no webhook subscription matched.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde_json::Value;
use tokio::sync::watch;

use super::fanout::{MAX_BODY, SourceEvent, event_id, rendered};
use super::rpc::Caller;
use super::services::Scan;
use super::{EventSource, EventsHub};

/// Entries one ring keeps.
pub(super) const CAP: usize = 128;
/// Retained bytes one ring keeps; the oldest go first. Per type only: a
/// shared ceiling would let one type's traffic evict another's history.
pub(super) const NAME_BYTES: usize = 4 * 1024 * 1024;
/// Rendered bytes one page carries.
pub(super) const PAGE_BYTES: usize = 1024 * 1024;

/// One page of a type's occurrences.
#[derive(Debug)]
pub(crate) struct TapPage {
    /// Each occurrence as this reader may receive it.
    pub occurrences: Vec<Tapped>,
    /// Where the next read starts; opaque.
    pub cursor: String,
    /// Resumes before the first occurrence this page owes: the given
    /// position, the head for a read without one, or the oldest retained
    /// when truncated.
    pub start: String,
    /// The head as of this read: what it judged `more` and `truncated` on.
    pub head: String,
    /// Occurrences after the given cursor were lost before this read:
    /// evicted, or from before a restart or a reload.
    pub truncated: bool,
    /// The read stopped at `max` or the page byte bound with occurrences
    /// still after the returned cursor.
    pub more: bool,
}

/// One occurrence as one reader receives it.
#[derive(Debug)]
pub(crate) struct Tapped {
    /// The delivery body, scanned for this reader, as a webhook receives it.
    pub(super) body: Vec<u8>,
    /// Resumes right after this occurrence.
    pub(super) cursor: String,
    /// What the data named before redaction, as fan-out takes it; for the
    /// answer path's tenant read verdict.
    pub(super) attribution: Option<crate::security::tenant_reads::ReadAttribution>,
    /// The `arg_keys` that attribution was taken under.
    pub(super) attribution_keys: Vec<String>,
}

/// What a read answers: a page, or a refusal the reader must report as one.
#[derive(Debug)]
pub(super) enum TapRead {
    Page(TapPage),
    /// The caller may not read the type now; `cursor_was_ours` when the
    /// given cursor unsealed for this caller and type.
    Denied {
        cursor_was_ours: bool,
    },
}

struct Entry {
    seq: u64,
    size: usize,
    event: Arc<SourceEvent>,
}

struct Ring {
    /// Fresh each time the type's ring is made, so a cursor from before a
    /// reload withdrew the type cannot read the new ring.
    incarnation: u64,
    /// The last sequence number given out.
    head: u64,
    /// The highest sequence number evicted.
    evicted_through: u64,
    bytes: usize,
    entries: VecDeque<Entry>,
    wake: watch::Sender<u64>,
}

#[derive(Default)]
struct Rings {
    /// Bumped by every withdraw, so an insert that judged its type offered
    /// before a withdraw never makes the ring again after it.
    generation: u64,
    incarnations: u64,
    by_name: HashMap<String, Ring>,
}

/// What a read sees of one ring, taken under the lock.
struct Snapshot {
    incarnation: u64,
    head: u64,
    evicted_through: u64,
    entries: Vec<Entry>,
}

/// The rings of every offered type, and the key cursors are sealed under.
pub(super) struct Tap {
    /// Drawn at start and never stored: a restart makes every cursor stale.
    key: LessSafeKey,
    rings: Mutex<Rings>,
    /// Test-only: how many snapshots reads took.
    #[cfg(test)]
    snapshots: std::sync::atomic::AtomicUsize,
    /// Test-only: every seal fails, as when no nonce can be drawn.
    #[cfg(test)]
    seal_fails: std::sync::atomic::AtomicBool,
}

/// What a cursor's seal is bound to: the type and the reader.
fn aad(name: &str, principal: &str) -> Vec<u8> {
    [name.as_bytes(), &[0], principal.as_bytes()].concat()
}

/// 32 fresh random bytes, from the crate's one secret generator: the key,
/// and each cursor's nonce, are secrets.
fn secret_bytes() -> Option<[u8; 32]> {
    let text = crate::random_secret::random_secret("");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()?;
    bytes.try_into().ok()
}

impl Tap {
    /// `None` when no key could be drawn.
    pub(super) fn new() -> Option<Self> {
        let key = UnboundKey::new(&AES_256_GCM, &secret_bytes()?).ok()?;
        Some(Self {
            key: LessSafeKey::new(key),
            rings: Mutex::new(Rings::default()),
            #[cfg(test)]
            snapshots: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            seal_fails: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The cursor at `seq` of `incarnation`, for `principal` on `name`;
    /// `None` only when no nonce could be drawn.
    fn seal(&self, name: &str, principal: &str, incarnation: u64, seq: u64) -> Option<String> {
        #[cfg(test)]
        if self.seal_fails.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(&secret_bytes()?[..NONCE_LEN]);
        let mut sealed = [incarnation.to_be_bytes(), seq.to_be_bytes()].concat();
        let aad = Aad::from(aad(name, principal));
        let nonce_value = Nonce::assume_unique_for_key(nonce);
        self.key
            .seal_in_place_append_tag(nonce_value, aad, &mut sealed)
            .ok()?;
        let token = [&nonce[..], &sealed].concat();
        Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token))
    }

    /// (incarnation, seq) of a cursor this tap sealed for `principal` on
    /// `name`; `None` for anything else.
    fn open(&self, cursor: &str, name: &str, principal: &str) -> Option<(u64, u64)> {
        let mut token = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .ok()?;
        if token.len() <= NONCE_LEN {
            return None;
        }
        let mut sealed = token.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&token).ok()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad(name, principal)), &mut sealed)
            .ok()?;
        let (incarnation, seq) = plain.split_at_checked(8)?;
        Some((
            u64::from_be_bytes(incarnation.try_into().ok()?),
            u64::from_be_bytes(seq.try_into().ok()?),
        ))
    }

    /// The generation an insert or a head must still see when it commits.
    fn generation(&self) -> u64 {
        self.rings.lock().generation
    }

    /// Drop the rings of types a reload removed.
    pub(super) fn withdraw(&self, names: &[String]) {
        let mut rings = self.rings.lock();
        rings.generation += 1;
        for name in names {
            rings.by_name.remove(name);
        }
    }

    /// `name`'s ring, made if absent, when no withdraw came since `seen`.
    fn ring<'a>(rings: &'a mut Rings, name: &str, seen: u64) -> Option<&'a mut Ring> {
        if rings.generation != seen {
            return None;
        }
        if !rings.by_name.contains_key(name) {
            rings.incarnations += 1;
            let ring = Ring {
                incarnation: rings.incarnations,
                head: 0,
                evicted_through: 0,
                bytes: 0,
                entries: VecDeque::new(),
                wake: watch::channel(0).0,
            };
            rings.by_name.insert(name.to_owned(), ring);
        }
        rings.by_name.get_mut(name)
    }

    /// Keep `event` of `size` retained bytes, evicting the oldest while the
    /// ring is over either bound, and wake its readers.
    fn insert(&self, event: Arc<SourceEvent>, size: usize, seen: u64) {
        let mut rings = self.rings.lock();
        let Some(ring) = Self::ring(&mut rings, &event.name, seen) else {
            return;
        };
        ring.head += 1;
        ring.bytes += size;
        let seq = ring.head;
        ring.entries.push_back(Entry { seq, size, event });
        while ring.entries.len() > CAP || ring.bytes > NAME_BYTES {
            let Some(old) = ring.entries.pop_front() else {
                break;
            };
            ring.bytes -= old.size;
            ring.evicted_through = old.seq;
        }
        ring.wake.send_replace(seq);
    }

    /// A receiver of `name`'s head, the ring made if absent.
    fn head(&self, name: &str, seen: u64) -> Option<watch::Receiver<u64>> {
        let mut rings = self.rings.lock();
        Self::ring(&mut rings, name, seen).map(|ring| ring.wake.subscribe())
    }

    /// What a read of `name` after `after` sees; an empty first ring when
    /// none exists yet.
    fn snapshot(&self, name: &str, after: u64) -> Snapshot {
        #[cfg(test)]
        self.snapshots
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rings = self.rings.lock();
        let Some(ring) = rings.by_name.get(name) else {
            return Snapshot {
                incarnation: 0,
                head: 0,
                evicted_through: 0,
                entries: Vec::new(),
            };
        };
        Snapshot {
            incarnation: ring.incarnation,
            head: ring.head,
            evicted_through: ring.evicted_through,
            entries: ring
                .entries
                .iter()
                .filter(|e| e.seq > after)
                .map(|e| Entry {
                    seq: e.seq,
                    size: e.size,
                    event: Arc::clone(&e.event),
                })
                .collect(),
        }
    }

    /// Test-only: (entries, retained bytes) of `name`'s ring.
    #[cfg(test)]
    fn retained(&self, name: &str) -> Option<(usize, usize)> {
        let rings = self.rings.lock();
        rings.by_name.get(name).map(|r| (r.entries.len(), r.bytes))
    }
}

/// What keeping `event` costs, approximately: its strings and its data as
/// serialized. ponytail: no allocator overhead counted; `NAME_BYTES` has room.
fn retained_size(event: &SourceEvent) -> usize {
    let optional = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    let data = serde_json::to_vec(&event.data).map_or(usize::MAX, |b| b.len());
    [
        event.name.len(),
        event.upstream_id.len(),
        event.backend.len(),
    ]
    .into_iter()
    .chain([optional(&event.owner), optional(&event.lifecycle_key)])
    .fold(data, usize::saturating_add)
}

impl EventsHub {
    /// Keep `event` for readers, whether or not a subscription matched it.
    /// Not kept: a fenced occurrence (its fence binds one row's grant, and a
    /// reader holds none), one larger than a delivery body, and one whose
    /// type `source` no longer offers.
    pub(super) fn tap_record(&self, source: &dyn EventSource, event: &SourceEvent) {
        if event.fence.is_some() {
            return;
        }
        let size = retained_size(event);
        if size > MAX_BODY {
            tracing::debug!(name = %event.name, size, "events: occurrence too large to tap");
            return;
        }
        // Judged before the lock, committed only if no withdraw came since.
        let seen = self.tap.generation();
        if source.offers(&event.name) {
            self.tap.insert(Arc::new(event.clone()), size, seen);
        }
    }

    /// The head of `name`'s ring, for a live reader: it changes on every
    /// insert. `None` when the type is not offered.
    ///
    /// A stream reader must take this first, then drain with
    /// [`Self::read_after`] until a page has no `more`, then await
    /// `changed()` and drain again: an insert between the drain and the
    /// await has already changed the head, so it is never missed.
    #[cfg_attr(not(test), expect(dead_code, reason = "events/stream calls it"))]
    pub(crate) fn tap_head(&self, name: &str) -> Option<watch::Receiver<u64>> {
        let seen = self.tap.generation();
        let offered = self.catalogue().iter().any(|d| d.name == name);
        offered.then(|| self.tap.head(name, seen)).flatten()
    }

    /// Test-only: `name`'s ring as (entries, retained bytes), if it exists.
    #[cfg(test)]
    pub(super) fn tap_retained(&self, name: &str) -> Option<(usize, usize)> {
        self.tap.retained(name)
    }

    /// Test-only: how many ring snapshots reads have taken.
    #[cfg(test)]
    pub(super) fn tap_snapshots(&self) -> usize {
        self.tap
            .snapshots
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only: make every cursor seal fail, as when no nonce can be drawn.
    #[cfg(test)]
    pub(super) fn tap_fail_seals(&self, fail: bool) {
        self.tap
            .seal_fails
            .store(fail, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether `cursor` was sealed for `caller` on `name`: the unseal alone,
    /// with no ring read, for a caller who may no longer read the type.
    pub(super) fn tap_cursor_owned(&self, caller: &Caller, name: &str, cursor: &str) -> bool {
        let principal = caller.principal.as_deref().unwrap_or_default();
        self.tap.open(cursor, name, principal).is_some()
    }

    /// Whether `principal`, reading with `arguments`, may receive `event`:
    /// the per-occurrence checks fan-out runs for a subscription.
    async fn reader_admits(
        &self,
        principal: &str,
        arguments: &Value,
        event: &SourceEvent,
        now: DateTime<Utc>,
    ) -> bool {
        let Some(source) = self.source(event.kind) else {
            return false;
        };
        // A keyed occurrence belongs to its key's holders alone.
        let keyed = event
            .lifecycle_key
            .as_deref()
            .is_none_or(|key| source.lifecycle_key(principal, &event.name, arguments, now) == key);
        if !keyed || !source.matches(principal, arguments, event, now) {
            return false;
        }
        // One that carries its owner was authorized where it was made.
        event.owner.is_some()
            || source
                .authorize(principal, &event.name, arguments)
                .await
                .is_ok()
    }

    /// Up to `max` occurrences of `name` after `after`, as `caller` may see
    /// them now. `max = 0` renders nothing and says, by `more`, whether an
    /// occurrence this caller may see is owed.
    ///
    /// `after = None` starts from now: no occurrences and a cursor at the
    /// head. A cursor that does not unseal for this caller and type, or is
    /// from an earlier ring, reads from the oldest retained and is truncated;
    /// it is never an error. The cursor moves only when the page has
    /// occurrences or the reader's place was lost.
    ///
    /// Returns scanned, per-reader bodies; the tenant read verdict (`read_key`)
    /// is applied per occurrence by the reader: `outbound::callback_frame` for
    /// poll (the dispatcher's whole-answer judge is defence in depth), and
    /// `StreamJudge` per frame for stream.
    ///
    /// Re-checked on every read: the type's scope, and an API key against
    /// the live config. Any other credential was proved by the transport for
    /// this request only; a stream that stays open on one must re-validate
    /// it per delivery itself.
    ///
    /// Known residual: a reader permitted on the type learns one bit from
    /// `truncated`, that the ring turned over since its cursor, which
    /// occurrences hidden from it can cause. A refused caller learns nothing.
    pub(super) async fn read_after(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        after: Option<&str>,
        max: usize,
    ) -> TapRead {
        match self.tap_reader(caller, name, after) {
            Ok(mut reader) => TapRead::Page(reader.page(self, arguments, max).await),
            Err(denied) => denied,
        }
    }

    /// One read of `name` for `caller` after `after`: a single ring snapshot,
    /// then pages from it by position ([`TapReader::page`]), so every page of
    /// one request judges the same retained occurrences and no cursor the
    /// server minted is opened again. [`Self::read_after`] is one page of it.
    pub(super) fn tap_reader(
        &self,
        caller: &Caller,
        name: &str,
        after: Option<&str>,
    ) -> Result<TapReader, TapRead> {
        let principal = caller.principal.as_deref().unwrap_or_default();
        let opened = after.and_then(|cursor| self.tap.open(cursor, name, principal));
        let snap = self.tap.snapshot(name, 0);
        // Judged after the snapshot: a grant revoked before it is refused.
        let visible = self
            .catalogue()
            .into_iter()
            .find(|d| d.name == name)
            .is_some_and(|d| caller.sees(self, &d));
        let services = self.runtime.services.get().cloned();
        let (Some(services), true) = (services, visible) else {
            return Err(TapRead::Denied {
                cursor_was_ours: opened.is_some(),
            });
        };
        // `from` is exclusive: what this read owes starts after it. A place
        // the ring evicted past restarts just before the oldest retained.
        let (from, truncated) = match (after, opened) {
            (None, _) => (snap.head, false),
            (Some(_), Some((incarnation, seq))) if incarnation == snap.incarnation => {
                (seq.max(snap.evicted_through), seq < snap.evicted_through)
            }
            // Taken before this type's ring existed: nothing was lost
            // unless the ring has since evicted.
            (Some(_), Some((0, _))) => (snap.evicted_through, snap.evicted_through > 0),
            (Some(_), _) => (snap.evicted_through, true),
        };
        Ok(TapReader {
            principal: principal.to_owned(),
            name: name.to_owned(),
            at_head: after.is_none(),
            services,
            snap,
            from,
            truncated,
            // Read once with the snapshot, so every page of it dates alike.
            now: crate::clock::utc_now().ok(),
        })
    }
}

/// A reader of one ring snapshot, for one caller and type.
pub(super) struct TapReader {
    principal: String,
    name: String,
    /// Read without a cursor: one empty page at the head.
    at_head: bool,
    services: Arc<super::Services>,
    snap: Snapshot,
    /// Exclusive: the next page starts after it.
    from: u64,
    /// The caller's place was lost; reported on the first page only.
    truncated: bool,
    /// The clock as of the snapshot; `None` when it could not be read.
    now: Option<DateTime<Utc>>,
}

impl TapReader {
    fn seal(&self, hub: &EventsHub, seq: u64) -> String {
        hub.tap
            .seal(&self.name, &self.principal, self.snap.incarnation, seq)
            .unwrap_or_default()
    }

    /// The next page: up to `max` occurrences after the last page, as
    /// [`EventsHub::read_after`] documents one.
    pub(super) async fn page(&mut self, hub: &EventsHub, arguments: &Value, max: usize) -> TapPage {
        // Judged on this one snapshot, like `more` and `truncated`.
        let head = self.seal(hub, self.snap.head);
        let (from, truncated) = (self.from, std::mem::take(&mut self.truncated));
        let empty = |cursor: String, truncated, more| TapPage {
            occurrences: Vec::new(),
            start: cursor.clone(),
            cursor,
            head: head.clone(),
            truncated,
            more,
        };
        if self.at_head {
            return empty(self.seal(hub, self.snap.head), false, false);
        }
        // An unreadable clock dates nothing: come back.
        let Some(now) = self.now else {
            return empty(self.seal(hub, from), truncated, true);
        };
        let services = Arc::clone(&self.services);
        let handle = services.alias(&self.principal);
        let (mut occurrences, mut bytes, mut more, mut last) = (Vec::new(), 0_usize, false, from);
        for entry in self.snap.entries.iter().filter(|e| e.seq > from) {
            let event = &entry.event;
            if !hub
                .reader_admits(&self.principal, arguments, event, now)
                .await
            {
                last = entry.seq;
                continue;
            }
            if occurrences.len() >= max {
                more = true;
                break;
            }
            let id = event_id(event.kind, &event.upstream_id, &handle);
            let mut data = event.data.clone();
            // Attribution before redaction, wrapped as the envelope carries
            // it, as fan-out takes it.
            let attribution = services.attribute(&serde_json::json!({ "data": &data }));
            let (scan, body) = rendered(&services, event, &id, &self.principal, &mut data, now);
            // Refused by the firewall, or too large to send: left out.
            if scan == Scan::Block || body.len() > MAX_BODY {
                last = entry.seq;
                continue;
            }
            if !occurrences.is_empty() && bytes + body.len() > PAGE_BYTES {
                more = true;
                break;
            }
            bytes += body.len();
            occurrences.push(Tapped {
                body,
                cursor: self.seal(hub, entry.seq),
                attribution,
                attribution_keys: services.attribution_keys(),
            });
            last = entry.seq;
        }
        // Sealed afresh on every read, so a reader whose place did not move
        // cannot tell a quiet interval from activity hidden from it.
        let at = if occurrences.is_empty() && !truncated {
            from
        } else {
            last
        };
        self.from = last;
        TapPage {
            occurrences,
            cursor: self.seal(hub, at),
            head,
            start: self.seal(hub, from),
            truncated,
            more,
        }
    }
}
