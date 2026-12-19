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

use super::fanout::{MAX_BODY, SourceEvent, attributed, event_id, rendered};
use super::rpc::Caller;
use super::services::Scan;
use super::{EventSource, EventsHub};

#[cfg(test)]
mod cursor;

/// Entries one ring keeps.
pub(super) const CAP: usize = 128;
/// Retained bytes one ring keeps; the oldest go first. Per type only: a
/// shared ceiling would let one type's traffic evict another's history.
pub(super) const NAME_BYTES: usize = 4 * 1024 * 1024;
/// Rendered bytes one page carries.
pub(super) const PAGE_BYTES: usize = 1024 * 1024;
/// A sealed cursor's length: base64url, unpadded, of the nonce, the two
/// 8-byte numbers and the 16-byte tag.
const CURSOR_LEN: usize = ((NONCE_LEN + 16 + 16) * 4).div_ceil(3);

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
    /// The occurrence with its data taken out (`Null`)...
    event: Arc<SourceEvent>,
    /// ...which is kept serialized: the bytes the budget charges are the
    /// bytes held, where a parsed tree could be many times larger.
    data: Arc<[u8]>,
}

impl Entry {
    /// The occurrence with its data decoded back; `None` if it no longer
    /// parses.
    fn decoded(&self) -> Option<SourceEvent> {
        let data = serde_json::from_slice::<Value>(&self.data).ok()?;
        // Cloned and filled in, never written as a struct literal: the
        // listener scan reads every `SourceEvent` literal as an emit.
        let mut event = (*self.event).clone();
        event.data = data;
        Some(event)
    }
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
    /// Per type, how many times it was withdrawn, so an insert that judged
    /// its type offered before that type's withdrawal never makes the ring
    /// again after it. Another type's withdrawal leaves it alone.
    /// ponytail: kept for every name ever withdrawn; bounded by catalogue churn.
    withdrawals: HashMap<String, u64>,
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
    #[cfg(test)]
    hooks: TestHooks,
    /// Test-only: every seal fails, as when no nonce can be drawn.
    #[cfg(test)]
    seal_fails: std::sync::atomic::AtomicBool,
}

/// Test-only: what a row counts, and one step it runs inside a read.
#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    /// Snapshots taken.
    snapshots: std::sync::atomic::AtomicUsize,
    /// Run once, by the next read, just before its snapshot.
    before_snapshot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
            hooks: TestHooks::default(),
            #[cfg(test)]
            seal_fails: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Test-only: run the step a row set to run before the next snapshot.
    #[cfg(test)]
    fn before_snapshot(&self) {
        let step = self.hooks.before_snapshot.lock().take();
        if let Some(step) = step {
            step();
        }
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
        // Every cursor this tap seals has one length: anything else is not
        // one, and is refused before any decoding work.
        if cursor.len() != CURSOR_LEN {
            return None;
        }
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

    /// `name`'s withdrawal count, which an insert or a head must still see
    /// when it commits.
    fn generation(&self, name: &str) -> u64 {
        let rings = self.rings.lock();
        rings.withdrawals.get(name).copied().unwrap_or(0)
    }

    /// The types that have a ring now.
    fn names(&self) -> Vec<String> {
        self.rings.lock().by_name.keys().cloned().collect()
    }

    /// Drop the rings of types a reload removed.
    pub(super) fn withdraw(&self, names: &[String]) {
        let mut rings = self.rings.lock();
        for name in names {
            *rings.withdrawals.entry(name.clone()).or_default() += 1;
            rings.by_name.remove(name);
        }
    }

    /// `name`'s ring, made if absent, when `name` was not withdrawn since
    /// `seen`.
    fn ring<'a>(rings: &'a mut Rings, name: &str, seen: u64) -> Option<&'a mut Ring> {
        if rings.withdrawals.get(name).copied().unwrap_or(0) != seen {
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
    fn insert(&self, event: Arc<SourceEvent>, data: Arc<[u8]>, size: usize, seen: u64) {
        let mut rings = self.rings.lock();
        let Some(ring) = Self::ring(&mut rings, &event.name, seen) else {
            return;
        };
        ring.head += 1;
        ring.bytes += size;
        let seq = ring.head;
        ring.entries.push_back(Entry {
            seq,
            size,
            event,
            data,
        });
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

    /// What a read of `name` sees, its ring made first if absent, in one
    /// step under the tap mutex; `None` when `name` was withdrawn since
    /// `seen`.
    fn snapshot(&self, name: &str, seen: u64) -> Option<Snapshot> {
        #[cfg(test)]
        self.hooks
            .snapshots
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut rings = self.rings.lock();
        let ring = Self::ring(&mut rings, name, seen)?;
        Some(Snapshot {
            incarnation: ring.incarnation,
            head: ring.head,
            evicted_through: ring.evicted_through,
            entries: ring
                .entries
                .iter()
                .map(|e| Entry {
                    seq: e.seq,
                    size: e.size,
                    event: Arc::clone(&e.event),
                    data: Arc::clone(&e.data),
                })
                .collect(),
        })
    }

    /// Test-only: (entries, retained bytes) of `name`'s ring.
    #[cfg(test)]
    fn retained(&self, name: &str) -> Option<(usize, usize)> {
        let rings = self.rings.lock();
        rings.by_name.get(name).map(|r| (r.entries.len(), r.bytes))
    }
}

/// `data` serialized, or `None` once it passes `limit` bytes (serializing
/// stops there) or when the bytes would not decode back for a reader (JSON
/// nested past the decoder's depth limit). ponytail: decodes each kept
/// occurrence once more at insert; a depth count would avoid that.
fn kept_bytes(data: &Value, limit: usize) -> Option<Vec<u8>> {
    struct Capped(Vec<u8>, usize);
    impl std::io::Write for Capped {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0.len() + bytes.len() > self.1 {
                return Err(std::io::Error::other("over the tap's size limit"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Capped(Vec::new(), limit);
    serde_json::to_writer(&mut out, data).ok()?;
    serde_json::from_slice::<Value>(&out.0).ok()?;
    Some(out.0)
}

/// What keeping `event` with its data serialized as `data` bytes costs:
/// its strings and those bytes. ponytail: no allocator overhead counted.
fn retained_size(event: &SourceEvent, data: usize) -> usize {
    let optional = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    let scope = match &event.scope {
        super::types::Visibility::Backend(backend) => backend.len(),
        _ => 0,
    };
    [
        event.name.len(),
        event.upstream_id.len(),
        event.backend.len(),
        scope,
    ]
    .into_iter()
    .chain([optional(&event.owner), optional(&event.lifecycle_key)])
    .fold(data, usize::saturating_add)
}

impl EventsHub {
    /// Keep `event` for readers, whether or not a subscription matched it.
    /// Not kept: a fenced occurrence (its fence binds one row's grant, and a
    /// reader holds none), one larger than a delivery body or nested too deep
    /// to read back, and one whose type `source` no longer offers.
    pub(super) fn tap_record(&self, source: &dyn EventSource, event: &SourceEvent) {
        self.record_with(source, event, || {});
    }

    /// Test-only: [`Self::tap_record`] with `between` run after it judged the
    /// type offered and before its insert, the window a reload can race.
    #[cfg(test)]
    pub(super) fn tap_record_racing(
        &self,
        source: &dyn EventSource,
        event: &SourceEvent,
        between: impl FnOnce(),
    ) {
        self.record_with(source, event, between);
    }

    /// Drop the rings of every type the catalogue no longer offers, as a
    /// withdrawal: a type offered again starts a new ring.
    pub(super) fn tap_prune(&self, before: &std::collections::HashSet<String>) {
        let offered = self.offered_names();
        // A name with a ring, or offered before: withdrawn even with no ring
        // yet, so a first insert that judged it offered cannot make one.
        // Called under the catalogue gate: the lock order is that gate, then
        // the tap mutex, and neither is held across an await.
        let mut gone: Vec<String> = self
            .tap
            .names()
            .into_iter()
            .chain(before.iter().cloned())
            .filter(|name| !offered.contains(name))
            .collect();
        gone.sort();
        gone.dedup();
        self.tap.withdraw(&gone);
    }

    /// The names of every type the catalogue offers now.
    pub(super) fn offered_names(&self) -> std::collections::HashSet<String> {
        self.catalogue().into_iter().map(|d| d.name).collect()
    }

    fn record_with(&self, source: &dyn EventSource, event: &SourceEvent, between: impl FnOnce()) {
        if event.fence.is_some() {
            return;
        }
        // Judged before the lock, committed only if this type was not
        // withdrawn since. A type no longer offered costs no serializing.
        let seen = self.tap.generation(&event.name);
        if !source.offers(&event.name) {
            return;
        }
        let Some(data) = kept_bytes(&event.data, MAX_BODY) else {
            tracing::debug!(name = %event.name, "events: occurrence too large or too deep to tap");
            return;
        };
        let size = retained_size(event, data.len());
        if size > MAX_BODY {
            tracing::debug!(name = %event.name, size, "events: occurrence too large to tap");
            return;
        }
        between();
        // Cloned with its data taken out, not a struct literal (the listener
        // scan reads those as emits). ponytail: the clone copies the data
        // once more before dropping it; a field-wise copy would not.
        let mut bare = event.clone();
        bare.data = Value::Null;
        bare.fence = None;
        self.tap.insert(Arc::new(bare), data.into(), size, seen);
    }

    /// The head of `name`'s ring, for a live reader: it changes on every
    /// insert. `None` when the type is not offered. Withdrawing the type
    /// drops the ring and with it this watch's sender, so `changed()` then
    /// returns `Err`: the reader's type is gone.
    ///
    /// A stream reader must, in this order: take its start cursor
    /// ([`Self::read_after`] without one, or the cursor it resumes from),
    /// then take this head, then drain from that cursor until a page has no
    /// `more`, then await `changed()` and drain again. An insert after the
    /// start cursor lies after it, so the drain returns it; an insert after
    /// the drain has already changed the head, so the await sees it. Taking
    /// the head before the start cursor would lose an insert between them.
    pub(crate) fn tap_head(&self, name: &str) -> Option<watch::Receiver<u64>> {
        let seen = self.tap.generation(name);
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
            .hooks
            .snapshots
            .load(std::sync::atomic::Ordering::SeqCst)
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

    /// Test-only: run `step` inside the next read, just before its snapshot.
    #[cfg(test)]
    pub(super) fn tap_before_snapshot(&self, step: Box<dyn FnOnce() + Send>) {
        *self.tap.hooks.before_snapshot.lock() = Some(step);
    }

    /// How many times `name` has been withdrawn: a stream compares it with
    /// the count its last full check saw.
    pub(super) fn tap_generation(&self, name: &str) -> u64 {
        self.tap.generation(name)
    }

    /// Test-only: how many live readers hold `name`'s head.
    #[cfg(test)]
    pub(crate) fn tap_readers(&self, name: &str) -> usize {
        let rings = self.tap.rings.lock();
        rings
            .by_name
            .get(name)
            .map_or(0, |ring| ring.wake.receiver_count())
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

    /// The checks a read passes before it copies anything out of the ring:
    /// `name`'s withdrawal count (read before the descriptor, so the ring is
    /// copied only if the type was not withdrawn since and ring and
    /// descriptor are one generation's), its descriptor, the delivery
    /// services, and the caller's scope. `None` refuses.
    fn admitted(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Option<(u64, super::types::EventDescriptor, Arc<super::Services>)> {
        let seen = self.tap.generation(name);
        let descriptor = self.catalogue().into_iter().find(|d| d.name == name)?;
        let services = self.runtime.services.get().cloned()?;
        caller
            .sees(self, &descriptor)
            .then_some((seen, descriptor, services))
    }

    /// Up to `max` occurrences of `name` after `after`, as `caller` may see
    /// them now. `max = 0` returns no occurrence and says, by `more`, whether
    /// one this caller may receive is owed; to judge that it scans and renders
    /// up to the first one, so what the firewall would leave out never counts.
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
    /// Re-checked on every read: the type's scope through `Caller::sees`,
    /// which for a backend-scoped type re-reads the caller's API key from the
    /// live config. An owner- or operator-scoped type, and any credential
    /// other than an API key, rest on the authentication of the request being
    /// answered; a stream that stays open across requests must re-validate
    /// its caller per delivery itself.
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
        let refused = || {
            Err(TapRead::Denied {
                cursor_was_ours: opened.is_some(),
            })
        };
        let Some((seen, descriptor, services)) = self.admitted(caller, name) else {
            return refused();
        };
        #[cfg(test)]
        self.tap.before_snapshot();
        // Made if absent and copied in one step, so every cursor a read
        // returns names a real ring; `None` once the type was withdrawn.
        let Some(snap) = self.tap.snapshot(name, seen) else {
            return refused();
        };
        // Judged again after the snapshot: a grant revoked meanwhile is refused.
        if !caller.sees(self, &descriptor) {
            return refused();
        }
        // An occurrence is read only under the scope its type is judged by.
        let scope = descriptor.scope;
        // `from` is exclusive: what this read owes starts after it. A place
        // the ring evicted past restarts just before the oldest retained.
        let (from, truncated) = match (after, opened) {
            (None, _) => (snap.head, false),
            (Some(_), Some((incarnation, seq))) if incarnation == snap.incarnation => {
                (seq.max(snap.evicted_through), seq < snap.evicted_through)
            }
            _ => (snap.evicted_through, true),
        };
        Ok(TapReader {
            principal: principal.to_owned(),
            name: name.to_owned(),
            at_head: after.is_none(),
            services,
            snap,
            scope,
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
    /// The scope the type is judged by; an occurrence is read only under it.
    scope: super::types::Visibility,
    /// Exclusive: the next page starts after it.
    from: u64,
    /// The caller's place was lost; reported on the first page only.
    truncated: bool,
    /// The clock as of the snapshot; `None` when it could not be read.
    now: Option<DateTime<Utc>>,
}

impl TapReader {
    /// Whether the clock could be read when the snapshot was taken. A page
    /// of an undated snapshot dates nothing: for a read with a cursor it is
    /// empty, says "more" and does not move, so a loop over such pages never
    /// ends and must not start. (A reader opened at the head returns an
    /// empty page and no "more" either way.)
    pub(super) fn dated(&self) -> bool {
        self.now.is_some()
    }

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
            // Kept serialized; a body that no longer parses is left out.
            let Some(event) = entry.decoded() else {
                last = entry.seq;
                continue;
            };
            let event = &event;
            if event.scope != self.scope
                || !hub
                    .reader_admits(&self.principal, arguments, event, now)
                    .await
            {
                last = entry.seq;
                continue;
            }
            let id = event_id(event.kind, &event.upstream_id, &handle);
            let mut data = event.data.clone();
            let (attribution, attribution_keys) = attributed(&services, &data);
            let (scan, body) = rendered(&services, event, &id, &self.principal, &mut data, now);
            // Refused by the firewall, or too large to send: left out, and
            // never counted as owed.
            if scan == Scan::Block || body.len() > MAX_BODY {
                last = entry.seq;
                continue;
            }
            let full = occurrences.len() >= max
                || (!occurrences.is_empty() && bytes + body.len() > PAGE_BYTES);
            if full {
                more = true;
                break;
            }
            bytes += body.len();
            occurrences.push(Tapped {
                body,
                cursor: self.seal(hub, entry.seq),
                attribution,
                attribution_keys,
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
