// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Secret bytes that are overwritten when they are dropped.
// No allow, from a macro or anywhere else, can lower this: the compiler
// refuses unsafe code in this file (row W13 (d)).
#![forbid(unsafe_code)]

/// Secret bytes overwritten on drop. `Debug` shows only the length. A clone is
/// its own buffer and wipes itself when it drops. Equality compares plainly:
/// the bytes compared are local files, which no remote caller can time.
#[derive(Default, PartialEq, Eq)]
pub(crate) struct WipedBytes(Vec<u8>);

/// The largest first allocation of a read whose class has no size limit. The
/// files those classes hold are hand-written text a few KiB long, so nearly
/// every real one fits with no growth, while a handle that reports an absurd
/// length can force no more than this. A judgement, not a setting.
const READ_CEILING: usize = 64 * 1024;

/// The smallest step a read's buffer grows by.
const GROWTH_STEP: usize = 8 * 1024;

/// Why [`WipedBytes::read`] returned no bytes.
#[derive(Debug)]
pub(crate) enum ReadFault {
    /// The handle failed part-way.
    Io(std::io::Error),
    /// More than this limit, in bytes, was there to read.
    OverLimit(u64),
}

/// A clone is a new owner of its own allocation, logged like any other.
impl Clone for WipedBytes {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

impl From<Vec<u8>> for WipedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl WipedBytes {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        #[cfg(test)]
        probe_took(&bytes, bytes.capacity());
        Self(bytes)
    }

    /// The one way the bytes are borrowed. Named so a source scan finds every
    /// borrow site: no other type in the crate has a method of this name.
    pub(crate) fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The guarded readers' one read loop: everything `source` yields, held
    /// by an owner from its first byte. The first allocation is the reported
    /// length plus one (so the end is seen without growing), capped at the
    /// limit plus one, or at [`READ_CEILING`] when there is no limit: a length
    /// the handle reports never sizes a large buffer. Past that the buffer
    /// grows only by [`Self::grow`], which wipes what it leaves behind. A read
    /// past `limit` is refused; every buffer it filled is wiped by then.
    ///
    /// # Errors
    ///
    /// [`ReadFault::Io`] when a read fails, [`ReadFault::OverLimit`] past `limit`.
    pub(crate) fn read(
        mut source: impl std::io::Read,
        reported: Option<u64>,
        limit: Option<u64>,
    ) -> Result<Self, ReadFault> {
        let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        let most = limit.map(|limit| size(limit).saturating_add(1));
        let first = reported.map_or(GROWTH_STEP, |n| size(n).saturating_add(1));
        let mut owner = Self::new(Vec::with_capacity(
            first.min(most.unwrap_or(READ_CEILING)).max(1),
        ));
        loop {
            let filled = owner.0.len();
            if filled == owner.0.capacity() {
                let next = filled.saturating_mul(2).max(GROWTH_STEP);
                owner.grow(most.map_or(next, |most| next.min(most)));
            }
            let capacity = owner.0.capacity();
            owner.0.resize(capacity, 0);
            let got = source.read(&mut owner.0[filled..]);
            owner.0.truncate(filled + got.as_ref().map_or(0, |n| *n));
            match got {
                Ok(0) => return Ok(owner),
                Err(e) if e.kind() != std::io::ErrorKind::Interrupted => {
                    return Err(ReadFault::Io(e));
                }
                _ => {}
            }
            if let Some(limit) = limit
                && owner.0.len() as u64 > limit
            {
                return Err(ReadFault::OverLimit(limit));
            }
        }
    }

    /// Move the bytes into a new allocation of `capacity`, then wipe and
    /// release the old one: the only way an owner's buffer grows.
    fn grow(&mut self, capacity: usize) {
        let mut larger = Vec::with_capacity(capacity);
        larger.extend_from_slice(&self.0);
        #[cfg(test)]
        probe_took(&larger, larger.capacity());
        drop(Self(std::mem::replace(&mut self.0, larger)));
    }

    /// Two steps, both in every build. First the contents are overwritten in
    /// place (the length kept), then `zeroize` on the `Vec` itself clears it
    /// and wipes its spare capacity too, so bytes a truncated buffer left past
    /// `len` are covered. Between the steps a test build shows the probe the
    /// buffer's own, already overwritten bytes: a safe read, never one after
    /// free. `zeroize` writes are volatile, so the optimiser keeps them.
    fn wipe(&mut self) {
        zeroize::Zeroize::zeroize(self.0.as_mut_slice());
        #[cfg(test)]
        probe_showed(&self.0);
        zeroize::Zeroize::zeroize(&mut self.0);
        #[cfg(test)]
        WIPES.with(|wipes| wipes.set(wipes.get() + 1));
    }
}

#[cfg(test)]
thread_local! {
    /// Wipes run on this thread, so a test can see that dropping wipes.
    static WIPES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test-only: one wipe as a row sees it, the buffer's address and the bytes
/// shown to the probe. Allocations and wipes are logged per thread, so a row
/// ties each record to a buffer by address, never by length alone.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct ProbeWipe {
    pub(crate) addr: usize,
    pub(crate) bytes: Vec<u8>,
}

#[cfg(test)]
thread_local! {
    static PROBE_TAKEN: std::cell::RefCell<Vec<(usize, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
    static PROBE_SHOWN: std::cell::RefCell<Vec<ProbeWipe>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Test-only: an owner took `buffer`'s allocation.
#[cfg(test)]
fn probe_took(buffer: &[u8], capacity: usize) {
    let entry = (buffer.as_ptr() as usize, capacity);
    PROBE_TAKEN.with(|log| log.borrow_mut().push(entry));
}

/// Test-only: a wipe shows `bytes` as they are when it calls this.
#[cfg(test)]
fn probe_showed(bytes: &[u8]) {
    let entry = ProbeWipe {
        addr: bytes.as_ptr() as usize,
        bytes: bytes.to_vec(),
    };
    PROBE_SHOWN.with(|log| log.borrow_mut().push(entry));
}

/// Test-only: clear this thread's probe logs, so a row starts from nothing.
#[cfg(test)]
pub(crate) fn probe_reset() {
    PROBE_TAKEN.with(|log| log.borrow_mut().clear());
    PROBE_SHOWN.with(|log| log.borrow_mut().clear());
}

/// Test-only: the allocations owners took on this thread, oldest first.
#[cfg(test)]
pub(crate) fn probe_allocations() -> Vec<(usize, usize)> {
    PROBE_TAKEN.with(|log| log.borrow().clone())
}

/// Test-only: the wipes run on this thread, oldest first.
#[cfg(test)]
pub(crate) fn probe_wipes() -> Vec<ProbeWipe> {
    PROBE_SHOWN.with(|log| log.borrow().clone())
}

/// Test-only: the first wipe whose buffer lives at `addr`.
#[cfg(test)]
pub(crate) fn probe_wipe_at(addr: usize) -> Option<ProbeWipe> {
    probe_wipes().into_iter().find(|w| w.addr == addr)
}

/// Test-only: whether some wipe showed bytes that contain `marker`.
#[cfg(test)]
pub(crate) fn probe_any_holds(marker: &[u8]) -> bool {
    probe_wipes()
        .iter()
        .any(|w| w.bytes.windows(marker.len()).any(|seen| seen == marker))
}

impl Drop for WipedBytes {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for WipedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The length only; the bytes are the secret.
        f.debug_struct("WipedBytes")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Text known to be UTF-8, held in a [`WipedBytes`], so it is wiped on drop
/// like any owner. It has no `Display`, `Deref`, `AsRef`, `Borrow`, `Index`,
/// `IntoIterator`, `Serialize` or `Default`, and no conversion to a plain
/// `String`: a plain copy is only ever an `expose_str().to_owned()` written
/// where it is made.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct WipedText(WipedBytes);

impl WipedText {
    /// `bytes` as text, or the same owner back when they are not UTF-8, so a
    /// refused file is wiped as well.
    ///
    /// # Errors
    ///
    /// The owner itself, when its bytes are not UTF-8.
    pub(crate) fn from_utf8(bytes: WipedBytes) -> Result<Self, WipedBytes> {
        if std::str::from_utf8(&bytes.0).is_ok() {
            Ok(Self(bytes))
        } else {
            Err(bytes)
        }
    }

    /// The one way the text is borrowed, named as [`WipedBytes::expose_bytes`] is.
    pub(crate) fn expose_str(&self) -> &str {
        // UTF-8 was checked when it was made; `push_str` only adds a `&str`.
        std::str::from_utf8(&self.0.0).unwrap_or_default()
    }

    /// The bytes, moved into their own owner; nothing is copied.
    #[expect(
        dead_code,
        reason = "the config file's owner takes it in the next change"
    )]
    pub(crate) fn into_bytes(self) -> WipedBytes {
        self.0
    }

    /// Append `text`, growing only by the wiping growth.
    #[expect(dead_code, reason = "the config writer builds its text with it")]
    pub(crate) fn push_str(&mut self, text: &str) {
        let needed = self.0.0.len() + text.len();
        if needed > self.0.0.capacity() {
            self.0
                .grow(needed.max(self.0.0.capacity().saturating_mul(2)));
        }
        self.0.0.extend_from_slice(text.as_bytes());
    }
}

/// Takes the `String`'s buffer by move, with no copy.
impl From<String> for WipedText {
    fn from(text: String) -> Self {
        Self(WipedBytes::new(text.into_bytes()))
    }
}

impl std::fmt::Debug for WipedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The length only, as for the bytes.
        f.debug_struct("WipedText")
            .field("len", &self.0.0.len())
            .finish_non_exhaustive()
    }
}

/// Observe drops on the calling test thread, including partially parsed bodies.
#[cfg(all(test, feature = "webui"))]
pub(crate) fn wipes_for_test() -> usize {
    WIPES.with(std::cell::Cell::get)
}

#[cfg(tp3)]
#[cfg(test)]
mod tests {
    use super::{WIPES, WipedBytes, probe_reset, probe_wipe_at, probe_wipes};

    /// Whether the first wipe at `addr` was handed `len` bytes, all zero.
    fn zero_wipe_at(addr: usize, len: usize) -> bool {
        probe_wipe_at(addr).is_some_and(|w| w.bytes.len() == len && w.bytes.iter().all(|b| *b == 0))
    }

    /// Dropping is what wipes: a value that only goes out of scope runs
    /// `wipe`, so the zeroize path above is the one every drop takes.
    #[test]
    fn dropping_wipes() {
        let before = WIPES.with(std::cell::Cell::get);
        probe_reset();
        let secret = WipedBytes::new(b"s3cret-token".to_vec());
        let addr = secret.expose_bytes().as_ptr() as usize;
        drop(secret);
        assert_eq!(WIPES.with(std::cell::Cell::get), before + 1);
        // W2: the drop overwrote the bytes, not only counted.
        assert!(zero_wipe_at(addr, 12), "the drop's wipe saw only zeros");
    }

    /// A clone is its own buffer holding the same bytes: dropping one wipes
    /// it and leaves the other readable, and the other wipes on its own drop.
    #[test]
    fn a_buffer_and_its_clone_each_wipe_on_their_own_drop() {
        let wipes = || WIPES.with(std::cell::Cell::get);
        let before = wipes();
        let original = WipedBytes::new(b"s3cret-token".to_vec());
        let copy = original.clone();
        let (original_at, copy_at) = (
            original.expose_bytes().as_ptr() as usize,
            copy.expose_bytes().as_ptr() as usize,
        );
        assert_eq!(
            copy.expose_bytes(),
            b"s3cret-token",
            "the clone is a real copy"
        );
        drop(copy);
        assert_eq!(wipes(), before + 1, "the clone wiped on its drop");
        assert!(
            zero_wipe_at(copy_at, 12),
            "W3: the clone's wipe saw only zeros"
        );
        assert_eq!(
            original.expose_bytes(),
            b"s3cret-token",
            "the original is untouched"
        );
        drop(original);
        assert_eq!(wipes(), before + 2, "the original wiped on its own drop");
        assert!(
            zero_wipe_at(original_at, 12),
            "W3: the original's wipe saw only zeros"
        );
    }

    /// `wipe` (what `Drop` runs) goes through `zeroize`'s `Vec` impl, the one
    /// that also covers the spare capacity: it leaves the buffer cleared with
    /// its allocation kept, where a slice wipe keeps the length and a no-op
    /// keeps the secret. Bytes past `len` cannot be read without `unsafe`;
    /// that `Vec::zeroize` wipes them is `zeroize`'s documented behaviour.
    #[test]
    fn the_wipe_goes_through_the_whole_allocation() {
        let mut bytes = b"s3cret-token-and-more".to_vec();
        bytes.truncate(12);
        let capacity = bytes.capacity();
        assert!(capacity > bytes.len(), "the fixture leaves bytes past len");
        let mut secret = WipedBytes::new(bytes);
        secret.wipe();
        assert!(
            secret.expose_bytes().is_empty(),
            "cleared, not just overwritten"
        );
        assert_eq!(
            secret.0.capacity(),
            capacity,
            "the allocation it wiped is kept"
        );

        // W1: with `len == capacity` the slice is the whole allocation, so
        // the probe sees every byte the wipe must overwrite.
        let marker = b"W1-marker".to_vec().into_boxed_slice().into_vec();
        let mut secret = WipedBytes::new(marker);
        let addr = secret.expose_bytes().as_ptr() as usize;
        probe_reset();
        secret.wipe();
        assert!(
            zero_wipe_at(addr, 9),
            "the wipe overwrote the marker: {:?}",
            probe_wipes()
        );
        assert!(secret.expose_bytes().is_empty(), "and then cleared it");
    }
}
