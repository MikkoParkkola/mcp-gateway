// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Secret bytes that are overwritten when they are dropped.

/// Secret bytes overwritten on drop. `Debug` shows only the length. A clone is
/// its own buffer and wipes itself when it drops. Equality compares plainly:
/// the bytes compared are local files, which no remote caller can time.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct WipedBytes(Vec<u8>);

impl AsRef<[u8]> for WipedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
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

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Overwrite the whole allocation with `zeroize`'s volatile writes, which
    /// the optimiser may not drop as stores to memory about to be freed.
    /// `zeroize` on the `Vec` itself (not a slice of it) wipes the contents,
    /// clears the `Vec`, then wipes the whole buffer through its spare
    /// capacity (which covers bytes a truncated buffer left past `len`); the
    /// allocation is kept until the `Vec` drops.
    fn wipe(&mut self) {
        // RED BASE: the probe sees the bytes before any write.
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
        let addr = secret.as_bytes().as_ptr() as usize;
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
            original.as_bytes().as_ptr() as usize,
            copy.as_bytes().as_ptr() as usize,
        );
        assert_eq!(copy.as_bytes(), b"s3cret-token", "the clone is a real copy");
        drop(copy);
        assert_eq!(wipes(), before + 1, "the clone wiped on its drop");
        assert!(
            zero_wipe_at(copy_at, 12),
            "W3: the clone's wipe saw only zeros"
        );
        assert_eq!(
            original.as_bytes(),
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
            secret.as_bytes().is_empty(),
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
        let addr = secret.as_bytes().as_ptr() as usize;
        probe_reset();
        secret.wipe();
        assert!(
            zero_wipe_at(addr, 9),
            "the wipe overwrote the marker: {:?}",
            probe_wipes()
        );
        assert!(secret.as_bytes().is_empty(), "and then cleared it");
    }
}
