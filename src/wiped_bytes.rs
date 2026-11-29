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
        probe::made(&bytes);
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
        probe::wiped(&self.0);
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

/// What a row sees of the owners on its own thread: each allocation an owner
/// took (its address and capacity) and each wipe (the buffer's address and
/// the bytes it held when the probe was called). An address ties a record to
/// a buffer, so two buffers of one length are two records.
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::RefCell;

    /// One wipe: the buffer's address and the bytes the probe was handed.
    #[derive(Debug, Clone)]
    pub(crate) struct Wiped {
        pub(crate) addr: usize,
        pub(crate) bytes: Vec<u8>,
    }

    thread_local! {
        static MADE: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
        static WIPED: RefCell<Vec<Wiped>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn made(buffer: &Vec<u8>) {
        MADE.with(|log| {
            log.borrow_mut()
                .push((buffer.as_ptr() as usize, buffer.capacity()))
        });
    }

    pub(super) fn wiped(bytes: &[u8]) {
        WIPED.with(|log| {
            log.borrow_mut().push(Wiped {
                addr: bytes.as_ptr() as usize,
                bytes: bytes.to_vec(),
            });
        });
    }

    /// Forget this thread's records, so a row sees only its own.
    pub(crate) fn reset() {
        MADE.with(|log| log.borrow_mut().clear());
        WIPED.with(|log| log.borrow_mut().clear());
    }

    /// Every allocation an owner took on this thread, in order.
    pub(crate) fn allocations() -> Vec<(usize, usize)> {
        MADE.with(|log| log.borrow().clone())
    }

    /// Every wipe on this thread, in order.
    pub(crate) fn wipes() -> Vec<Wiped> {
        WIPED.with(|log| log.borrow().clone())
    }

    /// The wipe at `addr`, if one ran.
    pub(crate) fn wipe_at(addr: usize) -> Option<Wiped> {
        wipes().into_iter().find(|w| w.addr == addr)
    }

    /// Whether any wipe was handed bytes containing `marker`.
    pub(crate) fn any_holds(marker: &[u8]) -> bool {
        wipes()
            .iter()
            .any(|w| w.bytes.windows(marker.len()).any(|win| win == marker))
    }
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
    use super::{WIPES, WipedBytes, probe};

    /// Whether the first wipe at `addr` was handed `len` bytes, all zero.
    fn zero_wipe_at(addr: usize, len: usize) -> bool {
        probe::wipe_at(addr)
            .is_some_and(|w| w.bytes.len() == len && w.bytes.iter().all(|b| *b == 0))
    }

    /// Dropping is what wipes: a value that only goes out of scope runs
    /// `wipe`, so the zeroize path above is the one every drop takes.
    #[test]
    fn dropping_wipes() {
        let before = WIPES.with(std::cell::Cell::get);
        probe::reset();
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
        probe::reset();
        secret.wipe();
        assert!(
            zero_wipe_at(addr, 9),
            "the wipe overwrote the marker: {:?}",
            probe::wipes()
        );
        assert!(secret.as_bytes().is_empty(), "and then cleared it");
    }
}
