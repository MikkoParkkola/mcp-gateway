// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Secret bytes that are overwritten when they are dropped.

/// Secret bytes overwritten on drop. `Debug` shows only the length. A clone is
/// its own buffer and wipes itself when it drops. Equality compares plainly:
/// the bytes compared are local files, which no remote caller can time.
#[derive(Clone, Default)]
pub(crate) struct WipedBytes(Vec<u8>, std::sync::Arc<std::sync::atomic::AtomicBool>); // MUTANT MC2 (never merged): a clone shares the wiped flag, so the first drop empties both

impl PartialEq for WipedBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for WipedBytes {}

impl AsRef<[u8]> for WipedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Vec<u8>> for WipedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes, std::sync::Arc::default())
    }
}

impl WipedBytes {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes, std::sync::Arc::default())
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            &[]
        } else {
            &self.0
        }
    }

    /// Overwrite the whole allocation with `zeroize`'s volatile writes, which
    /// the optimiser may not drop as stores to memory about to be freed.
    /// `zeroize` on the `Vec` itself (not a slice of it) wipes the contents,
    /// clears the `Vec`, then wipes the whole buffer through its spare
    /// capacity (which covers bytes a truncated buffer left past `len`); the
    /// allocation is kept until the `Vec` drops.
    fn wipe(&mut self) {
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

impl Drop for WipedBytes {
    fn drop(&mut self) {
        self.1.store(true, std::sync::atomic::Ordering::SeqCst);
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
    use super::{WIPES, WipedBytes};

    /// Dropping is what wipes: a value that only goes out of scope runs
    /// `wipe`, so the zeroize path above is the one every drop takes.
    #[test]
    fn dropping_wipes() {
        let before = WIPES.with(std::cell::Cell::get);
        drop(WipedBytes::new(b"s3cret-token".to_vec()));
        assert_eq!(WIPES.with(std::cell::Cell::get), before + 1);
    }

    /// A clone is its own buffer holding the same bytes: dropping one wipes
    /// it and leaves the other readable, and the other wipes on its own drop.
    #[test]
    fn a_buffer_and_its_clone_each_wipe_on_their_own_drop() {
        let wipes = || WIPES.with(std::cell::Cell::get);
        let before = wipes();
        let original = WipedBytes::new(b"s3cret-token".to_vec());
        let copy = original.clone();
        assert_eq!(copy.as_bytes(), b"s3cret-token", "the clone is a real copy");
        drop(copy);
        assert_eq!(wipes(), before + 1, "the clone wiped on its drop");
        assert_eq!(
            original.as_bytes(),
            b"s3cret-token",
            "the original is untouched"
        );
        drop(original);
        assert_eq!(wipes(), before + 2, "the original wiped on its own drop");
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
    }
}
