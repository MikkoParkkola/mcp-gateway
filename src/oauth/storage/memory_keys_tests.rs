// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A key source in memory, so that no test touches a real keychain.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use super::{KeyAnswer, SignInKey, SignInKeys};

const READY: u8 = 0;
const LOCKED: u8 = 1;
const LOST: u8 = 2;

/// One key, readable until a test locks or loses it.
pub(crate) struct MemoryKeys {
    key: parking_lot::Mutex<Arc<SignInKey>>,
    state: AtomicU8,
    /// Told at each answer without the active key.
    refused: tokio::sync::Notify,
    /// How many lost keys were replaced; only a web sign-in does that.
    #[cfg(feature = "webui")]
    made: AtomicU8,
}

impl MemoryKeys {
    pub(crate) fn ready() -> Arc<Self> {
        Arc::new(Self {
            key: parking_lot::Mutex::new(Arc::new(SignInKey::new([7; 32]))),
            state: AtomicU8::new(READY),
            refused: tokio::sync::Notify::new(),
            #[cfg(feature = "webui")]
            made: AtomicU8::new(0),
        })
    }

    pub(crate) fn lock(&self) {
        self.state.store(LOCKED, Ordering::SeqCst);
    }

    pub(crate) fn unlock(&self) {
        self.state.store(READY, Ordering::SeqCst);
    }

    pub(crate) fn lose(&self) {
        self.state.store(LOST, Ordering::SeqCst);
    }

    /// Ends once someone has asked for the active key in vain.
    pub(crate) async fn refusal(&self) {
        self.refused.notified().await;
    }

    #[cfg(feature = "webui")]
    pub(crate) fn made(&self) -> u8 {
        self.made.load(Ordering::SeqCst)
    }
}

impl SignInKeys for MemoryKeys {
    fn active(&self) -> KeyAnswer {
        let answer = match self.state.load(Ordering::SeqCst) {
            LOCKED => KeyAnswer::Unavailable("the keychain is locked".to_owned()),
            LOST => KeyAnswer::Lost,
            _ => return KeyAnswer::Ready(Arc::clone(&self.key.lock())),
        };
        self.refused.notify_one();
        answer
    }

    fn named(&self, id: &str) -> KeyAnswer {
        if id == self.key.lock().id {
            self.active()
        } else {
            KeyAnswer::Lost
        }
    }

    #[cfg(feature = "webui")]
    fn replace_lost(&self) -> KeyAnswer {
        if self.state.load(Ordering::SeqCst) == LOST {
            let made = self.made.fetch_add(1, Ordering::SeqCst);
            *self.key.lock() = Arc::new(SignInKey::new([100 + made; 32]));
            self.unlock();
        }
        self.active()
    }
}
