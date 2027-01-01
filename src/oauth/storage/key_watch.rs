// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tells the sweep that a key can be had, as soon as any use of a saved
//! sign-in finds it. So nobody has to ask a locked store again and again.

use std::sync::Arc;

use tokio::sync::Notify;
use tokio::sync::futures::Notified;

use super::{KeyAnswer, SignInKeys};

/// A key source that wakes whoever waits when it has the active key.
#[derive(Debug)]
pub(crate) struct KeyWatch {
    keys: Arc<dyn SignInKeys>,
    found: Notify,
}

impl KeyWatch {
    pub(crate) fn new(keys: Arc<dyn SignInKeys>) -> Self {
        Self {
            keys,
            found: Notify::new(),
        }
    }

    /// Ends at the next answer that has the active key.
    pub(crate) fn next_found(&self) -> Notified<'_> {
        self.found.notified()
    }

    fn told(&self, answer: KeyAnswer) -> KeyAnswer {
        if matches!(answer, KeyAnswer::Ready(_)) {
            self.found.notify_waiters();
        }
        answer
    }
}

impl SignInKeys for KeyWatch {
    fn active(&self) -> KeyAnswer {
        self.told(self.keys.active())
    }

    /// No news: an older key that opens a file says nothing of the active one.
    fn named(&self, id: &str) -> KeyAnswer {
        self.keys.named(id)
    }

    fn for_file_of(&self, id: &str) -> KeyAnswer {
        self.told(self.keys.for_file_of(id))
    }

    #[cfg(feature = "webui")]
    fn replace_lost(&self) -> KeyAnswer {
        self.told(self.keys.replace_lost())
    }
}
