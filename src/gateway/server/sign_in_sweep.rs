// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Encrypts the saved sign-ins of earlier versions after a start.

use std::sync::Arc;

use tokio::sync::broadcast;

use super::Gateway;
use crate::oauth::TokenStorage;
use crate::oauth::client::sweep_when_ready;

impl Gateway {
    /// Encrypt them in the background, from either serve mode: neither the
    /// start nor the stop waits for it. It ends at `stop`, or when the task is
    /// aborted, and then handles no further file.
    pub(super) fn encrypt_saved_sign_ins(
        &self,
        stop: Option<broadcast::Receiver<()>>,
    ) -> tokio::task::JoinHandle<()> {
        // The demo opens nothing of the user's.
        let watch = (self.env.sign_in_key_watch()).filter(|_| self.demo.is_none());
        tokio::spawn(async move {
            let Some(watch) = watch else { return };
            // Opening a folder that is not there would make it.
            if !TokenStorage::default_folder().is_some_and(|folder| folder.exists()) {
                return;
            }
            let storage = match TokenStorage::default_location(Arc::clone(&watch) as _) {
                Ok(storage) => Arc::new(storage),
                Err(error) => {
                    tracing::warn!(%error, "Saved sign-ins could not be looked through");
                    return;
                }
            };
            let stopped = async {
                match stop {
                    Some(mut stop) => drop(stop.recv().await),
                    None => std::future::pending().await,
                }
            };
            // A look at the store under way may still finish making its key.
            tokio::select! {
                biased;
                () = stopped => {}
                () = sweep_when_ready(storage, watch) => {}
            }
        })
    }
}
