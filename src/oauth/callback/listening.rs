// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which of this gateway's own sign-ins listens on a callback address, so a
//! start that finds the port taken can say by whom.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use parking_lot::Mutex;

use super::SuccessPage;

/// Every callback address this process listens on. An address is held by one
/// listener at a time, so it is the whole key.
static LISTENING: Mutex<Vec<(SocketAddr, Arc<Waiting>)>> = Mutex::new(Vec::new());

/// The sign-in a callback server belongs to.
#[derive(Debug)]
pub(super) struct Waiting {
    pub(super) page: SuccessPage,
    pub(super) backend: OnceLock<String>,
    /// When it ends if nobody completes it, set once its link is out.
    pub(super) until: OnceLock<SystemTime>,
}

impl Waiting {
    pub(super) fn new(page: SuccessPage) -> Arc<Self> {
        Arc::new(Self {
            page,
            backend: OnceLock::new(),
            until: OnceLock::new(),
        })
    }
}

/// An address on the list for as long as this lives. Dropped before its
/// socket, so an address on the list is one that is really held.
pub(super) struct Listed {
    addr: SocketAddr,
}

impl Listed {
    pub(super) fn new(addr: SocketAddr, waiting: &Arc<Waiting>) -> Self {
        LISTENING.lock().push((addr, Arc::clone(waiting)));
        Self { addr }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        LISTENING.lock().retain(|(addr, _)| *addr != self.addr);
    }
}

/// Who holds a callback address that could not be bound.
#[cfg(feature = "webui")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortHolder {
    /// A sign-in of this gateway.
    SignIn {
        backend: String,
        /// Whether a person started it in the dashboard, and can end it there.
        from_dashboard: bool,
        until: Option<SystemTime>,
    },
    /// A program this gateway knows nothing of.
    OtherProgram,
    /// Nobody any more.
    Nobody,
}

/// Who holds `addr` now. A sign-in is named only while its listener is open.
#[cfg(feature = "webui")]
pub(crate) async fn holder_of(addr: SocketAddr) -> PortHolder {
    if let Some(ours) = sign_in_on(addr) {
        return ours;
    }
    if tokio::net::TcpListener::bind(addr).await.is_ok() {
        return PortHolder::Nobody;
    }
    // Taken by a sign-in of ours between the two looks, or not ours.
    sign_in_on(addr).unwrap_or(PortHolder::OtherProgram)
}

#[cfg(feature = "webui")]
fn sign_in_on(addr: SocketAddr) -> Option<PortHolder> {
    let listening = LISTENING.lock();
    let (_, waiting) = listening.iter().find(|(held, _)| *held == addr)?;
    Some(
        waiting
            .backend
            .get()
            .map_or(PortHolder::Nobody, |backend| PortHolder::SignIn {
                backend: backend.clone(),
                from_dashboard: waiting.page == SuccessPage::ConfirmInDashboard,
                until: waiting.until.get().copied(),
            }),
    )
}
