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
    #[cfg_attr(
        not(feature = "webui"),
        expect(dead_code, reason = "only the web UI names who holds a port")
    )]
    backend: String,
    /// When it ends if nobody completes it, set once its link is out.
    pub(super) until: OnceLock<SystemTime>,
}

impl Waiting {
    pub(super) fn new(page: SuccessPage, backend: &str) -> Arc<Self> {
        Arc::new(Self {
            page,
            backend: backend.to_owned(),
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
        until: Option<SystemTime>,
    },
    /// A program this gateway knows nothing of.
    OtherProgram,
    /// Nobody any more, as far as this gateway can tell.
    Nobody,
}

/// Who holds `addr` now. A sign-in is named only while its listener is open.
#[cfg(feature = "webui")]
pub(crate) async fn holder_of(addr: SocketAddr) -> PortHolder {
    if let Some(ours) = sign_in_on(addr) {
        return ours;
    }
    match tokio::net::TcpListener::bind(addr).await {
        // Taken by a sign-in of ours between the two looks, or not ours.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            sign_in_on(addr).unwrap_or(PortHolder::OtherProgram)
        }
        _ => PortHolder::Nobody,
    }
}

#[cfg(feature = "webui")]
fn sign_in_on(addr: SocketAddr) -> Option<PortHolder> {
    let listening = LISTENING.lock();
    let (_, waiting) = listening.iter().find(|(held, _)| *held == addr)?;
    Some(PortHolder::SignIn {
        backend: waiting.backend.clone(),
        until: waiting.until.get().copied(),
    })
}
