// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The way a macOS fetch reaches the allowlist proxy. The fetch profile can
//! only name "localhost and one port", so a front is one listener pair, IPv4
//! and IPv6 loopback on the same port, kept for the front's whole life, with
//! one fetch slot behind it. The fetch that holds the slot attaches its
//! preview's proxy, and every connection is handed to that proxy's own
//! service unchanged. [`FRONT`] keeps one front for the gateway's whole
//! life; only the test door's fetch uses it until macOS previews are on.

use std::io;
#[cfg(test)]
use std::net::SocketAddr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use super::{
    AllowlistProxy, MAX_CONNECTIONS, Shared, Status, accept_failed, lock, serve_connection,
};
use crate::preview_sandbox::Refusal;

/// The attached proxy, if a fetch holds the slot.
type Slot = Arc<Mutex<Option<Arc<Shared>>>>;

/// How many fresh port pairs are tried when another program holds the IPv6
/// half of the port the IPv4 bind was given.
const PAIR_TRIES: usize = 8;

/// The longest an unattached connection is kept to answer it 407.
const REFUSE_BOUND: Duration = Duration::from_secs(5);

/// The most request bytes read from an unattached connection before it is
/// closed: reading them first keeps the close from resetting the connection
/// before the client has read the answer.
const DRAIN: usize = 16 * 1024;

/// The listener pair and the fetch slot. The listeners stay bound for as
/// long as this value lives; dropping it aborts their accept tasks. Keeping
/// one front for the gateway's whole life is the process-wide holder's job,
/// not this type's.
pub(crate) struct Front {
    port: u16,
    /// Each listener's own address, for the rows.
    #[cfg(test)]
    addrs: Vec<SocketAddr>,
    attached: Slot,
    slot: Arc<Semaphore>,
    accept: Vec<JoinHandle<()>>,
}

/// A fetch's hold on the slot, with its proxy attached. Dropping it detaches
/// the proxy, ends that proxy's live fetch (its credential stops working and
/// every tunnel already open under it is shut, whoever forgot to revoke it),
/// and only then frees the slot.
pub(crate) struct Attached {
    attached: Slot,
    _slot: OwnedSemaphorePermit,
}

impl Drop for Attached {
    fn drop(&mut self) {
        let detached = lock(&self.attached).take();
        if let Some(shared) = detached {
            // Ends the fetch under the proxy's own lock, so the slot below
            // is freed only once every tunnel of that fetch is shut.
            shared.end_live();
        }
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        for task in &self.accept {
            task.abort();
        }
    }
}

/// The gateway's one front: bound by the first fetch that needs it and kept
/// for the rest of the process, so every fetch profile names the same port.
#[cfg(target_os = "macos")]
pub(crate) static FRONT: Holder = Holder::new();

/// Where the gateway keeps its front. A bind that fails is not kept: the next
/// fetch tries again.
pub(crate) struct Holder(tokio::sync::OnceCell<Front>);

impl Holder {
    pub(crate) const fn new() -> Self {
        Self(tokio::sync::OnceCell::const_new())
    }

    /// The front, bound with `bind` the first time.
    ///
    /// # Errors
    ///
    /// The bind failed; the refusal names the step.
    pub(crate) async fn get(
        &self,
        bind: impl FnOnce() -> io::Result<Front>,
    ) -> Result<&Front, Refusal> {
        self.0
            .get_or_try_init(|| async { bind() })
            .await
            .map_err(|e| Refusal::Step(format!("opening the fetch proxy's loopback port ({e})")))
    }
}

impl Front {
    /// Bind IPv4 loopback on a port the system picks and IPv6 loopback on
    /// the same number. A host with no IPv6 loopback gets the IPv4 listener
    /// alone. The accept tasks run on the current runtime.
    pub(crate) fn bind() -> io::Result<Self> {
        let (v4, v6) = loopback_pair()?;
        let port = v4.local_addr()?.port();
        let mut listeners = Vec::new();
        #[cfg(test)]
        let mut addrs = Vec::new();
        for listener in std::iter::once(v4).chain(v6) {
            #[cfg(test)]
            addrs.push(listener.local_addr()?);
            listener.set_nonblocking(true)?;
            listeners.push(TcpListener::from_std(listener)?);
        }
        // Every fallible step is done: the tasks start only now.
        let attached = Slot::default();
        let refusals = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let accept = listeners
            .into_iter()
            .map(|l| tokio::spawn(serve_front(l, attached.clone(), refusals.clone())))
            .collect();
        Ok(Self {
            port,
            #[cfg(test)]
            addrs,
            attached,
            slot: Arc::new(Semaphore::new(1)),
            accept,
        })
    }

    /// The one port both listeners hold.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Each listener's own address, for the rows.
    #[cfg(test)]
    pub(crate) fn local_addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// The credential of the fetch that holds the slot, for the rows that
    /// look for it where it must not be and use it once it must be dead.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn live_credential(&self) -> Option<super::Credential> {
        let shared = lock(&self.attached).clone()?;
        let live = lock(&shared.live);
        live.as_ref().map(|live| live.credential.clone())
    }

    /// Take the slot, waiting until `deadline`, and attach `proxy`: from
    /// then on every connection the front accepts goes to that proxy.
    ///
    /// One fetch per proxy: dropping the returned guard ends the attached
    /// proxy's live fetch. On the normal path it is dropped after that fetch
    /// is over (revoked, then scanned); on an early exit its drop is the
    /// cleanup that ends the fetch. A proxy is never reused for a later
    /// fetch while an older guard for it is alive.
    pub(crate) async fn attach(
        &self,
        proxy: &AllowlistProxy,
        deadline: tokio::time::Instant,
    ) -> Result<Attached, Refusal> {
        let permit = tokio::time::timeout_at(deadline, self.slot.clone().acquire_owned())
            .await
            .map_err(|_| {
                Refusal::Step(
                    "this preview's time ran out while it waited for the fetch slot, which \
                     another preview held; on macOS previews fetch one at a time"
                        .to_owned(),
                )
            })?
            .map_err(|_| Refusal::Step("the fetch slot is closed".to_owned()))?;
        // A slot granted in the same poll the deadline passed is not used.
        if tokio::time::Instant::now() >= deadline {
            return Err(Refusal::Step(
                "this preview's time ran out before its fetch could start".to_owned(),
            ));
        }
        *lock(&self.attached) = Some(proxy.shared.clone());
        Ok(Attached {
            attached: self.attached.clone(),
            _slot: permit,
        })
    }
}

/// An IPv4 and an IPv6 loopback listener on one port; the IPv6 one is
/// `None` only when the host has no IPv6 loopback.
fn loopback_pair() -> io::Result<(std::net::TcpListener, Option<std::net::TcpListener>)> {
    let mut last = io::Error::other("no port was free on both loopback addresses");
    for _ in 0..PAIR_TRIES {
        let v4 = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = v4.local_addr()?.port();
        match std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(v6) => return Ok((v4, Some(v6))),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = e,
            Err(e) if no_ipv6(&e) => {
                tracing::warn!(
                    error = %e,
                    "no IPv6 loopback; the preview proxy listens on IPv4 loopback alone"
                );
                return Ok((v4, None));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// The host has no IPv6 loopback: the address is not configured, or the
/// family is off altogether.
fn no_ipv6(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::AddrNotAvailable
        || e.raw_os_error() == Some(rustix::io::Errno::AFNOSUPPORT.raw_os_error())
}

async fn serve_front(listener: TcpListener, attached: Slot, refusals: Arc<Semaphore>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => hand_over(stream, &attached, &refusals),
            Err(error) => accept_failed(&error).await,
        }
    }
}

/// Give `stream` to the attached proxy's own service, untouched; with
/// nothing attached, answer 407 (or just close, past the connection bound).
fn hand_over(stream: TcpStream, attached: &Slot, refusals: &Arc<Semaphore>) {
    let proxy = lock(attached).clone();
    match proxy {
        Some(shared) => serve_connection(stream, &shared),
        None => {
            if let Ok(permit) = refusals.clone().try_acquire_owned() {
                tokio::spawn(refuse(stream, permit));
            }
        }
    }
}

/// The proxy's own 407 head, then a bounded drain and close.
async fn refuse(mut stream: TcpStream, _permit: OwnedSemaphorePermit) {
    let answer = async {
        stream.write_all(Status::AuthRequired.head()).await?;
        stream.shutdown().await?;
        let mut sink = [0u8; 1024];
        let mut left = DRAIN;
        while left > 0 {
            let want = left.min(sink.len());
            let n = stream.read(&mut sink[..want]).await?;
            if n == 0 {
                break;
            }
            left -= n;
        }
        io::Result::Ok(())
    };
    let _ = tokio::time::timeout(REFUSE_BOUND, answer).await;
}
