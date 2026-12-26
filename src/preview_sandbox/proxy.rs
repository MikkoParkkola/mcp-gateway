// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The allowlist proxy for a command preview's fetch phase (ADR-027, "The
//! allowlist proxy"): an HTTP CONNECT proxy that serves one Unix socket in a
//! fresh owner-only directory, one proxy per preview, and admits only the
//! package registries, behind a fresh credential per fetch.
#![cfg_attr(
    not(any(
        test,
        target_os = "linux",
        all(target_os = "macos", feature = "sandbox-fixtures")
    )),
    expect(
        dead_code,
        reason = "only the Linux launcher calls the proxy; see staged_dark.tsv"
    )
)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixListener};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Name resolution for an allowlisted host.
#[async_trait]
pub(crate) trait Resolve: Send + Sync {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

/// The outbound dial, made only to an address that passed every check.
#[async_trait]
pub(crate) trait Connect: Send + Sync {
    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream>;
}

/// A network the host answers on: an address and its prefix length (32 or
/// 128 for a single address).
pub(crate) type Owned = (IpAddr, u8);

/// The host's own networks, read on every call (never cached). A failed
/// read refuses the CONNECT: an empty list would admit the host.
pub(crate) trait Interfaces: Send + Sync {
    fn addresses(&self) -> io::Result<Vec<Owned>>;
}

/// Fills a buffer from the OS random source; injectable so a row can make it
/// fail.
type Random = fn(&mut [u8]) -> io::Result<()>;

fn os_random(bytes: &mut [u8]) -> io::Result<()> {
    use ring::rand::SecureRandom as _;
    #[allow(
        clippy::disallowed_methods,
        reason = "temp name: the proxy's private directory name"
    )]
    let filled: io::Result<()> = ring::rand::SystemRandom::new()
        .fill(bytes)
        .map_err(|_| io::Error::other("the OS random source failed"));
    filled
}

/// One fetch's proxy credential. No `Debug`: it carries the secret.
#[derive(Clone)]
pub(crate) struct Credential {
    secret: String,
}

impl Credential {
    /// 64 lowercase hex characters (32 random bytes), URL-safe as a proxy
    /// URL's password with no escaping.
    fn fresh(random: Random) -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        random(&mut bytes)?;
        Ok(Self {
            secret: hex::encode(bytes),
        })
    }

    /// 64 lowercase hex characters (32 random bytes), URL-safe as a proxy
    /// URL's password with no escaping.
    pub(crate) fn secret(&self) -> &str {
        &self.secret
    }

    /// The `Proxy-Authorization` header value for this credential: `Basic `
    /// plus standard base64 of `x:<secret>` (user `x`, the secret as the
    /// password).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only tests build the header; the caller is staged, see staged_dark.tsv"
        )
    )]
    pub(crate) fn basic(&self) -> String {
        use base64::Engine as _;
        let raw = format!("x:{}", self.secret);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }
}

/// One socket of a tunnel, kept as a duplicate descriptor so a revoke can shut
/// it down directly, without waiting for any task to be polled.
enum Half {
    Tcp(std::net::TcpStream),
    Unix(std::os::unix::net::UnixStream),
}

impl Half {
    /// Both directions; a socket already closed is no error.
    fn shut(&self) {
        let _ = match self {
            Self::Tcp(s) => s.shutdown(std::net::Shutdown::Both),
            Self::Unix(s) => s.shutdown(std::net::Shutdown::Both),
        };
    }
}

/// The fetch in progress: its credential, the token that wakes every tunnel
/// task opened under it, and the sockets of every open tunnel.
struct Live {
    id: u64,
    credential: Credential,
    closed: CancellationToken,
    tunnels: HashMap<u64, [Half; 2]>,
    next_tunnel: u64,
    deadline: tokio::task::AbortHandle,
}

impl Drop for Live {
    /// End the fetch: wake the tunnel tasks, and shut every tunnel's sockets
    /// now. Every `Live` is dropped with the proxy's `live` lock held, so a
    /// second revoker waits until every socket of this fetch is shut. A
    /// `Live` dropped by a panic (a failed spawn in `begin_fetch`) ends the
    /// same way.
    fn drop(&mut self) {
        // Takes no lock on `live` and never awaits, so running it under that
        // lock cannot deadlock.
        self.deadline.abort();
        self.closed.cancel();
        for halves in self.tunnels.values() {
            for half in halves {
                half.shut();
            }
        }
    }
}

struct Shared {
    live: Mutex<Option<Live>>,
    /// One permit per connection being served.
    permits: Arc<tokio::sync::Semaphore>,
    /// The time bounds; rows replace them.
    bounds: Mutex<Bounds>,
    /// Counts fetches, so a tunnel admitted under one fetch can never be
    /// registered into the next.
    fetches: std::sync::atomic::AtomicU64,
    resolve: Arc<dyn Resolve>,
    connect: Arc<dyn Connect>,
    interfaces: Arc<dyn Interfaces>,
    /// The only authorities a CONNECT may name; `bind` sets the registries,
    /// and a row may swap them.
    allowed: Mutex<&'static [&'static str]>,
    /// Runs as a revoke's teardown starts, before its sockets shut.
    #[cfg(test)]
    on_end: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Connections handed to this proxy's service, for the rows.
    #[cfg(test)]
    served: std::sync::atomic::AtomicUsize,
}

impl Shared {
    /// End whatever fetch is live, under the lock (its Drop shuts the
    /// tunnels): a second ender waits for this teardown.
    fn end_live(&self) {
        drop(lock(&self.live).take());
    }

    fn revoke(&self, credential: &Credential) {
        // Ended under the lock (its Drop shuts the tunnels): a second revoker
        // waits for this teardown.
        let mut live = lock(&self.live);
        if let Some(old) = live.take_if(|l| l.credential.secret == credential.secret) {
            #[cfg(test)]
            self.before_teardown();
            drop(old);
        }
    }

    /// A row's hook, when one is set.
    #[cfg(test)]
    fn before_teardown(&self) {
        if let Some(hook) = self
            .on_end
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            hook();
        }
    }
}

/// The gateway's allowlist proxy: one Unix socket in a fresh owner-only
/// directory, one proxy per preview.
pub(crate) struct AllowlistProxy {
    unix_path: PathBuf,
    shared: Arc<Shared>,
    /// The accept loop, aborted when the proxy drops.
    accept: JoinHandle<()>,
    random: Random,
}

impl AllowlistProxy {
    /// Bind one Unix socket in a fresh owner-only directory, one proxy per
    /// preview, under `runtime_dir` (the `XDG_RUNTIME_DIR` value) when it is
    /// absolute, else the temp dir. The listener stays bound for the proxy's life; outside a
    /// fetch it answers 407 to everything.
    ///
    /// Synchronous on purpose: the sockets are bound with `std` and handed to
    /// tokio, so a preview's proxy needs no `await` to exist. The
    /// accept task is spawned, so a runtime context must be current.
    pub(crate) fn bind(
        runtime_dir: Option<std::ffi::OsString>,
        resolve: Arc<dyn Resolve>,
        connect: Arc<dyn Connect>,
        interfaces: Arc<dyn Interfaces>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            live: Mutex::new(None),
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)),
            bounds: Mutex::new(BOUNDS),
            fetches: std::sync::atomic::AtomicU64::new(0),
            resolve,
            connect,
            interfaces,
            allowed: Mutex::new(&admission::ALLOWED),
            #[cfg(test)]
            on_end: Mutex::new(None),
            #[cfg(test)]
            served: std::sync::atomic::AtomicUsize::new(0),
        });
        // Every fallible step comes first, so a failure leaves no task or
        // directory behind; the task is spawned only once all is bound.
        let base = runtime_base(runtime_dir);
        socket_path_fits(&base)?;
        let dir = private_dir(&base)?;
        let unix_path = dir.join(SOCKET_NAME);
        let unix = std::os::unix::net::UnixListener::bind(&unix_path)
            .and_then(|l| l.set_nonblocking(true).map(|()| l))
            .and_then(UnixListener::from_std)
            .inspect_err(|_| {
                let _ = std::fs::remove_dir_all(&dir);
            })?;
        let accept = tokio::spawn(serve(unix, shared.clone()));
        Ok(Self {
            unix_path,
            shared,
            accept,
            random: os_random,
        })
    }

    /// The proxy's socket, beside which the Linux launcher puts its own.
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(dead_code, reason = "a macOS fetch comes through the front")
    )]
    pub(crate) fn unix_path(&self) -> &Path {
        &self.unix_path
    }

    /// How many fetches have begun: past zero, a credential has been issued.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only the Linux fetch step reads it")
    )]
    pub(crate) fn fetches_begun(&self) -> u64 {
        self.shared
            .fetches
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The authorities this proxy admits, joined by ", " with their ports:
    /// what the isolation record shows for a fetch.
    pub(crate) fn allowlist(&self) -> String {
        lock(&self.shared.allowed).join(", ")
    }

    /// Swap the admitted authorities, for the rows.
    #[cfg(test)]
    pub(crate) fn set_allowlist_for_test(&self, allowed: &'static [&'static str]) {
        *lock(&self.shared.allowed) = allowed;
    }

    /// Replace the time bounds, for the rows.
    #[cfg(test)]
    pub(crate) fn set_bounds(&self, bounds: Bounds) {
        *self
            .shared
            .bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = bounds;
    }

    /// How many tunnels the live fetch has open, for the rows.
    #[cfg(test)]
    pub(crate) fn open_tunnels(&self) -> usize {
        lock(&self.shared.live)
            .as_ref()
            .map_or(0, |l| l.tunnels.len())
    }

    /// The live fetch's credential, for the row that tries it after the
    /// helper died.
    #[cfg(test)]
    pub(crate) fn live_credential(&self) -> Option<Credential> {
        lock(&self.shared.live)
            .as_ref()
            .map(|l| l.credential.clone())
    }

    /// How many connections this proxy's service was handed, for the rows.
    #[cfg(test)]
    pub(crate) fn served(&self) -> usize {
        self.shared.served.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Install `hook` to run as each revoke's teardown starts, for the rows.
    #[cfg(test)]
    pub(crate) fn set_on_end(&self, hook: Box<dyn Fn() + Send + Sync>) {
        *self
            .shared
            .on_end
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Start a fetch: a fresh credential, valid until [`Self::revoke`]. Any
    /// earlier fetch's credential and tunnels end here too. A failed random
    /// source refuses this preview only; the gateway carries on.
    ///
    /// The fetch ends at `deadline`.
    pub(crate) fn begin_fetch(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Credential, super::Refusal> {
        // The old fetch leaves and the new one arrives under one lock hold,
        // so no tunnel can register into either in between.
        let mut live = lock(&self.shared.live);
        let old = live.take();
        let made = Credential::fresh(self.random);
        if let Ok(credential) = &made {
            let id = self
                .shared
                .fetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let shared = Arc::downgrade(&self.shared);
            let timer_credential = credential.clone();
            let timer = tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                if let Some(shared) = shared.upgrade() {
                    shared.revoke(&timer_credential);
                }
            });
            *live = Some(Live {
                id,
                credential: credential.clone(),
                closed: CancellationToken::new(),
                tunnels: HashMap::new(),
                next_tunnel: 0,
                deadline: timer.abort_handle(),
            });
        }
        // The old fetch ends with the lock still held; its Drop shuts its
        // tunnels.
        drop(old);
        drop(live);
        made.map_err(|e| super::Refusal::Step(format!("generating the fetch credential ({e})")))
    }

    /// Revoke a fetch's credential: it stops working and its tunnels close.
    pub(crate) fn revoke(&self, credential: &Credential) {
        self.shared.revoke(credential);
    }
}

impl Drop for AllowlistProxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.shared.end_live();
        if let Some(dir) = self.unix_path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The proxy's locks hold no invariant a panic could break, so a poisoned
/// one is used.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The most connections the proxy serves at once, tunnels included. A
/// preview's fetch opens a handful; the bound is generous, and exists so a
/// hostile local client cannot spend the gateway's descriptors and tasks
/// before any credential is checked.
const MAX_CONNECTIONS: usize = 64;

/// The proxy's time bounds; rows shorten them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bounds {
    /// Admission.
    pub(crate) admit: Duration,
    /// The request head.
    pub(crate) head: Duration,
    /// Each dial.
    pub(crate) dial: Duration,
    /// A tunnel's life.
    pub(crate) splice: Duration,
}

/// The design's bounds.
pub(crate) const BOUNDS: Bounds = Bounds {
    admit: Duration::from_secs(30),
    head: Duration::from_secs(5),
    dial: Duration::from_secs(5),
    splice: Duration::from_secs(30),
};

/// Serve one accepted connection, or drop it (closing it) when the proxy
/// is already serving [`MAX_CONNECTIONS`].
fn serve_connection<S: Tunnel + 'static>(stream: S, shared: &Arc<Shared>) {
    #[cfg(test)]
    shared
        .served
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
        tracing::debug!("preview proxy at its connection bound; dropped a connection");
        return;
    };
    let shared = shared.clone();
    tokio::spawn(async move {
        let _permit = permit;
        handle(stream, shared).await;
    });
}

/// An accept error is usually transient (descriptors exhausted, a connection
/// aborted before it was accepted); the listener must outlive it.
async fn accept_failed(error: &io::Error) {
    tracing::debug!(%error, "preview proxy accept failed; carrying on");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
}

fn copy_bounds(m: &Mutex<Bounds>) -> Bounds {
    *m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A listener the accept loop can run over: the Unix socket, or a row's
/// fake that fails on cue.
#[async_trait]
trait Accept: Send + Sync + 'static {
    type Stream: Tunnel + 'static;
    async fn accept(&self) -> io::Result<Self::Stream>;
}

#[async_trait]
impl Accept for UnixListener {
    type Stream = tokio::net::UnixStream;
    async fn accept(&self) -> io::Result<tokio::net::UnixStream> {
        UnixListener::accept(self).await.map(|(stream, _)| stream)
    }
}

async fn serve<A: Accept>(listener: A, shared: Arc<Shared>) {
    loop {
        match listener.accept().await {
            Ok(stream) => serve_connection(stream, &shared),
            Err(error) => accept_failed(&error).await,
        }
    }
}

/// Where a preview's private directory goes: `$XDG_RUNTIME_DIR` when it is
/// an absolute path, else the temp dir.
pub(super) fn runtime_base(xdg: Option<std::ffi::OsString>) -> PathBuf {
    match xdg {
        Some(value) if Path::new(&value).is_absolute() => PathBuf::from(value),
        _ => std::env::temp_dir(),
    }
}

/// The private directory's name: this prefix, then 16 random hex digits.
/// Kept short, because the socket's whole path must fit the system's limit.
const DIR_PREFIX: &str = "gwp-";

/// The proxy socket's file name.
const SOCKET_NAME: &str = "proxy.sock";

/// The control socket's file name: the Linux launcher binds it in the
/// proxy's directory, beside the proxy's socket, for a fetch.
pub(super) const CONTROL_SOCKET_NAME: &str = "control.sock";

/// The longest socket name bound in the proxy's directory on this system:
/// on Linux the launcher's control socket; on macOS the proxy's own, the
/// only one there.
const LONGEST_SOCKET_NAME: &str = if cfg!(target_os = "linux") {
    CONTROL_SOCKET_NAME
} else {
    SOCKET_NAME
};

/// The longest socket path the system binds: the socket address's path field
/// (104 bytes on macOS, 108 on Linux) less its terminating zero byte.
const SOCKET_PATH_MAX: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

/// Refuse, before anything is made, a base whose sockets would pass the
/// system's path limit; the error names the base, the part the operator can
/// shorten, never a socket's path. The path is measured as it will be built,
/// with a directory name of the real length, so a base written with a
/// trailing separator is measured exactly too.
fn socket_path_fits(base: &Path) -> io::Result<()> {
    let longest = base
        .join(format!("{DIR_PREFIX}{}", "0".repeat(16)))
        .join(LONGEST_SOCKET_NAME);
    if longest.as_os_str().len() > SOCKET_PATH_MAX {
        return Err(io::Error::other(format!(
            "the proxy's socket path is too long for this system; set a shorter \
             temporary or runtime directory than {}",
            base.display()
        )));
    }
    Ok(())
}

/// A fresh owner-only directory under `base`, with a random name so another local user cannot pre-create
/// it; made exclusively, so an existing path is an error and a new name is
/// tried.
pub(super) fn private_dir(base: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut last = io::Error::other("no private directory name was free");
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        os_random(&mut bytes)?;
        let name = hex::encode(bytes);
        let dir = base.join(format!("{DIR_PREFIX}{name}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// A stream a tunnel can run over: its duplicate descriptor is what a revoke
/// shuts down.
trait Tunnel: AsyncRead + AsyncWrite + Unpin + Send {
    fn half(&self) -> io::Result<Half>;
}

impl Tunnel for TcpStream {
    fn half(&self) -> io::Result<Half> {
        use std::os::fd::AsFd as _;
        Ok(Half::Tcp(std::net::TcpStream::from(
            self.as_fd().try_clone_to_owned()?,
        )))
    }
}

impl Tunnel for tokio::net::UnixStream {
    fn half(&self) -> io::Result<Half> {
        use std::os::fd::AsFd as _;
        Ok(Half::Unix(std::os::unix::net::UnixStream::from(
            self.as_fd().try_clone_to_owned()?,
        )))
    }
}

/// The fetch a request was admitted under.
struct Fetch {
    id: u64,
    closed: CancellationToken,
}

/// Record a tunnel's two sockets under its fetch, if that fetch is still the
/// live one: the check and the insert are one lock hold, so a revoke either
/// sees the tunnel (and shuts it) or has already made this return `None`.
fn register(shared: &Shared, fetch: &Fetch, halves: [Half; 2]) -> Option<u64> {
    let mut live = lock(&shared.live);
    let live = live.as_mut().filter(|l| l.id == fetch.id)?;
    let id = live.next_tunnel;
    live.next_tunnel += 1;
    live.tunnels.insert(id, halves);
    Some(id)
}

/// A tunnel's place in its fetch's registry, given up when this drops.
struct Registered {
    shared: Arc<Shared>,
    fetch: u64,
    tunnel: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(live) = lock(&self.shared.live)
            .as_mut()
            .filter(|l| l.id == self.fetch)
        {
            live.tunnels.remove(&self.tunnel);
        }
    }
}

async fn handle<S>(mut client: S, shared: Arc<Shared>)
where
    S: Tunnel,
{
    let bounds = copy_bounds(&shared.bounds);
    let admitted = tokio::time::timeout(bounds.admit, admit(&mut client, &shared, bounds))
        .await
        .unwrap_or(Err(Status::BadGateway));
    match admitted {
        Ok((mut upstream, fetch)) => {
            let (Ok(mine), Ok(theirs)) = (client.half(), upstream.half()) else {
                let _ = client.write_all(Status::BadGateway.head()).await;
                return;
            };
            let halves = [mine, theirs];
            // Registered before the 200 goes out: a fetch revoked meanwhile
            // never gets a tunnel it could use.
            let Some(tunnel) = register(&shared, &fetch, halves) else {
                let _ = client.write_all(Status::AuthRequired.head()).await;
                return;
            };
            // Leaves the registry however this task ends, a drop included.
            let _registered = Registered {
                shared: shared.clone(),
                fetch: fetch.id,
                tunnel,
            };
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_ok()
            {
                // A revoke shuts both sockets itself; the token is the
                // wake-up for this task. The tunnel's sockets close when
                // this task returns and `_registered` drops, which also
                // takes the tunnel out of the registry.
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                    () = fetch.closed.cancelled() => {}
                    () = tokio::time::sleep(bounds.splice) => {}
                }
            }
        }
        Err(status) => {
            tracing::debug!(?status, "preview proxy refused a request");
            let _ = client.write_all(status.head()).await;
        }
    }
}

/// The production parts: the system resolver (the proxy applies the
/// SSRF deny list to its answer itself and dials only what it checked), a
/// plain dial, and the host's own addresses read at each call (from /proc on
/// Linux, from the interface list on macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct System;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[async_trait]
impl Resolve for System {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        use crate::security::ssrf::HostResolver as _;
        crate::security::ssrf::SystemResolver
            .lookup(host)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[async_trait]
impl Connect for System {
    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(addr).await
    }
}

mod admission;
use admission::{Status, admit};
mod host_addresses;
use host_addresses::within;
#[cfg(any(target_os = "macos", test))]
mod front;
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
pub(crate) use front::{Attached, FRONT, Front, Holder};
#[cfg(any(target_os = "macos", test))]
mod host_addresses_macos;

#[cfg(tp1)]
#[cfg(test)]
#[path = "proxy_tests/mod.rs"]
mod tests;
