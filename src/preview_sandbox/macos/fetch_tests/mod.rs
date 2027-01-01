// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the macOS fetch rows run on: the real launch, helper, profile, proxy
//! front and home image, with a registry on this machine. In `script_rows.rs`
//! a shell script stands in for node, so a row decides what "npm" does;
//! `npm_rows.rs` has the real npm.
//!
//! The helper is the binary `PREVIEW_SANDBOX_GATEWAY_BIN` names. It and this
//! process look for nvm's node below `MCP_GATEWAY_TEST_HOME_DIR`. On CI a
//! missing one fails the row; elsewhere the row says it was skipped.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;

use super::super::fetch_registry::{TestDialer, TestResolve};
use super::super::home_image::real_tool_rows;
use super::super::home_image::root_acl::{Prepared, prepare_root};
use super::super::launch::start;
use super::super::scan::{self, Scanned};
use super::super::watchdog::Kill;
use super::*;
use crate::preview_sandbox::Started;
use crate::preview_sandbox::preview::Preview;

#[cfg(tp5)]
mod npm_rows;
pub(crate) mod route_seam;
#[cfg(tp5)]
mod script_rows;
#[cfg(tp5)]
mod uvx_rows;

/// Every start's deadline here, far past what any row waits for.
const DEADLINE: Duration = Duration::from_secs(120);
/// How long a row waits for something to happen: well short of [`DEADLINE`],
/// so a fetch that ended within it was not ended by its deadline.
const SOON: Duration = Duration::from_secs(40);

/// The product's scan for every row here, under its own name, so that no row
/// can take the silent one: the product gives its reason to the log, which
/// this test program does not show. Printed, it stands beside a failed row.
fn host_scan(mark: &str, kill: Kill, who: scan::Preview) -> Scanned {
    let scanned = super::host_scan(mark, kill, who);
    if let Some(why) = why_open(&scanned) {
        eprintln!("{why}");
    }
    scanned
}

/// Why `scanned` is not clean: the preview's own processes by pid and reason,
/// other programs' only counted; `None` for a clean one.
pub(in crate::preview_sandbox::macos) fn why_open(scanned: &Scanned) -> Option<String> {
    (!scanned.clean).then(|| {
        format!(
            "the scan after this step was not clean: settled={}, list failed or cut={}, \
             reported={:?}, unnamed={:?}",
            scanned.settled, scanned.doubt, scanned.why, scanned.unnamed
        )
    })
}

/// What `name`'s variable names, or `None` to skip where that is allowed.
fn given(name: &str) -> Option<PathBuf> {
    let found = std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.exists());
    if found.is_none() {
        let required = ["CI", "PREVIEW_SANDBOX_REQUIRED"]
            .iter()
            .any(|switch| std::env::var_os(switch).is_some());
        assert!(!required, "{name} must name what the macOS fetch rows need");
        eprintln!("skipped: {name} names nothing");
    }
    found
}

/// The `npx` files this Mac offers; none where the rows may be skipped.
fn npxs() -> Vec<PathBuf> {
    let listed = std::env::var_os("PREVIEW_ROWS_NPX").unwrap_or_default();
    let named: Vec<PathBuf> = std::env::split_paths(&listed)
        .filter(|npx| !npx.as_os_str().is_empty())
        .collect();
    for npx in &named {
        assert!(npx.exists(), "PREVIEW_ROWS_NPX: no {}", npx.display());
    }
    if named.is_empty() {
        // Says it was skipped, or fails where the rows are required.
        let _ = given("PREVIEW_ROWS_NPX");
    }
    named
}

/// One row's own parts. The front is leaked, as the gateway's own is never
/// dropped, and belongs to the row's runtime.
struct Rig {
    gateway: PathBuf,
    /// The user's home, canonical.
    user: PathBuf,
    holder: &'static Holder,
    front: &'static Front,
    prepared: Arc<Prepared>,
}

/// Run `row` on a runtime of its own; the rows that attach a real image take
/// turns.
fn on_rig<F: Future<Output = ()>>(row: impl FnOnce(Rig) -> F) {
    let Some(gateway) = given("PREVIEW_SANDBOX_GATEWAY_BIN") else {
        return;
    };
    let Some(user) = given("MCP_GATEWAY_TEST_HOME_DIR") else {
        return;
    };
    let _turn = real_tool_rows();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async { row(Rig::new(gateway, &user).await).await });
}

impl Rig {
    /// Parts on the runtime that runs this.
    async fn new(gateway: PathBuf, user: &Path) -> Self {
        let holder: &'static Holder = Box::leak(Box::new(Holder::new()));
        let front = holder.get(Front::bind).await.expect("the front");
        let prepared = prepare_root(&std::env::temp_dir()).expect("the preview root");
        Self {
            gateway,
            user: user.canonicalize().expect("a canonical home"),
            holder,
            front,
            prepared,
        }
    }

    /// `npx args`, its registry on this machine's port `registry`.
    async fn start(
        &self,
        npx: &Path,
        args: &[&str],
        registry: u16,
        ca_bundle: Option<OsString>,
        scanner: Scanner,
    ) -> Result<Started, Refusal> {
        let target = Target {
            program: npx.to_owned(),
            args: args.iter().map(OsString::from).collect(),
        };
        let seams = Seams {
            front: self.holder,
            resolve: Arc::new(TestResolve),
            connect: Arc::new(TestDialer(registry)),
            scanner,
        };
        let order = Order::with(Instant::now() + DEADLINE, ca_bundle, seams);
        start(self.gateway.clone(), target, Vec::new(), order)
            .await
            .map_err(|failed| failed.refusal)
    }

    /// The credential of the fetch that is running, once it has one.
    async fn credential(&self) -> Credential {
        until("a credential", || self.front.live_credential()).await
    }

    /// The first bytes of the front's answer when `credential` asks for the
    /// registry: its status.
    async fn status(&self, credential: &Credential) -> String {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", self.front.port()))
            .await
            .expect("the front accepts");
        let ask = [
            "CONNECT registry.npmjs.org:443 HTTP/1.1".to_owned(),
            "Host: registry.npmjs.org:443".to_owned(),
            format!("Proxy-Authorization: {}", credential.basic()),
            "\r\n".to_owned(),
        ]
        .join("\r\n");
        stream.write_all(ask.as_bytes()).await.expect("ask");
        let mut status = [0; 12];
        stream.read_exact(&mut status).await.expect("an answer");
        String::from_utf8_lossy(&status).into_owned()
    }

    /// The fetch is over for the proxy: `credential` is refused and the slot
    /// is free for the next fetch.
    async fn closed(&self, credential: &Credential) {
        assert_eq!(self.status(credential).await, "HTTP/1.1 407");
        let next = AllowlistProxy::bind(
            None,
            Arc::new(TestResolve),
            Arc::new(TestDialer(0)),
            Arc::new(System),
        )
        .expect("a proxy");
        let slot = self.front.attach(&next, Instant::now() + SOON).await;
        assert!(slot.is_ok(), "the fetch slot is still held");
    }

    /// The preview folders of this process that exist now.
    fn previews(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.prepared.folder().path())
            .expect("the gateway's folder")
            .map(|entry| entry.expect("an entry").path())
            .collect()
    }
}

/// `preview` ends clean; the row's failure says what an unclean end left open.
async fn clean(preview: Preview) {
    let started = Instant::now();
    let ended = preview.finish().await;
    let took = started.elapsed();
    assert!(
        ended.clean,
        "the end was not clean after {took:?}: {ended:?}"
    );
}

/// What `look` finds, asked again and again for up to [`SOON`].
async fn until<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let give_up = Instant::now() + SOON;
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(Instant::now() < give_up, "no {what} within {SOON:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Every process's argument list, which any user of the Mac can read.
fn argument_lists() -> Vec<String> {
    let listed = std::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "args="])
        .output()
        .expect("ps runs");
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}
