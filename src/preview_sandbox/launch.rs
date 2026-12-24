// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The launch pieces every OS's sandbox shares (ADR-027): the one start,
//! the refused launch's ending, and the kill-and-reap with its cap. Off
//! Linux they wait for the macOS flip.
#![cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "the macOS sandbox uses them after the macOS flip")
)]

use std::future::Future;
use std::pin::Pin;

use tokio::process::{Child, ChildStderr};

use super::{Refusal, StartFailed, TEARDOWN_CAP};

/// The one start: `prepare` on the blocking pool (it probes versions and
/// binds sockets, so it may block), under the caller's runtime; past
/// `deadline` once it returns, a refusal and no launch; otherwise `launch`.
pub(super) async fn start_with<X, T, L>(
    prepare: impl FnOnce() -> Result<X, Refusal> + Send + 'static,
    launch: impl FnOnce(X) -> L,
    deadline: tokio::time::Instant,
) -> Result<T, Box<super::StartFailed>>
where
    X: Send + 'static,
    L: std::future::Future<Output = Result<T, Box<super::StartFailed>>>,
{
    let refused = |refusal| {
        Box::new(super::StartFailed {
            refusal,
            unreaped: None,
        })
    };
    let handle = tokio::runtime::Handle::current();
    let prepared = tokio::task::spawn_blocking(move || {
        // Binding the sockets needs the runtime for the whole prepare.
        let _entered = handle.enter();
        prepare()
    })
    .await
    .map_err(|e| refused(Refusal::Step(format!("preparing the preview ({e})"))))?
    .map_err(refused)?;
    // Checked once the prepare is back, never raced against it: a prepare
    // that finished late is refused, never launched.
    if tokio::time::Instant::now() >= deadline {
        return Err(refused(Refusal::Step(
            "the preview's deadline passed before the launch".into(),
        )));
    }
    launch(prepared).await
}

/// How a refused launch ended, for the one caller that may read stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum How {
    /// A status, a session error or a fetch that had begun decided it.
    Reported,
    /// `unshare` ended first, with no status and no credential out: the host
    /// refused before any helper step could be reported.
    EndedSilently,
}

/// A refused launch's ending: how it ended and the child's untouched
/// stderr, taken before the kill. Only the probe reads that stderr.
pub(super) struct Ending {
    pub(super) how: How,
    pub(super) stderr: Option<ChildStderr>,
}

/// The wait a refused launch gives its killed `unshare`: production waits
/// for the exit; rows pass futures that never end or end on cue.
pub(super) type Reap = for<'c> fn(&'c mut Child) -> Pin<Box<dyn Future<Output = ()> + Send + 'c>>;

/// The production [`Reap`]: the child's own exit.
pub(super) fn reap_exit(child: &mut Child) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
    Box::pin(async move {
        let _ = child.wait().await;
    })
}

/// The refusal when `unshare` ended before any status: fixed words, since
/// once a credential was out its stderr may hold npm output, URLs or paths,
/// and before that it may hold what a queued helper wrote for the target.
pub(super) fn ended_first(credential_issued: bool) -> (Refusal, How) {
    if credential_issued {
        (
            Refusal::Step("the fetch (the sandbox ended before it finished)".into()),
            How::Reported,
        )
    } else {
        (
            Refusal::Step("the sandbox helper sent no valid status".into()),
            How::EndedSilently,
        )
    }
}

/// Kill `child` and give `reap` up to [`TEARDOWN_CAP`]: reaped in time, the
/// refusal alone; not, the killed process rides back with it.
pub(super) async fn tear_down(mut child: Child, refusal: Refusal, reap: Reap) -> StartFailed {
    // Ignored: unshare may already be gone.
    let _ = child.start_kill();
    let reaped = tokio::time::timeout(TEARDOWN_CAP, reap(&mut child))
        .await
        .is_ok();
    StartFailed {
        refusal,
        unreaped: (!reaped).then(|| super::Preview::new(child)),
    }
}
