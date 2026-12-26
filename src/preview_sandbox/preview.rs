// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One running preview, from its start to its end, and what that end found.

#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
use super::macos;

/// How a preview's end went, with the processes a macOS end names by pid.
/// The default is an end nothing is known about: not clean, nobody named.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "without the web UI's preview route nothing reads the pids or the cause"
)]
pub(crate) struct Ended {
    /// The whole end was confirmed: every process ended, the home removed.
    pub(crate) clean: bool,
    /// The kill of the preview's process group; `None` when it was already
    /// empty, or there was none to kill. Always `None` on Linux.
    pub(crate) group: Option<GroupKill>,
    /// Processes outside the preview's group whose kill was sent; after a
    /// clean end each is confirmed ended as well. Always empty on Linux,
    /// whose namespace takes them.
    pub(crate) killed: Vec<u32>,
    /// Processes an end that is not clean found and did not kill. Always
    /// empty on Linux.
    pub(crate) left: Vec<u32>,
    /// The macOS kill, scan or reap did not settle, so processes this end
    /// does not name may be left. Always `false` on Linux.
    pub(crate) unsettled: bool,
    /// Why the macOS memory watchdog ended the preview, in its fixed words;
    /// `None` when it did not. Always `None` on Linux.
    pub(crate) cause: Option<&'static str>,
    /// The macOS home image is not known to be detached: the end kept it, its
    /// detach failed or still runs, or nobody can tell. Always `false` on
    /// Linux.
    pub(crate) home_unconfirmed: bool,
}

/// What a preview's end knows by now: told before its slow last step, for an
/// answer that cannot wait for that step, and again once it is over. Empty
/// until then, and always on Linux.
#[derive(Debug, Default, Clone)]
pub(crate) struct Known(std::sync::Arc<std::sync::Mutex<Option<Ended>>>);

#[allow(
    dead_code,
    reason = "without the web UI's preview route nothing reads it"
)]
impl Known {
    /// `ended` replaces what was told before.
    pub(crate) fn tell(&self, ended: &Ended) {
        *self.told() = Some(ended.clone());
    }

    fn told(&self) -> std::sync::MutexGuard<'_, Option<Ended>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Ended {
    /// An end nobody can tell about: it did not report in time, or not at
    /// all. On macOS neither the processes nor the home are known to be
    /// settled then; Linux says nothing of either.
    #[allow(
        dead_code,
        reason = "without the web UI's preview route nothing reads it"
    )]
    pub(crate) fn unknown() -> Self {
        Self {
            unsettled: cfg!(target_os = "macos"),
            home_unconfirmed: cfg!(target_os = "macos"),
            ..Self::default()
        }
    }

    /// This end, its killed processes led by those of the preview's fetch.
    fn with_fetch(mut self, mut fetch_killed: Vec<u32>) -> Self {
        fetch_killed.append(&mut self.killed);
        self.killed = fetch_killed;
        self
    }

    /// What an end that is not clean says of the processes: what it killed,
    /// and what it found and did not kill; then of the home, if its cleanup
    /// is open. After a scan that did not settle, a kill that was sent is not
    /// a process seen ended, and the words say so. Pids only, never a name or
    /// a path. Empty on Linux.
    #[allow(
        dead_code,
        reason = "without the web UI's preview route nothing reads it"
    )]
    pub(crate) fn unconfirmed(&self) -> Vec<String> {
        let mut parts = Vec::new();
        if let Some(group) = self.group {
            let done = if group.killed { "killed" } else { "not killed" };
            parts.push(format!("process group {} {done}", group.pid));
        }
        let killed = if self.unsettled {
            "processes killed, end not confirmed"
        } else {
            "processes killed"
        };
        for (what, pids) in [
            (killed, &self.killed),
            ("processes found, not killed", &self.left),
        ] {
            if !pids.is_empty() {
                let pids: Vec<String> = pids.iter().map(ToString::to_string).collect();
                parts.push(format!("{what}: {}", pids.join(", ")));
            }
        }
        if self.unsettled {
            let others = if self.left.is_empty() {
                "it is not known which processes are left"
            } else {
                "other processes may be left"
            };
            parts.push(others.to_owned());
        }
        if self.home_unconfirmed {
            let open = "the cleanup of its home image was not confirmed. \
                Restart the gateway; its next preview tries to clear it.";
            parts.push(open.to_owned());
        }
        parts
    }
}

/// What the kill of a macOS preview's process group did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "without the web UI's preview route nothing reads it"
)]
pub(crate) struct GroupKill {
    /// The group's id, which is its leader's pid.
    pub(crate) pid: u32,
    /// The kill was sent; `false` when the system did not take it.
    pub(crate) killed: bool,
}

/// The running sandbox of one preview, by its end of life. On Linux the
/// process is `unshare`, whose kill takes the namespace's PID 1 and
/// everything in it; dropping a `Preview` kills it too (`kill_on_drop`). On
/// macOS it is the launch's guard, which holds the home image, the helper's
/// process group and the memory watchdog; dropping it runs the same teardown
/// on a thread of its own.
#[derive(Debug)]
pub struct Preview {
    inner: Inner,
    /// Processes that the end of a macOS fetch's steps killed, before the run
    /// started; the preview's own end names them among its killed ones.
    fetch_killed: Vec<u32>,
}

/// [`Known`], and what the preview's fetch killed before it.
#[allow(
    dead_code,
    reason = "without the web UI's preview route nothing reads it"
)]
pub(crate) struct Told {
    known: Known,
    fetch_killed: Vec<u32>,
}

#[allow(
    dead_code,
    reason = "without the web UI's preview route nothing reads it"
)]
impl Told {
    /// What the end has told by now; [`Ended::unknown`] when it told nothing
    /// yet.
    pub(crate) fn so_far(&self) -> Ended {
        let ended = self.known.told().clone().unwrap_or_else(Ended::unknown);
        ended.with_fetch(self.fetch_killed.clone())
    }
}

#[derive(Debug)]
enum Inner {
    Child(tokio::process::Child),
    #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
    Guard(Box<macos::launch::Guard>),
}

/// How often a macOS preview's natural end is looked for: its leader is
/// read without being reaped, so there is no exit to wait on.
#[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
const EXIT_POLL: std::time::Duration = std::time::Duration::from_millis(20);

impl Preview {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            dead_code,
            reason = "only the Linux launch and the route's rows make one from a process"
        )
    )]
    pub(crate) fn new(child: tokio::process::Child) -> Self {
        Self {
            inner: Inner::Child(child),
            fetch_killed: Vec::new(),
        }
    }

    /// A macOS preview, held by its launch's guard.
    #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
    pub(crate) fn guarded(guard: macos::launch::Guard) -> Self {
        Self {
            inner: Inner::Guard(Box::new(guard)),
            fetch_killed: Vec::new(),
        }
    }

    /// This preview, after a fetch whose steps' ends killed `killed`.
    #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
    pub(crate) fn after_fetch(mut self, killed: Vec<u32>) -> Self {
        self.fetch_killed = killed;
        self
    }

    /// Waits for the preview's natural end and gives its exit status.
    ///
    /// # Errors
    ///
    /// The wait's own error.
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        match &mut self.inner {
            Inner::Child(child) => child.wait().await,
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            // ponytail: a poll, as the leader must stay unreaped; a blocking
            // waitid on the blocking pool if the 20 ms matters.
            Inner::Guard(guard) => loop {
                if let Some(status) = guard.try_wait()? {
                    return Ok(status);
                }
                tokio::time::sleep(EXIT_POLL).await;
            },
        }
    }

    /// The exit status if the preview has ended, without waiting.
    ///
    /// # Errors
    ///
    /// The check's own error.
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match &mut self.inner {
            Inner::Child(child) => child.try_wait(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.try_wait(),
        }
    }

    /// The preview's own process id while it runs (Linux: `unshare`'s;
    /// macOS: its group leader's).
    #[must_use]
    pub fn id(&self) -> Option<u32> {
        match &self.inner {
            Inner::Child(child) => child.id(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.id(),
        }
    }

    /// Where this preview's end puts what it knows before its slow last
    /// step: taken before [`Preview::finish`], read when that ran too long.
    #[allow(
        dead_code,
        reason = "without the web UI's preview route nothing reads it"
    )]
    pub(crate) fn known(&self) -> Told {
        let known = match &self.inner {
            Inner::Child(_) => Known::default(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.known(),
        };
        Told {
            known,
            fetch_killed: self.fetch_killed.clone(),
        }
    }

    /// Sends the kill now, without waiting: the teardown starts before any
    /// task that reaps the preview has run.
    ///
    /// # Errors
    ///
    /// The kill's own error, for one that has already been reaped.
    pub fn kill(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            Inner::Child(child) => child.start_kill(),
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(guard) => guard.kill(),
        }
    }

    /// Ends the preview: kills it (again, if [`Preview::kill`] already did:
    /// harmless before the reap, the pid is not yet free) and waits for it
    /// to be reaped, so the kill cannot reach a reused pid. Whether the reap
    /// was confirmed; on macOS, whether the whole teardown was clean.
    pub async fn end(self) -> bool {
        self.finish().await.clean
    }

    /// [`Preview::end`], with the processes a macOS end names.
    pub(crate) async fn finish(self) -> Ended {
        let ended = match self.inner {
            Inner::Child(mut child) => {
                let _ = child.start_kill();
                Ended {
                    clean: child.wait().await.is_ok(),
                    ..Ended::default()
                }
            }
            #[cfg(all(target_os = "macos", any(test, feature = "sandbox-fixtures")))]
            Inner::Guard(mut guard) => tokio::task::spawn_blocking(move || guard.finish())
                .await
                .unwrap_or_else(|_| Ended::unknown()),
        };
        ended.with_fetch(self.fetch_killed)
    }
}
