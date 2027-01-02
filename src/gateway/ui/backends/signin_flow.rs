// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The engine of a UI sign-in: it starts the login on a task of its own that
//! owns the backend's login gate until the flow ends, moves the flow through
//! its two windows, and records how it ended. The routes only ask it things.

use std::sync::Arc;

use axum::http::StatusCode;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::ending::google_elsewhere;
use crate::backend::Backend;
use crate::backend::sign_in_flow::{Flow, Outcome, Phase};
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::router::AppState;
use crate::oauth::client::sign_in::{PendingGrant, UiSink};
use crate::oauth::login_gate::{Begin, Lead};
use crate::oauth::{OAUTH_AUTHORIZATION_WINDOW, OAuthClient, PortHolder, holder_of};
use crate::{Error, Result};

/// Who holds a login that is in the way of a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Holder {
    /// A sign-in started from the dashboard.
    Dashboard,
    /// A command-line or startup login.
    Gateway,
}

impl Holder {
    /// The word the answer shows.
    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::Gateway => "gateway",
        }
    }
}

/// How a start ended.
pub(super) enum Started {
    /// The login is running; this is its link, once.
    Link {
        url: String,
        attempt_id: String,
        expires_at: std::time::SystemTime,
        /// How many other saved sign-ins went with a lost key, if any did.
        lost: Option<usize>,
    },
    /// Another login holds the gate.
    InProgress {
        holder: Holder,
        expires_at: std::time::SystemTime,
        retry_after_secs: u64,
    },
    /// The backend was restarted or stopped while the start was discovering.
    Cancelled,
    /// Something holds the callback port.
    PortBusy {
        port: u16,
        holder: PortHolder,
        /// The system's own reason, for the log.
        error: Error,
    },
}

/// A random, URL-safe attempt id.
fn new_attempt_id() -> String {
    use base64::Engine as _;
    use rand::RngExt as _;
    #[allow(
        clippy::disallowed_methods,
        reason = "id: a 16-byte sign-in attempt id"
    )]
    let bytes: [u8; 16] = rand::rng().random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The answer for a start that finds a login in the way.
fn in_progress(backend: &Backend) -> Started {
    let flow = backend.with_flow(|slot| {
        slot.as_ref()
            .map(|flow| (flow.until_at, flow.retry_after_secs()))
    });
    if let Some((expires_at, retry_after_secs)) = flow {
        return Started::InProgress {
            holder: Holder::Dashboard,
            expires_at,
            retry_after_secs,
        };
    }
    // A login the gate holds that is not ours: its own end is the gate's.
    let left = backend
        .login_gate
        .current_end()
        .map_or(OAUTH_AUTHORIZATION_WINDOW, |end| {
            end.saturating_duration_since(Instant::now())
        });
    Started::InProgress {
        holder: Holder::Gateway,
        expires_at: crate::clock::system_time_or_before_epoch() + left,
        retry_after_secs: left.as_secs() + u64::from(left.subsec_nanos() > 0),
    }
}

/// Start a sign-in on `backend` for `owner`: take the login gate, record the
/// flow, run the login on a task that keeps the gate, and wait for its link.
///
/// # Errors
///
/// Returns an error when the client cannot be built or the login ends before
/// it has a link.
pub(super) async fn start(
    state: &Arc<AppState>,
    backend: &Arc<Backend>,
    owner: String,
    caller: Option<AuthenticatedClient>,
) -> Result<Started> {
    if backend.with_flow(|slot| slot.is_some()) {
        return Ok(in_progress(backend));
    }
    let windows = backend.sign_in_windows();
    // Admission first: the gate's epoch is read before anything slow, so a
    // restart during discovery is seen, and discovery ends at the start window.
    let epoch = backend.login_gate.epoch();
    // One start window from admission, shared by discovery and the login.
    let deadline = Instant::now() + windows.start;
    let admitted_at = crate::clock::system_time_or_before_epoch();
    let discovered = tokio::select! {
        biased;
        () = backend.login_gate.revoked_since(epoch) => return Ok(Started::Cancelled),
        () = tokio::time::sleep_until(deadline) => {
            return Err(Error::AuthorizationIncomplete {
                backend: backend.name.clone(),
                window_secs: windows.start.as_secs(),
            });
        }
        client = backend.sign_in_client() => client,
    };
    let client = discovered?;
    let lead = match backend.login_gate.begin(Some(epoch), None) {
        Begin::Lead(lead) => lead,
        Begin::Refused => return Ok(Started::Cancelled),
        _ => return Ok(in_progress(backend)),
    };
    lead.set_end(deadline);
    let lost = client.replace_lost_key().filter(|others| *others > 0);
    let attempt_id = new_attempt_id();
    let (outcome_tx, outcome_rx) = oneshot::channel();
    let flow = Flow {
        owner,
        attempt_id: attempt_id.clone(),
        phase: Phase::AwaitingCallback,
        until: deadline,
        until_at: admitted_at + windows.start,
        grant: None,
        wait_generation: 0,
        caller,
        outcome: Some(outcome_tx),
        attempt: lead.attempt(),
        cancel: lead.cancel_token().clone(),
        client: Arc::clone(&client),
    };
    let expires_at = flow.until_at;
    backend.with_flow(|slot| *slot = Some(flow));

    let (link_tx, link_rx) = oneshot::channel();
    let (callback_tx, callback_rx) = oneshot::channel();
    let run = Run {
        state: Arc::clone(state),
        backend: Arc::clone(backend),
        client,
        attempt_id: attempt_id.clone(),
        deadline,
    };
    let sink = UiSink {
        link: link_tx,
        callback: callback_tx,
        confirm_window: windows.confirm,
    };
    let mut unless_linked = UnlessLinked {
        backend: Arc::clone(backend),
        attempt_id: attempt_id.clone(),
        cancel: lead.cancel_token().clone(),
        linked: false,
    };
    let login = tokio::spawn(run.drive(lead, sink, callback_rx, outcome_rx));
    match link_rx.await {
        Ok(Ok(url)) => {
            unless_linked.linked = true;
            Ok(Started::Link {
                url,
                attempt_id,
                expires_at,
                lost,
            })
        }
        // No link: the login failed, and its task ends at once with the reason.
        // It cannot be waiting in `hold` for a decision: a web sign-in takes up
        // no stored one, and `issue_token` sends the link before it waits for
        // the callback, without which there is no grant.
        no_link => {
            let error = match login.await {
                Ok(Err(error)) => error,
                _ => Error::OAuth("the sign-in ended before it had a link".to_owned()),
            };
            match no_link {
                Ok(Err(addr)) => Ok(Started::PortBusy {
                    port: addr.port(),
                    holder: holder_of(addr).await,
                    error,
                }),
                _ => Err(error),
            }
        }
    }
}

/// Cancels the attempt and clears its flow unless the start handed its link
/// back: a request dropped before that has no handle left to cancel with.
struct UnlessLinked {
    backend: Arc<Backend>,
    attempt_id: String,
    cancel: tokio_util::sync::CancellationToken,
    linked: bool,
}

impl Drop for UnlessLinked {
    fn drop(&mut self) {
        if self.linked {
            return;
        }
        self.cancel.cancel();
        self.backend.with_flow(|slot| {
            if slot
                .as_ref()
                .is_some_and(|f| f.attempt_id == self.attempt_id)
            {
                slot.take();
            }
        });
    }
}

/// What the engine's task carries.
struct Run {
    state: Arc<AppState>,
    backend: Arc<Backend>,
    client: Arc<OAuthClient>,
    attempt_id: String,
    deadline: Instant,
}

impl Run {
    /// Take the flow out of its slot if it is still this attempt's.
    fn take_flow(&self) -> Option<Flow> {
        self.backend.with_flow(|slot| {
            if slot
                .as_ref()
                .is_some_and(|f| f.attempt_id == self.attempt_id)
            {
                slot.take()
            } else {
                None
            }
        })
    }

    /// The callback landed: the confirm window starts now.
    fn callback_landed(&self, lead: &Lead) {
        let at = Instant::now() + self.backend.sign_in_windows().confirm;
        let generation = self.backend.auth_wait_generation();
        self.backend.with_flow(|slot| {
            if let Some(flow) = slot.as_mut().filter(|f| f.attempt_id == self.attempt_id) {
                flow.phase = Phase::AwaitingConfirm;
                flow.wait_generation = generation;
                flow.end_at(at);
            }
        });
        lead.set_end(at);
    }

    /// Run the login to its end, then wait out the confirm window.
    ///
    /// # Errors
    ///
    /// Returns the login's own error when it ends without a grant.
    async fn drive(
        self,
        lead: Lead,
        ui: UiSink,
        callback: oneshot::Receiver<()>,
        outcome: oneshot::Receiver<Outcome>,
    ) -> Result<()> {
        let mut lead = lead;
        let cancel = lead.cancel_token().clone();
        let listeners = lead.take_listeners_guard();
        let auth = self
            .client
            .authorize_for_ui(&cancel, listeners, self.deadline, ui);
        let granted = self.watch_login(&lead, auth, callback).await;
        match granted {
            Ok(grant) => {
                self.hold(lead, grant, outcome).await;
                Ok(())
            }
            Err(error) => {
                if let Some(flow) = self.take_flow() {
                    self.record_end(&flow, &error);
                }
                lead.end(Some(&error));
                Err(error)
            }
        }
    }

    /// Wait for the login, starting the confirm window the moment its callback
    /// signal is seen.
    async fn watch_login<F>(
        &self,
        lead: &Lead,
        auth: F,
        callback: oneshot::Receiver<()>,
    ) -> Result<PendingGrant>
    where
        F: std::future::Future<Output = Result<PendingGrant>>,
    {
        tokio::pin!(auth);
        tokio::pin!(callback);
        let mut called = false;
        loop {
            // Biased to the callback: it is sent before the code is redeemed,
            // so when both are ready the callback must be seen first, or the
            // confirm window would never start.
            tokio::select! {
                biased;
                landed = &mut callback, if !called => {
                    called = true;
                    if landed.is_ok() {
                        self.callback_landed(lead);
                    }
                }
                result = &mut auth => return result,
            }
        }
    }

    /// Keep the grant until a decision takes it or the window ends.
    async fn hold(
        &self,
        lead: Lead,
        grant: crate::oauth::client::sign_in::PendingGrant,
        mut outcome: oneshot::Receiver<Outcome>,
    ) {
        #[cfg(test)]
        self.backend.sign_in.hold_pause.pause().await;
        // Re-checked under the flow lock after the exchange. This covers an
        // exchange that already returned before a cancel took effect: the
        // cancel took the flow out, and a later start may have put another
        // attempt's flow in its place. The grant is then dropped and wiped
        // here, never stored on a flow that is not this attempt's.
        let until = self.backend.with_flow(|slot| {
            // A backstop: while this task holds the login gate no other attempt
            // can have a flow, so this filter cannot take effect today. The live
            // guard is `cancel_flow` taking the flow out of the slot.
            let flow = slot.as_mut().filter(|f| f.attempt_id == self.attempt_id)?;
            flow.grant = Some(grant);
            Some(flow.until)
        });
        let Some(until) = until else {
            return lead.end(Some(&self.cancelled()));
        };
        let cancel = lead.cancel_token().clone();
        let mut unsaved = None;
        let end = tokio::select! {
            biased;
            decided = &mut outcome => decided,
            () = cancel.cancelled() => match self.take_flow() {
                // Still in the slot: nobody decided, the backend did.
                Some(flow) => {
                    unsaved = flow.grant;
                    Ok(Outcome::Cancelled)
                }
                // A confirm took it: its commit runs to completion, so wait
                // for the outcome it reaches.
                None => outcome.await,
            },
            () = tokio::time::sleep_until(until) => {
                #[cfg(test)]
                self.backend.sign_in.expiry_pause.pause().await;
                match self.take_flow() {
                    Some(flow) => {
                        let expired = Error::AuthorizationIncomplete {
                            backend: self.backend.name.clone(),
                            window_secs: self.backend.sign_in_windows().confirm.as_secs(),
                        };
                        self.record_end(&flow, &expired);
                        return lead.end(Some(&expired));
                    }
                    // A confirm took it and is still saving: its outcome
                    // ends the login, not the clock.
                    None => outcome.await,
                }
            }
        };
        self.finish(lead, end);
        // A stop or removal of the server ended a sign-in the person had
        // already approved: after the gate is free, end it at the provider.
        if let Some(grant) = unsaved {
            let google = google_elsewhere(&self.state, &self.backend.name).await;
            self.client.end_unsaved(grant.into_token(), google).await;
        }
    }

    /// End the login with what the decision was: success only after a
    /// committed save.
    fn finish(&self, lead: Lead, end: std::result::Result<Outcome, oneshot::error::RecvError>) {
        match end {
            Ok(Outcome::Confirmed(Ok(()))) => lead.end(None),
            Ok(Outcome::Confirmed(Err(error))) => lead.end(Some(&error)),
            // A decision channel that closed with nothing sent was dropped.
            Ok(Outcome::Cancelled) | Err(_) => lead.end(Some(&self.cancelled())),
        }
    }

    fn cancelled(&self) -> Error {
        Error::AuthorizationCancelled {
            backend: self.backend.name.clone(),
        }
    }

    /// Append the record of how the flow ended: the backend and the outcome,
    /// never a link, state, verifier, code or token.
    fn record_end(&self, flow: &Flow, error: &Error) {
        let outcome = match error {
            Error::AuthorizationIncomplete { .. } => "expired",
            Error::AuthorizationCancelled { .. } => return,
            _ => "failed",
        };
        record_outcome(
            &self.state,
            &self.backend.name,
            outcome,
            flow.caller.as_ref(),
        );
    }
}

/// Append an `admin_action` for a sign-in outcome no request carries (an
/// expiry, a failed exchange, a failed save), naming the starting caller.
pub(super) fn record_outcome(
    state: &AppState,
    backend: &str,
    outcome: &str,
    caller: Option<&AuthenticatedClient>,
) {
    let mut fields = serde_json::Map::new();
    fields.insert(
        "route".into(),
        crate::gateway::routes::UI_BACKEND_SIGNIN.into(),
    );
    fields.insert("method".into(), "POST".into());
    fields.insert("backend".into(), backend.into());
    fields.insert("sign_in_outcome".into(), outcome.into());
    let _ = super::super::admin_audit::record_admin_action_as(
        state,
        "admin_ui",
        (caller, None),
        fields,
        // Not a success: an end nobody confirmed reads as a failure to the
        // audit consumers that key on the canonical outcome.
        match outcome {
            "expired" => StatusCode::GATEWAY_TIMEOUT,
            "failed" => StatusCode::BAD_GATEWAY,
            _ => StatusCode::OK,
        },
    );
}

/// What the caller of a confirm asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ConfirmChoice {
    Confirm,
    Cancel,
}

/// How a confirm or cancel ended.
pub(super) enum Decided {
    /// Done: saved on a confirm, discarded on a cancel.
    Done,
    /// No such sign-in for this caller: none in flight, another owner,
    /// another attempt, or past its window.
    NoSignIn,
    /// The callback has not landed and its code is not redeemed yet.
    NotReady { retry_after_secs: u64 },
    /// The save failed; the grant is discarded.
    SaveFailed,
}

/// What a decision takes out of the flow.
struct Taken {
    grant: crate::oauth::client::sign_in::PendingGrant,
    generation: u64,
    until: Instant,
    outcome: Option<oneshot::Sender<Outcome>>,
    attempt: Arc<crate::oauth::login_gate::Attempt>,
    client: Arc<OAuthClient>,
    caller: Option<AuthenticatedClient>,
}

/// Take the grant out of the flow if `owner` and `attempt` are its and the
/// window is open. One lock, so confirm, cancel and expiry cannot all win.
fn take_for(backend: &Backend, owner: &str, attempt: &str) -> std::result::Result<Taken, Decided> {
    use crate::gateway::record_principal::same_owner;
    backend.with_flow(|slot| {
        let flow = slot.as_mut().ok_or(Decided::NoSignIn)?;
        if !same_owner(&flow.owner, owner) || !same_owner(&flow.attempt_id, attempt) {
            return Err(Decided::NoSignIn);
        }
        if Instant::now() >= flow.until && flow.phase == Phase::AwaitingConfirm {
            return Err(Decided::NoSignIn);
        }
        // The backend's cancel is signalled but the flow task has not taken
        // the flow yet: a login it already cancelled is not confirmed.
        if flow.cancel.is_cancelled() {
            return Err(Decided::NoSignIn);
        }
        let Some(grant) = flow.grant.take() else {
            return Err(Decided::NotReady {
                retry_after_secs: flow.retry_after_secs(),
            });
        };
        let taken = Taken {
            grant,
            generation: flow.wait_generation,
            until: flow.until,
            outcome: flow.outcome.take(),
            attempt: Arc::clone(&flow.attempt),
            client: Arc::clone(&flow.client),
            caller: flow.caller.clone(),
        };
        *slot = None;
        Ok(taken)
    })
}

/// Hand the flow task a decision's outcome and answer only once the gate
/// reflects it: the task ends the lead with the outcome, and the attempt's
/// `finished()` is published in the step that clears the gate.
async fn settle(
    attempt: &crate::oauth::login_gate::Attempt,
    outcome: Option<oneshot::Sender<Outcome>>,
    decided: Outcome,
) {
    if let Some(outcome) = outcome {
        let _ = outcome.send(decided);
    }
    attempt.finished().await;
}

/// End the sign-in `owner` started as `attempt`, in any phase: discard what it
/// holds, cancel the login so its callback listener closes and a late callback
/// reaches no exchange, and hand the gate back.
async fn cancel_flow(backend: &Backend, owner: &str, attempt: &str) -> Decided {
    use crate::gateway::record_principal::same_owner;
    let ended = backend.with_flow(|slot| {
        let theirs = slot
            .as_ref()
            .is_some_and(|f| same_owner(&f.owner, owner) && same_owner(&f.attempt_id, attempt));
        if theirs { slot.take() } else { None }
    });
    let Some(mut flow) = ended else {
        return Decided::NoSignIn;
    };
    // Ends the login now: during the callback wait nothing reads the outcome
    // `settle` sends, so without this it would wait for the start deadline.
    flow.cancel.cancel();
    #[cfg(test)]
    backend.sign_in.outcome_pause.pause().await;
    settle(&flow.attempt, flow.outcome.take(), Outcome::Cancelled).await;
    Decided::Done
}

/// Confirm or cancel the sign-in `owner` started as `attempt`.
pub(super) async fn decide(
    state: &AppState,
    backend: &Backend,
    owner: &str,
    attempt: &str,
    decision: ConfirmChoice,
) -> Decided {
    if decision == ConfirmChoice::Cancel {
        return cancel_flow(backend, owner, attempt).await;
    }
    let taken = match take_for(backend, owner, attempt) {
        Ok(taken) => taken,
        Err(refused) => return refused,
    };
    let Taken {
        mut grant,
        generation,
        until,
        outcome,
        attempt,
        client,
        caller,
    } = taken;
    #[cfg(test)]
    backend.sign_in.commit_pause.pause().await;
    // Once the confirm has taken the flow its commit runs to completion: a
    // backend cancel that lands now waits for this outcome (`hold` waits for
    // it), so the save takes a token nothing cancels, and ends at the flow's
    // own `until`.
    let never = tokio_util::sync::CancellationToken::new();
    // Used only if the server was removed meanwhile and the save is refused.
    grant.google = google_elsewhere(state, &backend.name).await;
    let saved = client.save_confirmed(grant, &never, until).await;
    let ok = saved.is_ok();
    if ok {
        backend.clear_auth_wait_if(generation);
    } else {
        record_outcome(state, &backend.name, "failed", caller.as_ref());
    }
    #[cfg(test)]
    backend.sign_in.outcome_pause.pause().await;
    settle(&attempt, outcome, Outcome::Confirmed(saved)).await;
    if ok {
        Decided::Done
    } else {
        Decided::SaveFailed
    }
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "signin_flow_tests.rs"]
mod tests;
