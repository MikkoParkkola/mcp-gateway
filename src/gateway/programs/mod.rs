// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One program over many tool calls, inside `gateway_execute` (ADR-031).
//!
//! The interpreter (`gateway-program`) can only ask this module for a tool
//! call. Each one is sent back through the front of the gateway as a request
//! of its own from the same caller ([`Reenter`]), so it meets every check a
//! single `gateway_execute` meets: access rules, the firewall, approvals,
//! budgets, receipts and the audit record. Nothing is judged here.
//!
//! A call that needs a person pauses the program. What it had been told is
//! held in memory for its caller, and the answer runs the program again over
//! those same answers, so no finished call is ever sent twice.

mod answer;
mod kits;
mod paused;
mod runner;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::future::{BoxFuture, Either};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::error::rpc_codes::{INTERNAL_ERROR, INVALID_PARAMS};
use crate::{Error, Result};

pub(crate) use kits::{Kit, Kits, shape_of as kit_shape};
use paused::{Paused, PausedPrograms};
use runner::Runner;

/// Programs running at once, all callers together.
const MAX_RUNNING: usize = 8;
/// Programs one caller may have running at once.
const MAX_RUNNING_PER_CALLER: usize = 3;

/// One tool call a program makes, as the front door is asked for it.
#[derive(Debug, Clone)]
pub(crate) struct InnerCall {
    /// `gateway_execute` parameters: its `arguments`, `_meta`, and for the
    /// answer to a question, `inputResponses` and `requestState`.
    pub(crate) params: Value,
}

/// The way back in: sends one call as the program's own caller.
pub(crate) trait Reenter: Send + Sync {
    /// The JSON-RPC response. A call once sent is left to finish even when
    /// nobody waits for it any more.
    fn call(&self, call: InnerCall) -> BoxFuture<'static, Value>;
}

tokio::task_local! {
    static REENTER: Arc<dyn Reenter>;
}

/// Run `dispatch` able to send a program's calls through `reenter`.
pub(crate) fn reentrant<F: Future>(
    reenter: Option<Arc<dyn Reenter>>,
    dispatch: F,
) -> impl Future<Output = F::Output> {
    // Not an `async fn`: that form holds the dispatch future three times, and
    // every `/mcp` request pays for it, programs on or off.
    match reenter {
        Some(reenter) => Either::Left(REENTER.scope(reenter, dispatch)),
        None => Either::Right(dispatch),
    }
}

/// What a `gateway_execute` call asks to run.
pub(crate) struct Ask<'a> {
    pub(crate) program: &'a str,
    pub(crate) arguments: Value,
    /// The client's `_meta`, copied onto every inner call.
    pub(crate) meta: Option<&'a Value>,
    /// Who is asking, for the running cap and a paused program's owner.
    pub(crate) caller: &'a str,
    pub(crate) idempotency_key: Option<&'a str>,
    /// The answer to the question a paused program asked.
    pub(crate) input_responses: Option<Value>,
    pub(crate) request_state: Option<&'a str>,
    /// The kit it came from, named in the answer.
    pub(crate) kit: Option<&'a str>,
}

/// The gateway's program engine: its limits, its kits and what is paused.
pub(crate) struct Programs {
    max_calls: usize,
    timeout: Duration,
    running: Arc<Semaphore>,
    by_caller: Arc<Mutex<HashMap<String, usize>>>,
    paused: PausedPrograms,
    pub(crate) kits: Kits,
}

impl Programs {
    pub(crate) fn new(max_calls: usize, timeout: Duration, kits: Kits) -> Self {
        Self {
            max_calls,
            timeout,
            running: Arc::new(Semaphore::new(MAX_RUNNING)),
            by_caller: Arc::default(),
            paused: PausedPrograms::default(),
            kits,
        }
    }

    /// Run one program to its end, its question or its limit. A program that
    /// fails is a tool result with `isError`, so the model can read why and
    /// send a better one; only a refusal to run is an `Err`.
    pub(crate) async fn run(&self, ask: Ask<'_>) -> Result<Value> {
        let Ok(reenter) = REENTER.try_with(Arc::clone) else {
            return Err(Error::json_rpc(
                INVALID_PARAMS,
                "Programs run on a plain HTTP tools/call only, not in a background task or on \
                 this transport; use `tool` or `chain`",
            ));
        };
        let _slot = self.admit(ask.caller)?;
        let owner = PausedPrograms::owner(ask.caller, ask.program, &ask.arguments);
        let (told, now) = match ask.request_state {
            Some(state) => {
                let held = self.paused.take(&owner, state).ok_or_else(|| {
                    Error::json_rpc(
                        INVALID_PARAMS,
                        "This paused program is no longer held; its finished calls are not \
                         undone. Check what it did before running it again",
                    )
                })?;
                (held.told, held.now)
            }
            None => (Vec::new(), unix_now()),
        };
        let runner = Runner::new(reenter, &ask, told);
        let limits = gateway_program::Limits {
            wall: self.timeout,
            calls: self.max_calls,
            now,
            ..gateway_program::Limits::default()
        };
        let (program, arguments) = (ask.program.to_owned(), ask.arguments.clone());
        // Dropped when the client goes away: the program then stops at its
        // next step instead of running on for nobody.
        let _stop = runner.stop_on_drop();
        let handle = tokio::runtime::Handle::current();
        let (outcome, runner) = tokio::task::spawn_blocking(move || {
            let mut runner = runner.on(handle);
            let outcome = gateway_program::run(&program, &arguments, &limits, &mut runner);
            (outcome, runner)
        })
        .await
        .map_err(|_| Error::json_rpc(INTERNAL_ERROR, "The program could not be run"))?;

        let done = runner.finished_calls();
        if let Some((question, told)) = runner.into_question() {
            let state = question.get("requestState").and_then(Value::as_str);
            let held = state.is_some_and(|state| {
                self.paused.hold(
                    owner,
                    Paused {
                        state: state.to_owned(),
                        told,
                        now,
                    },
                )
            });
            if held {
                return Ok(question);
            }
            return Ok(answer::failed(
                "a call needs a person's answer and this program cannot be paused; \
                 make that call on its own",
                &outcome.printed,
                &done,
                ask.kit,
            ));
        }
        Ok(match outcome.result {
            Ok(value) => {
                let mut out = json!({ "result": value, "calls": outcome.stats.calls });
                if !outcome.printed.is_empty() {
                    out["printed"] = outcome.printed.into();
                }
                if outcome.stats.failed_calls > 0 {
                    out["failed_calls"] = outcome.stats.failed_calls.into();
                }
                if outcome.stats.truncated {
                    out["truncated"] = true.into();
                }
                out
            }
            Err(error) => answer::failed(&error.to_string(), &outcome.printed, &done, ask.kit),
        })
    }

    fn admit(&self, caller: &str) -> Result<Slot> {
        let busy = || {
            Error::json_rpc(
                INVALID_PARAMS,
                "Too many programs are running; nothing was run. Try again shortly",
            )
        };
        let permit = Arc::clone(&self.running)
            .try_acquire_owned()
            .map_err(|_| busy())?;
        {
            let mut by_caller = self.by_caller.lock();
            let mine = by_caller.entry(caller.to_owned()).or_insert(0);
            if *mine >= MAX_RUNNING_PER_CALLER {
                return Err(busy());
            }
            *mine += 1;
        }
        Ok(Slot {
            _permit: permit,
            by_caller: Arc::clone(&self.by_caller),
            caller: caller.to_owned(),
        })
    }
}

/// A caller's place among the running programs, given back on drop.
struct Slot {
    _permit: tokio::sync::OwnedSemaphorePermit,
    by_caller: Arc<Mutex<HashMap<String, usize>>>,
    caller: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut by_caller = self.by_caller.lock();
        if let Some(mine) = by_caller.get_mut(&self.caller) {
            *mine -= 1;
            if *mine == 0 {
                by_caller.remove(&self.caller);
            }
        }
    }
}

/// The time a program sees. A clock before 1970 reads as 1970.
fn unix_now() -> i64 {
    crate::clock::utc_now().map_or(0, |now| now.timestamp())
}

#[cfg(test)]
mod tests;
