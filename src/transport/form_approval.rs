// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether the `tools/call` being sent may be answered with a form.
//!
//! A 2026-07-28 server reads the client's capabilities from each request. The
//! gateway declares form elicitation only for a caller that declared it itself,
//! on a route that can carry the form and its answer. The value belongs to one
//! call, never to a connection, so callers sharing one cannot affect each
//! other. A send outside [`with_form_approval`] declares nothing.

use std::future::Future;

/// Decided once per call, before the response cache is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FormApproval {
    Undeclared,
    Declared,
}

tokio::task_local! {
    static FORM_APPROVAL: FormApproval;
}

/// Run `send` with `form` as what its `tools/call` declares.
/// A plain function, not an `async fn`: an `async fn` would hold `send` twice
/// (the argument beside the task-local future that owns it).
pub(crate) fn with_form_approval<F: Future>(
    form: FormApproval,
    send: F,
) -> impl Future<Output = F::Output> {
    FORM_APPROVAL.scope(form, send)
}

/// What the send being built declares.
pub(crate) fn current() -> FormApproval {
    FORM_APPROVAL
        .try_with(|form| *form)
        .unwrap_or(FormApproval::Undeclared)
}
