// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Red-proof stub: `backends preview`'s describe, consent and confirm steps.

use std::future::Future;

use super::api::ApiRequest;
use super::cli_exit::{CliError, CliExit, CliOutcome};
use super::confirm::Answer;
use super::dashboard_link::{AdminCallError, AdminResponse, LinkTls};
use super::remote_admin::Call;

pub(crate) async fn run_preview_with<F, Fut>(
    _call: &Call,
    _base: &str,
    _tls: &LinkTls,
    _lookup: impl Fn(&str) -> Option<String>,
    _ask: impl FnOnce(&str) -> Answer,
    _send: F,
) -> CliOutcome
where
    F: FnMut(ApiRequest) -> Fut,
    Fut: Future<Output = Result<AdminResponse, AdminCallError>>,
{
    CliError::new(CliExit::LocalFailure, "stub", "stub").outcome(false, &[])
}
