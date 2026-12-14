// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the Linux preview-sandbox test files share: a finished preview's
//! output, the host question asked first, and the skip that fails where the
//! sandbox is required.

use std::path::Path;
use std::process::ExitStatus;

use mcp_gateway::preview_sandbox::{Refusal, probe_with_helper};

pub struct Output {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

/// Whether this host runs the sandbox, asked through the probe before any
/// start: a refusal here is a skip (a failure where required). Once it says
/// yes, a start's refusal is the row's own failure, never a skip.
pub async fn sandbox_runs(gateway: &Path) -> bool {
    match probe_with_helper(gateway).await {
        Ok(()) => true,
        Err(refusal) => skip_or_fail(&refusal).is_some(),
    }
}

/// `None` where this host refuses the sandbox and the tests are not
/// required; where `PREVIEW_SANDBOX_REQUIRED` is set, a refusal fails.
pub fn skip_or_fail(refusal: &Refusal) -> Option<Output> {
    assert!(
        std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_none(),
        "the sandbox is required here but refused: {refusal}"
    );
    eprintln!("skipped: this host refuses the preview sandbox: {refusal}");
    None
}
