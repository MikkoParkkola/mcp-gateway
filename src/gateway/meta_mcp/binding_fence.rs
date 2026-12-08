// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The pool fence at the cache-hit returns. A cached answer never reaches the
//! backend, so neither the pool checkout nor the dispatch recheck sees it; the
//! binding the request prepared is checked against the same fence here.

use super::MetaMcp;
use crate::backend::PoolKey;
use crate::identity_propagation::PreparedAccountCredential;
use crate::{Error, Result};

impl MetaMcp {
    /// Refuse a cache hit for an account binding whose authorization
    /// generation the fence has retired. The MCP route's fence is the
    /// backend's; a capability's is its credential's custody. A binding with
    /// no fence anywhere has nothing to retire it, as at dispatch.
    pub(super) fn refuse_retired_binding(
        &self,
        server: &str,
        binding: Option<&str>,
        prepared: Option<&PreparedAccountCredential>,
    ) -> Result<()> {
        let Some(binding) = binding.filter(|b| crate::personal_accounts::is_account_binding(b))
        else {
            return Ok(());
        };
        let fence = self
            .backends
            .get(server)
            .and_then(|backend| backend.retirements())
            .or_else(|| prepared.and_then(PreparedAccountCredential::retirements));
        let key = PoolKey::PerUser {
            binding: binding.to_owned(),
        };
        if fence.is_some_and(|fence| !fence.admits(&key)) {
            return Err(Error::BackendUnavailable(format!(
                "{server}: the account authorization this result was prepared under was retired"
            )));
        }
        Ok(())
    }
}
