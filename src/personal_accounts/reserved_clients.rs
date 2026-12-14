// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The OAuth client ids the gateway itself uses to ask an identity provider
//! for consent. Gateway authentication refuses any token whose `aud` member or
//! `azp` names one, and the load check refuses a config that lists one as a
//! gateway audience.
//!
//! Ids are kept verbatim: a signed claim carrying the exact configured text,
//! padding included, must still match. Only an id that is empty or all
//! whitespace names no client and is dropped. The runtime check and the load
//! check both read this one type, so they cannot disagree.

use super::config::AccountsConfig;

/// Every consent client id declared under `accounts.descriptors`, with the
/// descriptor key it came from (for the load refusal's message).
#[derive(Clone, Debug, Default)]
pub(crate) struct ReservedClients {
    entries: Vec<(String, String)>,
}

impl ReservedClients {
    /// The ids of `accounts`, `enabled` or not (structural, like the secret
    /// separation rule); `None` when there is no `accounts` block.
    pub(crate) fn from_accounts(accounts: Option<&AccountsConfig>) -> Self {
        let entries = accounts
            .and_then(|accounts| accounts.descriptors.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|(key, descriptor)| {
                let id = descriptor.client_id.as_deref()?;
                (!id.trim().is_empty()).then(|| (key.clone(), id.to_owned()))
            })
            .collect();
        Self { entries }
    }

    /// No reserved client: for tests only. The key server and Cloudflare Access
    /// verifiers take a `ReservedClients`, so a caller must pass a list
    /// explicitly; the type does not prove the list came from configuration
    /// (`default()` and `from_accounts(None)` are empty). The wiring rows prove
    /// the boot path passes [`Self::from_accounts`]'s result at the three
    /// gateway paths: the key server's token exchange, the Cloudflare Access
    /// verifier and the agent registry (list set by a builder). Separately, the
    /// public `MetaMcp::with_caller_identity` passes an empty list, for tests
    /// and embedders.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// Reserved ids `ids`, under descriptor keys `r0`, `r1`...: for tests only.
    #[cfg(test)]
    pub(crate) fn of(ids: &[&str]) -> Self {
        let entries = ids
            .iter()
            .enumerate()
            .filter(|(_, id)| !id.trim().is_empty())
            .map(|(index, id)| (format!("r{index}"), (*id).to_owned()))
            .collect();
        Self { entries }
    }

    /// The descriptor key of the reserved id that `audience` equals exactly,
    /// if any. A blank `audience` names no client and never matches.
    pub(crate) fn key_of(&self, audience: &str) -> Option<&str> {
        if audience.trim().is_empty() {
            return None;
        }
        self.entries
            .iter()
            .find(|(_, id)| id == audience)
            .map(|(key, _)| key.as_str())
    }

    /// Whether a verified token's `aud` (a string or a list) has a member, or
    /// its `azp` (a string) is, a reserved client id. Other JSON types name
    /// nobody here; the audience check judges them.
    pub(crate) fn named_by(
        &self,
        aud: &serde_json::Value,
        azp: Option<&serde_json::Value>,
    ) -> bool {
        let members: &[serde_json::Value] = match aud {
            serde_json::Value::Array(list) => list,
            single => std::slice::from_ref(single),
        };
        members
            .iter()
            .chain(azp)
            .filter_map(serde_json::Value::as_str)
            .any(|claim| self.key_of(claim).is_some())
    }
}

/// An `accounts` block with one descriptor, `gmail`, whose consent client is
/// `client_id`: for wiring tests that need a config naming a reserved client.
#[cfg(test)]
pub(crate) fn accounts_with_client_id(client_id: &str) -> AccountsConfig {
    serde_json::from_value(serde_json::json!({
        "deployment": "single_process",
        "instance_id": "reserved-test",
        "store_dir": "/nonexistent/store",
        "authority_dir": "/nonexistent/authority",
        "current_key_id": "k",
        "keys": { "k": "env:RESERVED_TEST_KEY" },
        "descriptors": { "gmail": {
            "mode": "shared", "provider": "google", "client_id": client_id
        } }
    }))
    .expect("an accounts block")
}
