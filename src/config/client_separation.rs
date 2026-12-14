// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Load check: a Google consent client id is never a gateway audience.

use super::Config;
use crate::personal_accounts::reserved_clients::ReservedClients;
use crate::{Error, Result};

impl Config {
    /// Refuses a config in which an `accounts.descriptors[*].client_id` is
    /// also a gateway audience.
    ///
    /// # Errors
    ///
    /// [`crate::Error::ConfigValidation`] naming both config paths.
    pub(super) fn validate_client_separation(&self) -> Result<()> {
        let reserved = ReservedClients::from_accounts(self.accounts.as_ref());
        let refuse = |path: String, audience: &str| -> Result<()> {
            match reserved.key_of(audience) {
                Some(key) => Err(Error::ConfigValidation(format!(
                    "{path} lists a Google consent client id that \
                     accounts.descriptors.{key}.client_id also names; use a separate \
                     client for gateway authentication"
                ))),
                None => Ok(()),
            }
        };
        for (i, provider) in self.key_server.oidc.iter().enumerate() {
            for audience in &provider.audiences {
                refuse(format!("key_server.oidc[{i}].audiences"), audience)?;
            }
        }
        for audience in &self.security.caller_identity.cloudflare_access.audiences {
            refuse(
                "security.caller_identity.cloudflare_access.audiences".to_owned(),
                audience,
            )?;
        }
        for (i, agent) in self.agent_auth.agents.iter().enumerate() {
            if let Some(audience) = agent.audience.as_deref() {
                refuse(format!("agent_auth.agents[{i}].audience"), audience)?;
            }
        }
        Ok(())
    }
}
