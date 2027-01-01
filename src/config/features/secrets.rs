// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where new secrets saved through the gateway go (ADR-028 rule 4).

use serde::{Deserialize, Serialize};

/// `secrets:`: the store new secrets saved through the gateway are written
/// to, and the key that encrypts saved backend sign-ins. Existing references
/// of every kind keep resolving whatever `store` says.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct SecretsConfig {
    /// `auto` (default), `keychain` or `files`.
    pub store: SecretStoreChoice,
    /// An `env:`, `file:` or `keychain:` reference to the key that encrypts
    /// saved backend sign-ins: 32 bytes in base64. Unset means automatic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in_key: Option<String>,
}

// By hand: a key written here by mistake must not reach a log.
impl std::fmt::Debug for SecretsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretsConfig")
            .field("store", &self.store)
            .field("sign_in_key", &self.sign_in_key.as_ref().map(|_| "<set>"))
            .finish()
    }
}

impl SecretsConfig {
    /// Whether nothing in the section differs from the default, so a written
    /// config leaves the section out.
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The `secrets.store` value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SecretStoreChoice {
    /// The OS keychain where it answers, owner-only files otherwise.
    #[default]
    Auto,
    /// The OS keychain; refused when it is unavailable, never a silent switch.
    Keychain,
    /// A new owner-only file per secret under `<config dir>/secrets/`.
    Files,
}
