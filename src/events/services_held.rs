// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an access check reads of a holder, whichever kind it is: a stored
//! subscription's row, or the credential a live stream was opened with.

use super::{AccessVerdict, ApiKeyRef, LiveBinding, Services, Subscription};
use crate::events::records::Credential;

/// The fields the live access check judges.
pub(super) struct Held<'a> {
    /// `None` only for a row stored before the kind was recorded.
    pub(super) kind: Option<crate::security::audit::CredentialKind>,
    pub(super) api_key: Option<&'a ApiKeyRef>,
    /// A row from before keys were bound to their secret: always refused.
    pub(super) legacy_key: bool,
    pub(super) binding: Option<&'a LiveBinding>,
    pub(super) principal: Option<&'a str>,
}

impl<'a> Held<'a> {
    pub(super) fn of_row(sub: &'a Subscription) -> Self {
        Self {
            kind: sub.credential_kind,
            api_key: sub.api_key.as_ref(),
            legacy_key: sub.legacy_api_key_name.is_some(),
            binding: sub.binding.as_ref(),
            principal: sub.credential_principal.as_deref(),
        }
    }

    fn of_credential(credential: &'a Credential) -> Self {
        Self {
            kind: Some(credential.kind),
            api_key: credential.api_key.as_ref(),
            legacy_key: false,
            binding: credential.binding.as_ref(),
            principal: Some(credential.principal.as_str()),
        }
    }
}

impl Services {
    /// [`Self::admission`] for the credential a live stream was opened
    /// with: the one rule, so a stream and a stored subscription cannot be
    /// judged differently.
    pub(crate) async fn admission_of(
        &self,
        credential: &Credential,
        backend: Option<&str>,
    ) -> AccessVerdict {
        self.admission_held(&Held::of_credential(credential), backend)
            .await
    }
}
