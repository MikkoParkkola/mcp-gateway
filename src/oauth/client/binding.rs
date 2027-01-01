// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one sign-in server a configured client id belongs to.
//!
//! The backend says which sign-in server to use, so a backend that changes
//! its answer could collect the client secret or a sign-in meant for another
//! server. The first server a configured client id is used with is recorded
//! (MCP 2026-07-28, "Authorization Server Binding"), and every later discovery
//! is held to it before anything it found is kept. A registered client id is
//! keyed by its issuer already and needs no record.
//!
//! That server says where token requests go. A backend that is its own sign-in
//! server could therefore keep its address and move only those, so the first
//! token host of every sign-in is recorded and held too.

use std::path::{Path, PathBuf};

use super::identity::ClientIdSource;
use super::{AuthorizationServerMetadata, OAuthClient};
use crate::oauth::metadata::same_origin_issuer;
use crate::oauth::storage::TokenStorage;
use crate::security::sanitize::redact_url_or_hide;
use crate::{Error, Result};

impl OAuthClient {
    /// The record's file; `None` when the config names neither a client id nor
    /// a secret.
    pub(super) fn issuer_record(&self) -> Option<PathBuf> {
        let configured = *self.client_id_source.read() == Some(ClientIdSource::Configured);
        if !configured && self.client_secret.is_none() {
            return None;
        }
        let id = self.client_id.read().clone().filter(|_| configured);
        Some(self.storage.issuer_path(
            &self.backend_name,
            &self.resource_url,
            id.as_deref().unwrap_or_default(),
        ))
    }

    /// The recorded issuer, if any.
    fn recorded_issuer(&self) -> Result<Option<String>> {
        let Some(path) = self.issuer_record() else {
            return Ok(None);
        };
        self.read_record(&path, "which sign-in server its client id belongs to")
    }

    /// Read the record at `path`, which says `what`.
    fn read_record(&self, path: &Path, what: &str) -> Result<Option<String>> {
        TokenStorage::load_record(path).map_err(|e| {
            // The reader's own text, with the repair. Any other error may quote
            // the content, so only its kind is shown.
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                return refused(format!(
                    "backend '{}' cannot sign in: the gateway does not use the file that records \
                     {what}. If others could change it, check that it names the right server \
                     before you repair it. {e}",
                    self.backend_name
                ));
            }
            refused(format!(
                "backend '{}' cannot sign in: {} records {what}, and cannot be read ({}). Make \
                 the file readable, or restore it. If it is damaged, check that the backend still \
                 uses the right sign-in server, then delete the file and sign in again",
                self.backend_name,
                path.display(),
                e.kind()
            ))
        })
    }

    /// Hold a discovered document to the records of this sign-in, or record
    /// what it names as the first.
    ///
    /// # Errors
    ///
    /// The issuer or the token host is another than the recorded one, or a
    /// record cannot be read or written.
    pub(super) async fn hold_to_records(&self, auth: &AuthorizationServerMetadata) -> Result<()> {
        // Both are judged before the first write, so a mismatch found by these
        // two checks records nothing. The two writes are separate: if the
        // second fails, or a sign-in at the same moment recorded another token
        // host, the first stays.
        self.issuer_is_recorded(&auth.issuer)?;
        self.token_host_is_recorded(auth)?;
        self.hold_to_issuer(&auth.issuer).await?;
        if !self.token_host_is_recorded(auth)? {
            let (path, host) = (self.token_host_record(&auth.issuer), token_host(auth)?);
            let saved = TokenStorage::save_first(&path, &host, "token host").await;
            saved.map_err(not_recorded)?;
            #[cfg(test)]
            let _ = self
                .storage
                .at_step(crate::oauth::storage::Step::RecordSaved);
            // Another process may have recorded its own first.
            if !self.token_host_is_recorded(auth)? {
                return Err(disappeared("token host"));
            }
        }
        Ok(())
    }

    /// Hold the configured client id to the first issuer it was used with, or
    /// record `issuer` as that one.
    ///
    /// # Errors
    ///
    /// Another issuer is recorded, or the record cannot be read or written.
    pub(super) async fn hold_to_issuer(&self, issuer: &str) -> Result<()> {
        let Some(path) = self.issuer_record() else {
            return Ok(());
        };
        if !self.issuer_is_recorded(issuer)? {
            let saved = TokenStorage::save_first(&path, issuer, "sign-in server").await;
            saved.map_err(not_recorded)?;
            #[cfg(test)]
            let _ = self
                .storage
                .at_step(crate::oauth::storage::Step::RecordSaved);
            // Another process may have recorded its own first.
            if !self.issuer_is_recorded(issuer)? {
                return Err(disappeared("sign-in server"));
            }
        }
        Ok(())
    }

    /// Whether `issuer` is the recorded one; `false` without a record.
    fn issuer_is_recorded(&self, issuer: &str) -> Result<bool> {
        let (Some(path), Some(recorded)) = (self.issuer_record(), self.recorded_issuer()?) else {
            return Ok(false);
        };
        if recorded == issuer || same_origin_issuer(&recorded, issuer) {
            return Ok(true);
        }
        Err(refused(format!(
            "backend '{}' now names the sign-in server {}, but its client id belongs to {}. The \
             gateway did not send the client id or secret there. If you moved to a new provider, \
             set the client id and secret that provider gave you. If the provider only changed \
             its name, or the new one gave you the same client id, check that the new address is \
             right, then delete {} and sign in again",
            self.backend_name,
            redact_url_or_hide(issuer),
            redact_url_or_hide(&recorded),
            path.display()
        )))
    }

    /// The token host's record for a sign-in at `issuer`. A lone trailing slash
    /// is no other issuer, so it gets no record of its own.
    fn token_host_record(&self, issuer: &str) -> PathBuf {
        let issuer = issuer.strip_suffix('/').unwrap_or(issuer);
        let owner = super::storage_key(&self.backend_name, issuer);
        self.storage.token_host_path(&owner, &self.resource_url)
    }

    /// Whether `auth` sends token requests to the recorded host; `false`
    /// without a record.
    fn token_host_is_recorded(&self, auth: &AuthorizationServerMetadata) -> Result<bool> {
        let (path, host) = (self.token_host_record(&auth.issuer), token_host(auth)?);
        let Some(recorded) = self.read_record(&path, "which host its token requests go to")? else {
            return Ok(false);
        };
        if recorded == host {
            return Ok(true);
        }
        // Left in place, the saved token would go to the new host.
        let key = super::storage_key(&self.backend_name, &auth.issuer);
        let token = [
            self.storage.token_path(&key, &self.resource_url),
            self.storage.sealed_sign_in_path(&key, &self.resource_url),
        ]
        .iter()
        .filter(|file| file.exists())
        .map(|file| format!(" and {}", file.display()))
        .collect::<Vec<_>>()
        .concat();
        Err(refused(format!(
            "backend '{}' now sends its token requests to {}, but its sign-in belongs to {}. The \
             gateway sent no token, secret or sign-in code there. If this move is right, stop the \
             gateway, set the client id and secret if they changed, delete {}{token}, then start \
             the gateway and sign in again",
            self.backend_name,
            redact_url_or_hide(&host),
            redact_url_or_hide(&recorded),
            path.display()
        )))
    }

    /// [`Self::end_sign_in`] for a backend that no longer leads to its sign-in
    /// server or token host: the saved sign-in is found through the issuer's
    /// record, or for a registered client through the issuer named now, whose
    /// name is all that is used of a refused document. The provider is asked
    /// only if its own metadata, fetched from that issuer, still answers and
    /// names the recorded token host. The records stay, or adding the backend
    /// again would hand the secret to whichever server it names then.
    #[cfg(feature = "webui")]
    pub(crate) async fn end_recorded_sign_in(
        &mut self,
        limit: std::time::Duration,
        google: crate::personal_accounts::GoogleElsewhere,
    ) -> Option<super::sign_in::SignInEnd> {
        use super::sign_in::SignInEnd;
        let issuer = match self.recorded_issuer() {
            Ok(Some(issuer)) => issuer,
            Ok(None) => match tokio::time::timeout(limit, self.find_documents()).await {
                Ok(Ok(found)) => found.auth.issuer,
                _ => return Some(SignInEnd::NotFound),
            },
            Err(_) => return self.issuer_record().map(SignInEnd::Unreadable),
        };
        let found = tokio::time::timeout(limit, self.issuer_documents(&issuer)).await;
        if let Ok(Ok((auth, named))) = found
            && matches!(self.token_host_is_recorded(&auth), Ok(true))
        {
            self.auth_metadata = Some(auth);
            self.named = named;
        }
        let key = super::storage_key(&self.backend_name, &issuer);
        self.end_sign_in_at(&key, google).await
    }

    /// The metadata `issuer` serves about itself, reached as if a public
    /// server had named it: nothing says any more where the name came from.
    #[cfg(feature = "webui")]
    async fn issuer_documents(
        &self,
        issuer: &str,
    ) -> Result<(
        AuthorizationServerMetadata,
        crate::security::ssrf::DestinationPolicy,
    )> {
        use super::IssuerSource;
        let url = AuthorizationServerMetadata::url(issuer)?;
        let labels = ("authorization server", "Failed to fetch OAuth metadata");
        let policy = self.named_from(None, &url);
        let (response, named) = self.fetch_document(policy, &url, labels).await?;
        let auth =
            AuthorizationServerMetadata::read(response, issuer, IssuerSource::Advertised).await?;
        self.check_advertised_endpoints(&auth, named)?;
        Ok((auth, named))
    }
}

/// Where `auth` sends token requests: scheme, host and port.
fn token_host(auth: &AuthorizationServerMetadata) -> Result<String> {
    let endpoint = url::Url::parse(&auth.token_endpoint)
        .map_err(|e| Error::OAuth(format!("Invalid token endpoint: {e}")))?;
    Ok(endpoint.origin().ascii_serialization())
}

/// The refusal of a sign-in that moved, or whose record cannot be used. Tool
/// callers read it without `repair`, so the log gets it here.
fn refused(repair: String) -> Error {
    tracing::warn!(%repair, "Sign-in refused");
    Error::SignInMoved(repair)
}

/// The refusal of a sign-in whose record could not be written.
fn not_recorded(error: Error) -> Error {
    match error {
        Error::OAuth(why) => refused(why),
        other => other,
    }
}

fn disappeared(what: &str) -> Error {
    Error::OAuth(format!(
        "the record of the {what} disappeared; sign in again"
    ))
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "binding_tests.rs"]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "token_host_tests.rs"]
mod token_host_tests;
