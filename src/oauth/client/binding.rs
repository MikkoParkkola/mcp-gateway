// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one sign-in server, and token host, a backend's sign-in belongs to.
//!
//! The backend says which sign-in server to use, so a backend that changes its
//! answer could collect the saved token and the client secret. The first
//! server is recorded, and so is the host it sends token requests to: a
//! backend that is its own sign-in server could move only that. Every later
//! start is held to both before anything it found is kept.

use std::path::{Path, PathBuf};

use url::Url;

use super::{ClientIdSource, OAuthClient};
use crate::oauth::metadata::AuthorizationServerMetadata;
use crate::oauth::storage::TokenStorage;
use crate::{Error, Result};

/// What a record holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Server,
    TokenHost,
}

/// A record's file, the value found now, and what it is.
type Row<'a> = (PathBuf, &'a str, Held);

impl OAuthClient {
    /// The sign-in server records: one that guards the saved token, and the
    /// one 4.0 reads for a configured client id.
    fn server_records(&self) -> Vec<PathBuf> {
        let path = |id: &str| {
            self.storage
                .issuer_path(&self.backend_name, &self.resource_url, id)
        };
        let mut records = vec![path("")];
        if *self.client_id_source.read() == Some(ClientIdSource::Configured)
            && let Some(id) = self.client_id.read().as_deref()
        {
            records.push(path(id));
        }
        records
    }

    /// The token host record of a sign-in at `server`. A trailing slash makes
    /// no other server.
    fn host_record(&self, server: &str) -> PathBuf {
        let server = server.strip_suffix('/').unwrap_or(server);
        self.storage
            .token_host_path(&self.backend_name, &self.resource_url, server)
    }

    /// Hold `auth`, found at `server`, to the records of this sign-in, or
    /// record both as the first.
    ///
    /// # Errors
    ///
    /// The server or the token host is another than the recorded one, or a
    /// record cannot be read or written.
    pub(super) fn hold_to_records(
        &self,
        server: &str,
        auth: &AuthorizationServerMetadata,
    ) -> Result<()> {
        let host = Url::parse(&auth.token_endpoint)
            .map_err(|e| Error::OAuth(format!("Invalid token endpoint: {e}")))?
            .origin()
            .ascii_serialization();
        let mut rows: Vec<Row<'_>> = Vec::new();
        for path in self.server_records() {
            rows.push((path, server, Held::Server));
        }
        rows.push((self.host_record(server), host.as_str(), Held::TokenHost));

        // All are judged before the first write: a mismatch records nothing.
        let mut missing = Vec::new();
        for row in rows {
            if !self.is_recorded(&row, server)? {
                missing.push(row);
            }
        }
        for row in missing {
            self.storage.save_first(&row.0, row.1)?;
            // Another gateway may have recorded its own first.
            if !self.is_recorded(&row, server)? {
                return Err(Error::OAuth(format!(
                    "the record {} disappeared while backend '{}' was starting; start it again",
                    row.0.display(),
                    self.backend_name
                )));
            }
        }
        Ok(())
    }

    /// Whether the row's value is the recorded one; `false` without a record.
    fn is_recorded(&self, (path, value, held): &Row<'_>, server: &str) -> Result<bool> {
        let recorded =
            TokenStorage::load_record(path).map_err(|e| self.unreadable(path, &e, server))?;
        let Some(recorded) = recorded else {
            return Ok(false);
        };
        if recorded == *value || (*held == Held::Server && same_origin(&recorded, value)) {
            return Ok(true);
        }
        Err(self.moved(*held, &recorded, value, server))
    }

    /// Deleting only the damaged record would leave the saved token to whichever
    /// server the backend names next, so the token's files are named too.
    fn unreadable(&self, path: &Path, error: &std::io::Error, server: &str) -> Error {
        Error::OAuth(format!(
            "backend '{}' cannot sign in: {} records which server its sign-in belongs to, and \
             cannot be read ({}). Make the file readable, or restore it. If it is damaged, check \
             that the backend still uses the right sign-in server, then stop the gateway, and any \
             other that uses the same folder, delete these files, start the gateway and sign in \
             again: {}",
            self.backend_name,
            path.display(),
            error.kind(),
            self.saved_files(server)
        ))
    }

    fn moved(&self, held: Held, recorded: &str, now: &str, server: &str) -> Error {
        let what = match held {
            Held::Server => "names another sign-in server",
            Held::TokenHost => "sends its token requests to another host",
        };
        Error::OAuth(format!(
            "backend '{}' now {what}: {} instead of {}. The gateway sent no token, secret or \
             sign-in code there. If you did not expect this, do not sign in; ask who runs the \
             backend. If the move is right, stop the gateway, and any other that uses the same \
             folder, set the client id and secret of the new server if you configured them, \
             delete these files, then start the gateway and sign in again: {}",
            self.backend_name,
            shown(now),
            shown(recorded),
            self.saved_files(server)
        ))
    }

    /// Every file of this sign-in that exists, for a message: what to delete to
    /// start it afresh.
    fn saved_files(&self, server: &str) -> String {
        let mut files = self.server_records();
        let mut hosts = vec![self.host_record(server)];
        for record in &files {
            if let Ok(Some(recorded)) = TokenStorage::load_record(record) {
                hosts.push(self.host_record(&recorded));
            }
        }
        files.append(&mut hosts);
        files.push(
            self.storage
                .token_path(&self.backend_name, &self.resource_url),
        );
        files.push(
            self.storage
                .client_path(&self.backend_name, &self.resource_url),
        );
        files.sort();
        files.dedup();
        files.retain(|path| path.exists());
        let files: Vec<String> = files.iter().map(|p| p.display().to_string()).collect();
        files.join(", ")
    }
}

/// Whether two server addresses are the same bare origin, one of them written
/// with a trailing slash. With a path, only an exact match counts.
fn same_origin(a: &str, b: &str) -> bool {
    fn bare(address: &str) -> Option<&str> {
        let address = address.strip_suffix('/').unwrap_or(address);
        let (_, authority) = address.split_once("://")?;
        (!authority.is_empty() && !authority.contains(['/', '\\', '?', '#', '@']))
            .then_some(address)
    }
    matches!((bare(a), bare(b)), (Some(a), Some(b)) if a == b)
}

/// `address` for a message, without a user name, password, query or fragment.
fn shown(address: &str) -> String {
    let Ok(mut url) = Url::parse(address) else {
        return "<invalid-url>".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}
