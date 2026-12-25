// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A failed fetch by the key server, kept without the address it called.

/// The HTTP client's error with its URL taken off, shown as the kind of
/// failure. In a module of its own, so the private field leaves `From` as the
/// only way to make one: neither `{:?}` nor the cause can show the address.
#[derive(Debug, thiserror::Error)]
#[error("{}", crate::security::request_error_category(.0))]
pub struct FetchError(#[source] reqwest::Error);

impl From<reqwest::Error> for FetchError {
    fn from(error: reqwest::Error) -> Self {
        Self(error.without_url())
    }
}
