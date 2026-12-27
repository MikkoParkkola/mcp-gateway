// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A sign-in server's answers, read at most 1 MiB each. A longer one is an
//! error of its own naming the limit and the status, never an empty body: it
//! proves nothing about the client. A tool caller can read that error, so the
//! host is in the log only. A sent refresh token may have been used up, as
//! after any other answer that cannot be read.

use reqwest::Response;
use serde::de::DeserializeOwned;

use crate::security::http_diagnostics::answering_host;
use crate::security::safe_reqwest_message;
use crate::transport::{ReadFailure, read_within};
use crate::{Error, Result};

/// The most one sign-in or key document may carry.
pub(crate) const LIMIT: usize = 1024 * 1024;

/// A 2xx answer as `T`; `what` opens the error's text.
pub(crate) async fn json<T: DeserializeOwned>(what: &str, response: Response) -> Result<T> {
    let context = format!("{what}: HTTP {}", response.status());
    let host = answering_host(&response);
    match read_within(response, LIMIT).await {
        Ok(whole) => (whole.json().await).map_err(|e| Error::OAuth(safe_reqwest_message(what, &e))),
        Err(ReadFailure::Broken(e)) => Err(Error::OAuth(safe_reqwest_message(what, &e))),
        Err(over) => Err(Error::OAuth(over.message_for_caller(&context, &host))),
    }
}

/// The text of an error answer; one that breaks off on the way reads as empty.
pub(crate) async fn error_text(what: &str, response: Response) -> Result<String> {
    let context = format!("{what}: HTTP {}", response.status());
    let host = answering_host(&response);
    match read_within(response, LIMIT).await {
        Ok(whole) => Ok(whole.text().await.unwrap_or_default()),
        Err(ReadFailure::Broken(_)) => Ok(String::new()),
        Err(over) => Err(Error::OAuth(over.message_for_caller(&context, &host))),
    }
}
