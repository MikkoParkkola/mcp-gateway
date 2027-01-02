// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A byte budget for the bodies a transport reads.
//!
//! Counted while reading, before anything is parsed, so an over-budget peer
//! is refused without its whole body ever held in memory. The start-once
//! preview attaches one to its transport; every other answer gets its own,
//! at the backend's per-answer limit.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::{Bytes, BytesMut};
use futures::{Stream, StreamExt};

use crate::security::http_diagnostics::{safe_request_error, safe_reqwest_message};
use crate::{Error, Result};

/// One response's limit, and the limit on everything this transport reads.
#[derive(Debug)]
pub(crate) struct ByteBudget {
    per_response: usize,
    total: usize,
    used: AtomicUsize,
    /// The first refusal, kept: once over budget anywhere, every later read
    /// under this budget fails with it, so a peer cannot follow an oversized
    /// stream event with a small body answer and have the preview succeed.
    refused: std::sync::OnceLock<String>,
    kind: Kind,
}

/// What a budget bounds; it decides how a refusal reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The start-once preview: one kept refusal, in the preview's words.
    #[cfg_attr(
        not(any(test, feature = "webui")),
        allow(dead_code, reason = "only the webui preview builds one")
    )]
    Preview,
    /// One answer of a live backend: `Error::ResponseTooLarge`.
    Answer,
}

impl ByteBudget {
    // The preview is its only caller outside tests.
    #[cfg(any(test, feature = "webui"))]
    pub(crate) const fn new(per_response: usize, total: usize) -> Self {
        Self {
            per_response,
            total,
            used: AtomicUsize::new(0),
            refused: std::sync::OnceLock::new(),
            kind: Kind::Preview,
        }
    }

    /// A live backend's cap for one answer of at most `limit` bytes. Made
    /// fresh for every answer, so its refusal dies with that answer.
    pub(crate) const fn for_answer(limit: usize) -> Self {
        Self {
            per_response: limit,
            total: usize::MAX,
            used: AtomicUsize::new(0),
            refused: std::sync::OnceLock::new(),
            kind: Kind::Answer,
        }
    }

    /// Keep `message` as this budget's refusal (the first one wins) and
    /// return the refusal in force.
    fn refuse(&self, message: String) -> Error {
        Error::Transport(self.refused.get_or_init(|| message).clone())
    }

    /// The refusal already in force, if any.
    fn check(&self) -> Result<()> {
        match self.refused.get() {
            Some(message) => Err(Error::Transport(message.clone())),
            None => Ok(()),
        }
    }

    /// Count `len` more bytes of one response that has read `seen` so far.
    fn charge(&self, seen: &mut usize, len: usize) -> Result<()> {
        self.check()?;
        *seen = seen.saturating_add(len);
        if *seen > self.per_response {
            // A live answer over its limit is the backend's failure, not a
            // decision about the caller: typed, and never kept.
            return Err(match self.kind {
                Kind::Answer => Error::ResponseTooLarge {
                    limit: self.per_response,
                },
                Kind::Preview => self.response_refusal(),
            });
        }
        self.charge_total(len)
    }

    /// The refusal of one response (or one stream event) past
    /// [`Self::per_response`], in the words [`is_budget_refusal`] knows.
    pub(crate) fn response_refusal(&self) -> Error {
        self.refuse(format!(
            "the response is over the preview's {} budget",
            mib(self.per_response)
        ))
    }

    /// The most one response (or one event on a retained stream) may carry.
    pub(crate) const fn per_response(&self) -> usize {
        self.per_response
    }

    /// Count `len` more bytes against the whole preview only: a retained
    /// session stream is no single response, so its events are bounded one
    /// by one by the decoder at [`Self::per_response`] instead.
    pub(crate) fn charge_total(&self, len: usize) -> Result<()> {
        self.check()?;
        let used = self
            .used
            .fetch_add(len, Ordering::Relaxed)
            .saturating_add(len);
        if used > self.total {
            return Err(self.refuse(format!(
                "the preview is over its {} budget",
                mib(self.total)
            )));
        }
        Ok(())
    }

    /// `stream`, counted chunk by chunk; the first chunk past a budget ends
    /// it with the error naming that budget.
    pub(crate) fn metered<S>(self: &Arc<Self>, stream: S) -> impl Stream<Item = Result<Bytes>>
    where
        S: Stream<Item = Result<Bytes>>,
    {
        let budget = Arc::clone(self);
        let mut seen = 0;
        stream.map(move |chunk| {
            let chunk = chunk?;
            budget.charge(&mut seen, chunk.len())?;
            Ok(chunk)
        })
    }

    /// The whole of `response`'s body, refused past either budget.
    pub(crate) async fn read(self: &Arc<Self>, response: reqwest::Response) -> Result<Bytes> {
        let broken = |e| safe_request_error("Failed to read response", &e);
        self.read_or(response, broken).await
    }

    /// [`Self::read`], with `broken` naming a body that failed on the way.
    pub(crate) async fn read_or(
        self: &Arc<Self>,
        response: reqwest::Response,
        mut broken: impl FnMut(reqwest::Error) -> Error,
    ) -> Result<Bytes> {
        // An empty body charges nothing, so the kept refusal is checked here too.
        self.check()?;
        // An answer that announces too much is refused before it is sent.
        let announced = response.content_length().unwrap_or(0);
        if self.kind == Kind::Answer && announced > self.per_response as u64 {
            return Err(Error::ResponseTooLarge {
                limit: self.per_response,
            });
        }
        let stream = response
            .bytes_stream()
            .map(move |chunk| chunk.map_err(&mut broken));
        // Boxed, not `pin!`: the critical coverage grade reads a macro's
        // expansion line as unreached.
        let mut stream = Box::pin(self.metered(stream));
        let mut body = BytesMut::new();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk?);
        }
        Ok(body.freeze())
    }
}

/// The most a file or an admin answer read whole may carry; the YAML guard
/// refuses a longer file anyway.
pub(crate) const FILE_LIMIT: usize = 16 * 1024 * 1024;

/// Why [`read_within`] has no body.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    /// The answer is over this many bytes.
    TooLarge(usize),
    /// It broke off on the way.
    Broken(reqwest::Error),
}

impl ReadFailure {
    /// `context` and the reason, with nothing of the body. A size refusal
    /// names `host`, which the caller took from the response: the read itself
    /// knows no address.
    pub(crate) fn message(&self, context: &str, host: &str) -> String {
        match self {
            Self::TooLarge(limit) => {
                let limit = mib(*limit);
                format!("{context}: the answer from {host} is over the {limit} limit")
            }
            Self::Broken(e) => safe_reqwest_message(context, e),
        }
    }

    /// [`Self::message`] for an error a tool caller reads, who may not know
    /// `host`: a size refusal names the limit, and the operator's log the host.
    pub(crate) fn message_for_caller(&self, context: &str, host: &str) -> String {
        match self {
            Self::TooLarge(limit) => {
                let text = format!("{context}: the answer is over the {} limit", mib(*limit));
                tracing::warn!(host = %host, "{text}");
                text
            }
            Self::Broken(e) => safe_reqwest_message(context, e),
        }
    }
}

/// `response` with its body already read, at most `limit` decoded bytes of
/// it, for a caller that then takes it as text or JSON.
pub(crate) async fn read_within(
    response: reqwest::Response,
    limit: usize,
) -> std::result::Result<reqwest::Response, ReadFailure> {
    let (status, headers) = (response.status(), response.headers().clone());
    let mut broken = None;
    let read = Arc::new(ByteBudget::for_answer(limit))
        .read_or(response, |e| {
            broken = Some(e);
            Error::Transport(String::new())
        })
        .await;
    let Ok(body) = read else {
        return Err(broken.map_or(ReadFailure::TooLarge(limit), ReadFailure::Broken));
    };
    let mut whole = axum::http::Response::new(body);
    *whole.status_mut() = status;
    *whole.headers_mut() = headers;
    Ok(reqwest::Response::from(whole))
}

/// `error` is a [`ByteBudget`] refusal, which a caller must report rather
/// than read as a peer's silence.
#[cfg(any(test, feature = "webui"))]
pub(crate) fn is_budget_refusal(error: &Error) -> bool {
    let text = error.to_string();
    text.contains("over the preview's") || text.contains("preview is over its")
}

fn mib(bytes: usize) -> String {
    format!("{} MiB", bytes / (1024 * 1024))
}

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_past_its_limit_names_the_response_budget() {
        let budget = ByteBudget::new(4 * 1024 * 1024, 8 * 1024 * 1024);
        let mut seen = 0;
        assert!(budget.charge(&mut seen, 4 * 1024 * 1024).is_ok());
        let error = budget.charge(&mut seen, 1).unwrap_err().to_string();
        assert!(
            error.contains("response is over the preview's 4 MiB budget"),
            "{error}"
        );
    }

    /// Once refused, a later small read is refused too, with the first reason.
    #[test]
    fn a_refusal_is_kept_for_every_later_read() {
        let budget = ByteBudget::new(1024, 1 << 20);
        let first = budget.response_refusal().to_string();
        assert!(first.contains("over the preview's"), "{first}");
        let later = budget.charge(&mut 0, 1).unwrap_err().to_string();
        assert_eq!(later, first);
        assert_eq!(budget.charge_total(1).unwrap_err().to_string(), first);
    }

    fn response(body: &'static [u8]) -> reqwest::Response {
        reqwest::Response::from(axum::http::Response::new(body))
    }

    /// `read` returns a body within both budgets whole.
    #[tokio::test]
    async fn read_returns_a_body_within_budget() {
        let budget = Arc::new(ByteBudget::new(16, 32));
        let body = budget.read(response(b"tools list")).await.unwrap();
        assert_eq!(body.as_ref(), b"tools list");
    }

    /// `read` refuses a body past the per-response budget, and then refuses
    /// an empty one with the same reason before reading it.
    #[tokio::test]
    async fn read_refuses_a_body_past_its_budget_and_keeps_refusing() {
        let budget = Arc::new(ByteBudget::new(4, 32));
        let first = budget
            .read(response(b"too long"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            is_budget_refusal(&Error::Transport(first.clone())),
            "{first}"
        );
        let later = budget.read(response(b"")).await.unwrap_err().to_string();
        assert_eq!(later, first);
    }

    /// An announced length over the limit is refused on the headers alone: the
    /// peer sends no body and keeps the connection open. The error has nothing
    /// of the address or the headers in it.
    #[tokio::test]
    async fn an_announced_length_over_the_limit_is_refused_before_the_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 2048];
            assert!(peer.read(&mut request).await.unwrap() > 0);
            peer.write_all(b"HTTP/1.1 200 OK\r\nx-note: marker-word\r\ncontent-length: 17\r\n\r\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let answer = client
            .get(format!("http://{address}/marker-path?q=marker-query"))
            .send()
            .await
            .unwrap();
        let budget = Arc::new(ByteBudget::for_answer(16));
        let error = tokio::time::timeout(crate::test_wait::HANG_BOUND, budget.read(answer))
            .await
            .expect("refused without waiting for the body")
            .unwrap_err();
        assert!(
            matches!(error, Error::ResponseTooLarge { limit: 16 }),
            "{error:?}"
        );
        assert!(!format!("{error} {error:?}").contains("marker"), "{error}");
    }

    /// Bytes count as unpacked: under the limit on the wire, over it decoded.
    #[tokio::test]
    async fn a_small_gzip_body_over_the_limit_once_decoded_is_refused() {
        use std::io::Write as _;
        let unpacked = 64 * 1024;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(&vec![b'A'; unpacked]).unwrap();
        let packed = gzip.finish().unwrap();
        assert!(packed.len() < 1024, "premise: {} bytes sent", packed.len());
        let app = axum::Router::new().fallback(move || {
            let packed = packed.clone();
            async move { ([(axum::http::header::CONTENT_ENCODING, "gzip")], packed) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let over = client.get(&url).send().await.unwrap();
        let refused = read_within(over, unpacked - 1).await.map(|_| ());
        assert!(
            matches!(refused, Err(ReadFailure::TooLarge(limit)) if limit == unpacked - 1),
            "{refused:?}"
        );
        let whole = client.get(&url).send().await.unwrap();
        let read = read_within(whole, unpacked).await.expect("at the limit");
        assert_eq!(read.bytes().await.unwrap().len(), unpacked);
    }

    /// The read takes at most the limit and one chunk from its source, so an
    /// oversized answer is never held whole. One row is enough: every site that
    /// reads a download, a sign-in answer or an A2A reply whole calls this.
    #[tokio::test]
    async fn every_site_reads_through_here_and_takes_at_most_one_chunk_past_the_limit() {
        const CHUNK: usize = 1024;
        let limit = 8 * CHUNK;
        let taken = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&taken);
        let chunks = futures::stream::iter(0..64).map(move |_| {
            count.fetch_add(CHUNK, Ordering::Relaxed);
            Ok::<_, std::convert::Infallible>(Bytes::from_static(&[b' '; CHUNK]))
        });
        #[allow(
            clippy::disallowed_methods,
            reason = "test code: an answer without a length that counts what is read; it is never sent"
        )]
        let body = reqwest::Body::wrap_stream(chunks);
        let answer = reqwest::Response::from(axum::http::Response::new(body));
        assert_eq!(answer.content_length(), None, "premise: no length");
        let refused = read_within(answer, limit).await.map(|_| ());
        assert!(
            matches!(refused, Err(ReadFailure::TooLarge(_))),
            "{refused:?}"
        );
        let taken = taken.load(Ordering::Relaxed);
        assert!(taken > limit, "premise: read to the limit, {taken}");
        assert!(taken <= limit + CHUNK, "{taken} bytes taken");
    }

    #[test]
    fn responses_past_the_total_name_the_preview_budget() {
        let budget = ByteBudget::new(4 * 1024 * 1024, 8 * 1024 * 1024);
        for _ in 0..2 {
            let mut seen = 0;
            assert!(budget.charge(&mut seen, 4 * 1024 * 1024).is_ok());
        }
        let error = budget.charge(&mut 0, 1).unwrap_err().to_string();
        assert!(
            error.contains("preview is over its 8 MiB budget"),
            "{error}"
        );
    }
}
