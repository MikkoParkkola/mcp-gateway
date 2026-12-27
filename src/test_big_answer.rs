// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A loopback server whose answers are as long as a test asks, sent in chunks
//! with no `Content-Length`, so only counting while reading can stop them.

use axum::body::{Body, Bytes};
use axum::http::{Response, StatusCode, header};

const CHUNK: usize = 64 * 1024;

/// `lead`, then spaces up to `len` bytes: still valid JSON when `lead` is.
pub(crate) fn body(lead: &str, len: usize) -> Body {
    let filler = Bytes::from(vec![b' '; CHUNK]);
    let mut left = len.saturating_sub(lead.len());
    let rest = std::iter::from_fn(move || {
        let next = left.min(CHUNK);
        left -= next;
        (next > 0).then(|| filler.slice(..next))
    });
    let chunks = std::iter::once(Bytes::copy_from_slice(lead.as_bytes())).chain(rest);
    Body::from_stream(futures::stream::iter(
        chunks.map(Ok::<_, std::convert::Infallible>),
    ))
}

/// `text` refuses an answer of [`serve`]: it names `limit` and the host, and
/// nothing else of the address.
#[track_caller]
pub(crate) fn assert_refusal(text: &str, limit: &str) {
    let says = format!("from 127.0.0.1 is over the {limit} limit");
    assert!(text.contains(&says), "names {limit} and the host: {text}");
    for more in ["//127.0.0.1", "127.0.0.1:", "127.0.0.1/"] {
        assert!(!text.contains(more), "more than the host: {text}");
    }
}

/// Answer every request on loopback with `status` and [`body`]. `lead` is
/// given the server's base URL, which is also returned.
pub(crate) async fn serve(status: u16, len: usize, lead: impl FnOnce(&str) -> String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let lead = lead(&base);
    let app = axum::Router::new().fallback(move || {
        let answer = body(&lead, len);
        async move {
            Response::builder()
                .status(StatusCode::from_u16(status).expect("status"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(answer)
                .expect("answer")
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await });
    base
}
