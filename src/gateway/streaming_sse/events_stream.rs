// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The response body of an `events/stream` request: the frames its stream
//! task sends, as SSE `data:` events.

use async_stream::stream;
use axum::response::IntoResponse;
use axum::response::sse::{Event, Sse};

use super::Unframed;
use crate::events::{Opened, Place, StreamItem};

/// One frame as the `event: message` SSE event every stream here writes.
fn message(data: String) -> Event {
    Event::default().event("message").data(data)
}

/// The SSE response of an admitted stream.
///
/// No keep-alive comment: the heartbeat is a data frame the task sends, since
/// a comment cannot carry a cursor (SEP-3415).
///
/// The body ends in one of three ways. A terminal item writes its frames and
/// ends cleanly, unless the task has reclaimed the stream's place meanwhile.
/// The channel closing without a terminal item is a forced abort (the task
/// gave up on a reader that stopped reading). A reclaimed place is the same
/// abort seen from the body. In both abort cases the body ends with an error,
/// so the transport resets the stream instead of finishing it.
pub(crate) fn events_stream_response(opened: Opened) -> axum::response::Response {
    let mut opened = opened;
    let first = std::mem::take(&mut opened.first);
    let place = opened.take_place();
    let stream = stream! {
        // The stream's place under the caps goes back when this body is
        // dropped or ends, not when the task behind it returns. When the task
        // gave the place back at its deadline the stream is over: the body
        // hands over nothing more and ends in the same error a forced abort
        // gives, so the transport resets it. The latch load is the handover
        // point: a frame that passed it just before the task reclaimed can
        // still be delivered (at most one per body, the race a later change
        // closes); it does not touch the caps, which the reclaim already
        // released.
        let place = place;
        let over = |place: Option<&Place>| place.is_some_and(Place::reclaimed);
        if over(place.as_ref()) {
            yield Err(std::io::Error::other("events/stream aborted"));
            return;
        }
        yield Ok(message(first));
        loop {
            let item = opened.items.recv().await;
            if over(place.as_ref()) {
                yield Err(std::io::Error::other("events/stream aborted"));
                return;
            }
            match item {
                Some(StreamItem::Frame(text)) => yield Ok(message(text)),
                Some(StreamItem::Terminal(frames)) => {
                    for text in frames {
                        if over(place.as_ref()) {
                            yield Err(std::io::Error::other("events/stream aborted"));
                            return;
                        }
                        yield Ok(message(text));
                    }
                    return;
                }
                None => {
                    yield Err(std::io::Error::other("events/stream aborted"));
                    return;
                }
            }
        }
    };
    let mut response = Sse::new(stream).into_response();
    // Already a stream of its own: the request-scoped framing leaves it alone.
    response.extensions_mut().insert(Unframed);
    response
}
