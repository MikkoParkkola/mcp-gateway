// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What one ring may hold and how much one page carries.

use serde_json::json;

use super::super::tap::{TapPage, TapRead, NAME_BYTES, PAGE_BYTES};
use super::{alice, fixture, occurrence, padded, tags, NAME, OTHER};

/// `n` large occurrences tagged `big0..`, each about `bytes` of data.
async fn flood(f: &super::Fixture, n: usize, bytes: usize) {
    for i in 0..n {
        f.put(padded(&format!("big{i}"), bytes)).await;
    }
}

// BUD.1: twenty quarter-megabyte occurrences overflow one ring's budget; the
// oldest go, and a reader whose place went with them is told so.
#[tokio::test]
async fn the_ring_drops_its_oldest_past_the_budget() {
    let f = fixture();
    let place = f.start(&alice()).await;
    flood(&f, 20, 250_000).await;
    let (kept, held) = f.hub.tap_retained(NAME).expect("a ring");
    assert!(held <= NAME_BYTES, "{held} bytes held");
    assert!(kept < 20, "{kept} kept");
    let page = f.read(&alice(), json!({}), Some(&place)).await;
    assert!(page.truncated, "the reader's place was evicted");
    assert_ne!(tags(&page).first().map(String::as_str), Some("big0"));
}

// BUD.3: a flood on one type leaves the other type's ring alone.
#[tokio::test]
async fn a_flood_on_one_type_spares_the_other() {
    let f = fixture();
    f.put(occurrence(OTHER, "quiet", json!({}))).await;
    flood(&f, 20, 250_000).await;
    assert_eq!(f.hub.tap_retained(OTHER).map(|(kept, _)| kept), Some(1));
}

// PAGE.1: eight 200 KB occurrences do not fit one page; the page stops under
// PAGE_BYTES, says more follows, and the next read picks up where it stopped.
#[tokio::test]
async fn a_full_page_stops_at_its_byte_bound() {
    let f = fixture();
    let place = f.start(&alice()).await;
    flood(&f, 8, 200_000).await;
    let page = f.read(&alice(), json!({}), Some(&place)).await;
    let carried: usize = page.occurrences.iter().map(|o| o.body.len()).sum();
    assert!(carried <= PAGE_BYTES, "{carried} bytes on the page");
    let count = page.occurrences.len();
    assert!(count > 0 && count < 8, "{count} on the page");
    assert!(page.more);
    let rest = f.read(&alice(), json!({}), Some(&page.cursor)).await;
    assert_eq!(tags(&rest).first(), Some(&format!("big{count}")));
}

// MORE.1: with room for two, three occurrences take two pages; only the
// first says more follows.
#[tokio::test]
async fn two_per_page_takes_two_pages_for_three() {
    let f = fixture();
    let place = f.start(&alice()).await;
    for tag in ["m0", "m1", "m2"] {
        f.put_tag(tag).await;
    }
    let two_after = |cursor: String| {
        let hub = std::sync::Arc::clone(&f.hub);
        async move {
            let answer = hub
                .read_after(&alice(), NAME, &json!({}), Some(&cursor), 2)
                .await;
            let TapRead::Page(page) = answer else {
                panic!("alice holds the backend")
            };
            page
        }
    };
    let first: TapPage = two_after(place).await;
    assert_eq!(tags(&first), ["m0", "m1"]);
    assert!(first.more, "m2 is still owed");
    let second = two_after(first.cursor).await;
    assert_eq!(tags(&second), ["m2"]);
    assert!(!second.more, "the last page");
}
