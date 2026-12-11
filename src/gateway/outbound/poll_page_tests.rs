// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The whole-answer judge on an `events/poll` page: a redaction marker
//! stands for a noted read only inside the page's noted events, and the
//! look-ahead's verdict reserves nothing.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::protocol::RequestId;
use crate::security::firewall::tenant_guard::{CrossTenantReads, TenantGuardConfig};
use crate::security::firewall::{Firewall, FirewallConfig};
use crate::security::tenant_reads::{
    Check, ReadHistory, ReadVerdict, note_redacted_page, noted, with_read_scope,
};

const TENANT: &str = "cust-a";
const CALLER: &str = "api_key:poller";
const MARKER: &str = crate::security::firewall::redactor::REDACTED;

fn blocking() -> Arc<Firewall> {
    guarded(CrossTenantReads::Block)
}

fn guarded(mode: CrossTenantReads) -> Arc<Firewall> {
    let verdict = TenantGuardConfig {
        window_secs: 3600,
        arg_keys: vec!["customer_id".to_string()],
        cross_tenant_reads: mode,
        ..TenantGuardConfig::default()
    };
    let config = FirewallConfig {
        tenant_guard: verdict,
        ..FirewallConfig::default()
    };
    Arc::new(Firewall::from_config(config, None))
}

/// A poll answer carrying `result`.
fn page(result: Value) -> Payload {
    Payload::Response(JsonRpcResponse::success(RequestId::Number(9), result))
}

/// One event body naming the tenant, its other field redacted.
fn event() -> Value {
    json!({ "eventId": "evt_1", "data": { "customer_id": TENANT, "note": MARKER } })
}

/// Whether `result` is served to the caller after `note` ran in the scope,
/// the caller having read the tenant already.
async fn served(fw: &Arc<Firewall>, note: Option<&ReadAttribution>, result: Value) -> bool {
    served_as(fw, note, page(result)).await
}

/// [`served`] for any answer `payload`.
async fn served_as(fw: &Arc<Firewall>, note: Option<&ReadAttribution>, payload: Payload) -> bool {
    let read = attribute(fw, &json!({ "customer_id": TENANT }));
    let first = delivered(fw, Some(CALLER), page(json!({})), None, Some(&read));
    first.commit_for_test();
    let judge = async {
        note_redacted_page(note);
        let hidden = noted();
        delivered(fw, Some(CALLER), payload, None, hidden.as_ref())
    };
    let (frame, _) = with_read_scope(Arc::clone(fw), judge).await;
    frame.delivers_result()
}

// Control: a marker inside a noted event body stands for the noted read.
#[tokio::test]
async fn a_marker_inside_a_noted_event_is_served() {
    let fw = blocking();
    let read = attribute(&fw, &json!({ "customer_id": TENANT }));
    assert!(served(&fw, Some(&read), json!({ "events": [event()] })).await);
}

// A marker anywhere else on the page is still unread: refused.
#[tokio::test]
async fn a_marker_outside_the_noted_events_still_refuses() {
    let fw = blocking();
    let read = attribute(&fw, &json!({ "customer_id": TENANT }));
    let result = json!({ "events": [event()], "note": MARKER });
    assert!(!served(&fw, Some(&read), result).await, "fail closed");
}

// An occurrence with no noted read arms nothing: its marker refuses.
#[tokio::test]
async fn an_unnoted_occurrence_arms_no_blanking() {
    let fw = blocking();
    assert!(!served(&fw, None, json!({ "events": [event()] })).await);
}

// A marker inside an array in a noted event body is blanked too.
#[tokio::test]
async fn a_marker_in_an_array_inside_a_noted_event_is_served() {
    let fw = blocking();
    let read = attribute(&fw, &json!({ "customer_id": TENANT }));
    let data = json!({ "customer_id": TENANT, "notes": [MARKER] });
    let listed = json!({ "eventId": "evt_1", "data": data });
    assert!(served(&fw, Some(&read), json!({ "events": [listed] })).await);
}

// More events than were noted: no blanking, the markers refuse.
#[tokio::test]
async fn more_events_than_noted_still_refuses() {
    let fw = blocking();
    let read = attribute(&fw, &json!({ "customer_id": TENANT }));
    let result = json!({ "events": [event(), event()] });
    assert!(!served(&fw, Some(&read), result).await, "fail closed");
}

// An answer that is not a parsed response is never blanked: the marker in
// its noted event still refuses.
#[tokio::test]
async fn a_noted_marker_in_a_raw_answer_still_refuses() {
    let fw = blocking();
    let read = attribute(&fw, &json!({ "customer_id": TENANT }));
    let answer = json!({ "jsonrpc": "2.0", "id": 9, "result": { "events": [event()] } });
    assert!(
        !served_as(&fw, Some(&read), Payload::Answer(answer)).await,
        "fail closed"
    );
}

// The look-ahead's verdict reserves nothing and admits no principal.
#[test]
fn a_look_ahead_verdict_reserves_nothing() {
    let history = ReadHistory::shared();
    let tenants = ReadAttribution::of([TENANT.to_owned()].into(), false);
    let window = Duration::from_secs(3600);
    let looked = history
        .reserve(
            &test_token(),
            "fresh-key",
            &tenants,
            window,
            Check::LookAhead,
        )
        .expect("a look-ahead always answers");
    assert!(!looked.over, "one tenant is never over");
    assert!(looked.ticket.is_none(), "a look-ahead holds no ticket");
    assert_eq!(history.principal_count(), 0, "nothing admitted or reserved");
}

/// `peek` itself, in block and observe mode: evidence only in block mode,
/// and only for a frame block mode would withhold. The caller has read
/// `TENANT` already; each row's tenants arrive as the record's attribution.
#[test]
fn peek_answers_each_case_in_both_modes() {
    use CrossTenantReads::{Block, Observe};
    let body = json!({ "eventId": "evt_1", "data": {} });
    for (mode, blocks) in [(Block, true), (Observe, false)] {
        let fw = guarded(mode);
        let read = attribute(&fw, &json!({ "customer_id": TENANT }));
        let first = delivered(&fw, Some(CALLER), page(json!({})), None, Some(&read));
        first.commit_for_test();
        let other = attribute(&fw, &json!({ "customer_id": "cust-b" }));
        let rows: [(&str, Option<&str>, ReadAttribution, Option<ReadVerdict>); 4] = [
            (
                "over the limit",
                Some(CALLER),
                other.clone(),
                Some(ReadVerdict::Blocked),
            ),
            (
                "absent key",
                None,
                other.clone(),
                Some(ReadVerdict::Unattributable),
            ),
            (
                "empty key",
                Some(""),
                other,
                Some(ReadVerdict::Unattributable),
            ),
            (
                "empty attribution",
                Some(CALLER),
                ReadAttribution::default(),
                None,
            ),
        ];
        for (row, key, hidden, want) in rows {
            let evidence = super::judge::peek(&fw, key, &body, Some(&hidden));
            let got = evidence.map(|e| e.verdict);
            assert_eq!(got, want.filter(|_| blocks), "{row}, block mode {blocks}");
        }
    }
}
