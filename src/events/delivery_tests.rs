// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one tap-delivery predicate and the one `maxAgeMs` rule.

use serde_json::{Value, json};

use super::delivery::{
    MaxAge, NoTap, delivery_modes, max_age, page, restart_at_head, tap_delivery,
};
use super::tap::TapRead;
use super::types::{EventDescriptor, RpcError, SourceKind, UNSUPPORTED, Visibility};
use crate::error::rpc_codes::INVALID_PARAMS;

fn descriptor(kind: SourceKind, scope: Visibility) -> EventDescriptor {
    EventDescriptor {
        name: "t.changed".into(),
        description: "test".into(),
        input_schema: json!({"type": "object"}),
        payload_schema: json!({"type": "object"}),
        scope,
        kind,
    }
}

fn backend() -> Visibility {
    Visibility::Backend("b".into())
}

// Webhook types are served to readers whatever their scope's backend.
#[test]
fn webhook_type_offers_tap_delivery() {
    assert_eq!(
        tap_delivery(&descriptor(SourceKind::Webhook, backend())),
        Ok(())
    );
}

// Operator-scoped operational types are served.
#[test]
fn operator_operational_type_offers_tap_delivery() {
    let d = descriptor(SourceKind::GatewayOperational, Visibility::Operator);
    assert_eq!(tap_delivery(&d), Ok(()));
}

// Owner-scoped types are refused, whatever their kind.
#[test]
fn owner_scoped_types_are_refused_owner_scoped() {
    for kind in [
        SourceKind::TaskSettled,
        SourceKind::Schedule,
        SourceKind::GatewayOperational,
        SourceKind::Webhook,
    ] {
        let d = descriptor(kind, Visibility::Owner);
        assert_eq!(tap_delivery(&d), Err(NoTap::OwnerScoped), "{kind:?}");
    }
}

// FEN.1: upstream backend notifications, which a per-subscriber listener
// fences and the tap never holds, are refused.
#[test]
fn per_subscriber_backend_type_is_refused_demand_driven() {
    let d = descriptor(SourceKind::BackendNotification, backend());
    assert_eq!(tap_delivery(&d), Err(NoTap::DemandDriven));
}

// A REST watch emits only while its subscription row exists.
#[test]
fn rest_watch_type_is_refused_demand_driven() {
    let d = descriptor(SourceKind::RestWatch, backend());
    assert_eq!(tap_delivery(&d), Err(NoTap::DemandDriven));
}

// POLL.3 / FEN.1: events/list advertises poll exactly where the tap serves.
#[test]
fn events_list_advertises_poll_only_where_the_tap_serves() {
    let served = descriptor(SourceKind::Webhook, backend());
    assert_eq!(delivery_modes(&served), json!(["webhook", "poll"]));
    assert_eq!(served.to_wire()["delivery"], json!(["webhook", "poll"]));
    let fenced = descriptor(SourceKind::BackendNotification, backend());
    assert_eq!(fenced.to_wire()["delivery"], json!(["webhook"]));
}

// FEN.2: the refusal is -32026 naming the mode and the reason.
#[test]
fn unsupported_delivery_names_mode_and_reason() {
    let e = RpcError::unsupported_delivery("poll", NoTap::DemandDriven);
    assert_eq!(e.code, UNSUPPORTED);
    assert_eq!(
        e.data,
        Some(json!({"feature": "deliveryMode", "value": "poll", "reason": "demandDriven"}))
    );
}

fn invalid_max_age() -> RpcError {
    RpcError::invalid("maxAgeMs")
}

// maxAgeMs is a non-negative integer, checked even with a null cursor.
#[test]
fn max_age_non_integer_is_invalid_params() {
    for bad in [json!("5"), json!(1.5), json!(-1), json!(true), json!({})] {
        for cursor in [Value::Null, json!("c")] {
            let got = max_age(&json!({"maxAgeMs": bad, "cursor": cursor}));
            assert_eq!(got, Err(invalid_max_age()), "{bad} with {cursor}");
            assert_eq!(invalid_max_age().code, INVALID_PARAMS);
        }
    }
}

// A sent maxAgeMs must be a non-negative integer; null is not absent.
#[test]
fn max_age_null_is_invalid_params() {
    for cursor in [Value::Null, json!("c")] {
        let got = max_age(&json!({"maxAgeMs": null, "cursor": cursor}));
        assert_eq!(got, Err(invalid_max_age()), "null with {cursor}");
    }
}

// SEP-3415: maxAgeMs is ignored when cursor is null or absent.
#[test]
fn max_age_with_null_cursor_is_ignored() {
    for params in [
        json!({"maxAgeMs": 1000}),
        json!({"maxAgeMs": 1000, "cursor": null}),
        json!({"cursor": "c"}),
        json!({}),
    ] {
        assert_eq!(max_age(&params), Ok(MaxAge::Ignored), "{params}");
    }
}

// With a cursor, maxAgeMs restarts at the head; zero counts.
#[test]
fn max_age_with_cursor_restarts_at_head() {
    for age in [0, 60_000] {
        let params = json!({"maxAgeMs": age, "cursor": "c"});
        assert_eq!(max_age(&params), Ok(MaxAge::RestartAtHead));
    }
}

fn restarted(more: bool, truncated: bool) -> super::tap::TapPage {
    match restart_at_head(TapRead::Page(page("c", "h", truncated, more))) {
        TapRead::Page(p) => p,
        TapRead::Denied { .. } => panic!("a page stays a page"),
    }
}

// POLL.2: a cursor behind the head restarts from now, truncated, never an
// error.
#[test]
fn max_age_with_stale_cursor_restarts_from_now_truncated() {
    for (more, truncated) in [(true, false), (false, true), (true, true)] {
        let p = restarted(more, truncated);
        assert_eq!((p.cursor.as_str(), p.start.as_str()), ("h", "h"));
        assert!(p.truncated && !p.more && p.occurrences.is_empty());
    }
}

// A caller already at the head is answered from it, not truncated.
#[test]
fn max_age_with_current_cursor_is_not_truncated() {
    let p = restarted(false, false);
    assert_eq!(p.cursor, "h");
    assert!(!p.truncated && !p.more);
}

// A refusal is not turned into a page.
#[test]
fn restart_at_head_passes_denied_through() {
    let read = restart_at_head(TapRead::Denied {
        cursor_was_ours: true,
    });
    assert!(matches!(
        read,
        TapRead::Denied {
            cursor_was_ours: true
        }
    ));
}
