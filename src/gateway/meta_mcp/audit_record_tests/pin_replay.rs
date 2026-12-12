// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A dispatch or replay record names the revision of the generation its
//! request was pinned to, when a publish lands before the record is built.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::{api_key_caller, args, context, meta, ok_result, records};
use crate::config_reload::LiveConfig;
use crate::config_reload::revision::RawInputs;
use crate::gateway::authz::AllowAll;
use crate::idempotency::IdempotencyCache;
use crate::protocol::mrtr::RetryFields;

/// K2/K3, dispatch writer, fresh call: the call is pinned to G1 and
/// dispatched; as its record is built a grants change publishes G2; the
/// record (`decided: fresh`) names G1's revision.
#[tokio::test]
async fn k3_a_fresh_dispatch_record_names_the_pinned_revision() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let gateway = meta(Ok(ok_result()), &dir);
    let live = Arc::new(
        LiveConfig::new(crate::config::Config::default())
            .with_revision_key(
                crate::gateway::record_principal::test_record_key().config_revision_key(),
            )
            .with_applied(RawInputs {
                gateway_yaml: b"server:\n  port: 1\n".to_vec().into(),
                ..RawInputs::default()
            }),
    );
    gateway.set_live_config(Arc::clone(&live));
    let pin = live.generation();
    let pinned = pin
        .stamp()
        .published
        .as_ref()
        .expect("a revision is stamped")
        .revision
        .clone();
    let weak = Arc::downgrade(&live);
    live.set_decision_pause(Arc::new(move || {
        if let Some(live) = weak.upgrade() {
            live.set_grants(Some(b"grants: []\n"));
        }
    }));
    let who = api_key_caller();
    let mut caller = context(&AllowAll, &who);
    caller.generation = Some(&pin);
    gateway
        .invoke_tool(&args(), None, &caller)
        .await
        .expect("the call executes");
    let now = live
        .applied_now()
        .published
        .expect("published")
        .revision
        .clone();
    assert_ne!(now, pinned, "premise: the pause published a new revision");
    let all = records(&dir);
    let fresh = all
        .iter()
        .find(|record| record["decision"]["decided"] == json!("fresh"))
        .unwrap_or_else(|| panic!("a fresh dispatch record: {all:?}"));
    assert_eq!(
        fresh["decision"]["config_revision"],
        json!(pinned),
        "{fresh}"
    );
}

/// K2/K3, replay writer: the first call executes under pin G1; before the
/// keyed replay is recorded a grants change publishes G2; the replay's
/// record names G1's revision.
#[tokio::test]
async fn k3_a_replay_record_names_the_pinned_revision() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let mut gateway = meta(Ok(ok_result()), &dir);
    gateway.enable_idempotency(Arc::new(IdempotencyCache::new()), Duration::from_secs(300));
    let live = Arc::new(
        LiveConfig::new(crate::config::Config::default())
            .with_revision_key(
                crate::gateway::record_principal::test_record_key().config_revision_key(),
            )
            .with_applied(RawInputs {
                gateway_yaml: b"server:\n  port: 1\n".to_vec().into(),
                ..RawInputs::default()
            }),
    );
    gateway.set_live_config(Arc::clone(&live));
    let pin = live.generation();
    let pinned = pin
        .stamp()
        .published
        .as_ref()
        .expect("a revision is stamped")
        .revision
        .clone();
    let who = api_key_caller();
    let retry = RetryFields {
        idempotency_key: Some("key-9221-replay".to_string()),
        ..RetryFields::default()
    };
    let mut caller = context(&AllowAll, &who);
    caller.retry = &retry;
    caller.generation = Some(&pin);
    let args = json!({"server": "alpha", "tool": "read", "arguments": {}});
    gateway
        .invoke_tool(&args, None, &caller)
        .await
        .expect("the first call executes");
    // From here, every record built publishes a grants change first.
    let weak = Arc::downgrade(&live);
    live.set_decision_pause(Arc::new(move || {
        if let Some(live) = weak.upgrade() {
            live.set_grants(Some(b"grants: []\n"));
        }
    }));
    gateway
        .invoke_tool(&args, None, &caller)
        .await
        .expect("the replay answers");
    let now = live
        .applied_now()
        .published
        .expect("published")
        .revision
        .clone();
    assert_ne!(now, pinned, "premise: the pause published a new revision");
    let all = records(&dir);
    let replayed = all
        .iter()
        .find(|record| record["decision"]["decided"] == json!("replayed"))
        .unwrap_or_else(|| panic!("a replay record: {all:?}"));
    assert_eq!(
        replayed["decision"]["config_revision"],
        json!(pinned),
        "{replayed}"
    );
}

/// K2/K3, completed-execution replay writer (`audit_replay`): the caller is
/// pinned to G1; a grants change publishes G2 as the record is built; the
/// replay's record names G1's revision.
#[tokio::test]
async fn k3_a_completed_execution_replay_names_the_pinned_revision() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let gateway = meta(Ok(ok_result()), &dir);
    let live = Arc::new(
        LiveConfig::new(crate::config::Config::default())
            .with_revision_key(
                crate::gateway::record_principal::test_record_key().config_revision_key(),
            )
            .with_applied(RawInputs {
                gateway_yaml: b"server:\n  port: 1\n".to_vec().into(),
                ..RawInputs::default()
            }),
    );
    gateway.set_live_config(Arc::clone(&live));
    let pin = live.generation();
    let pinned = pin
        .stamp()
        .published
        .as_ref()
        .expect("a revision is stamped")
        .revision
        .clone();
    let weak = Arc::downgrade(&live);
    live.set_decision_pause(Arc::new(move || {
        if let Some(live) = weak.upgrade() {
            live.set_grants(Some(b"grants: []\n"));
        }
    }));
    let who = api_key_caller();
    let mut caller = context(&AllowAll, &who);
    caller.generation = Some(&pin);
    let replay = crate::protocol::JsonRpcResponse::success(
        crate::protocol::RequestId::Number(7),
        ok_result(),
    );
    let answer = gateway
        .audit_replay(
            "gateway_invoke",
            &args(),
            None,
            &caller,
            replay,
            crate::gateway::meta_mcp::admission::ReplayFacts::default(),
        )
        .await;
    assert!(
        answer.result.is_some(),
        "the replay is delivered: {answer:?}"
    );
    let now = live
        .applied_now()
        .published
        .expect("published")
        .revision
        .clone();
    assert_ne!(now, pinned, "premise: the pause published a new revision");
    let all = records(&dir);
    let replayed = all
        .iter()
        .find(|record| record["decision"]["decided"] == json!("replayed"))
        .unwrap_or_else(|| panic!("a replay record: {all:?}"));
    assert_eq!(
        replayed["decision"]["config_revision"],
        json!(pinned),
        "{replayed}"
    );
}
