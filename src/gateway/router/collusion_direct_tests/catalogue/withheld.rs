// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A `resources/read` or `prompts/get` answer the gateway withheld was never
//! delivered, so it leaves no relay receipt; the same answer delivered does.

use super::*;
use crate::security::TransparencyLogger;
use crate::security::audit::AuditFailurePolicy;
use crate::security::transparency_log::TransparencyLogConfig;

/// `fx` with a fail-closed audit log on the router and its Meta-MCP.
fn fail_closed_log(fx: &mut Fixture) -> Arc<TransparencyLogger> {
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("audit.jsonl");
    let config = TransparencyLogConfig {
        enabled: true,
        path: path.to_string_lossy().into_owned(),
        key_id: "rv".to_string(),
        ..TransparencyLogConfig::default()
    };
    let log = Arc::new(
        TransparencyLogger::open(Arc::new(config))
            .expect("open log")
            .with_failure_policy(AuditFailurePolicy::FailClosed),
    );
    let state = Arc::get_mut(&mut fx.state).expect("state is unique");
    state.transparency_log = Some(Arc::clone(&log));
    Arc::get_mut(&mut state.meta_mcp)
        .expect("meta is unique")
        .enable_transparency_log(Arc::clone(&log));
    log
}

/// A's `method` answer carries [`PROSE`] but its delivery record fails, so A
/// gets an error; B, sending that text, is not refused. The control: the same
/// answer delivered to A makes B's relay a refusal. The backend answers B a
/// stub, so B never holds a copy of its own. Mutant: the receipt committed
/// before the delivery record, or whatever its outcome.
async fn withheld_answer_records_nothing(route: Route, method: &str) {
    let mut fx = fixture_for(route).await;
    let log = fail_closed_log(&mut fx);
    let params = match method {
        "resources/read" => json!({"uri": "res://orchard"}),
        _ => json!({"name": route.prompt()}),
    };

    log.fail_next_append_of_kind_for_test("response_delivery_attempt");
    let (_, body) = rpc(&fx, route.path(), "a", method, &params).await;
    assert!(
        envelope(&body).get("result").is_none() && body.contains("-32005"),
        "base: the failed delivery record withholds the answer: {body}"
    );
    assert_eq!(fx.catalogue(), 1, "base: the backend answered: {body}");

    fx.answer_read(Read::Text("a stub".to_string()));
    let sent = prompt_with(&fx, route, "b", PROSE).await;
    assert_catalogue_sent_as("withheld: ", &fx, &sent, 2);

    fx.answer_read(Read::Text(PROSE.to_string()));
    let (status, body) = rpc(&fx, route.path(), "a", method, &params).await;
    assert_eq!(status, 200, "control: delivered: {body}");
    assert!(
        envelope(&body).get("result").is_some(),
        "control: delivered: {body}"
    );
    fx.answer_read(Read::Text("a stub".to_string()));
    let relay = prompt_with(&fx, route, "b", &format!("{PROSE} ")).await;
    assert_catalogue_refused_as("control: ", &fx, &relay, 3);
}

#[tokio::test]
async fn meta_withheld_resource_read_records_no_receipt() {
    withheld_answer_records_nothing(Route::Meta, "resources/read").await;
}

#[tokio::test]
async fn direct_withheld_resource_read_records_no_receipt() {
    withheld_answer_records_nothing(Route::Direct, "resources/read").await;
}

#[tokio::test]
async fn meta_withheld_prompt_records_no_receipt() {
    withheld_answer_records_nothing(Route::Meta, "prompts/get").await;
}

#[tokio::test]
async fn direct_withheld_prompt_records_no_receipt() {
    withheld_answer_records_nothing(Route::Direct, "prompts/get").await;
}
