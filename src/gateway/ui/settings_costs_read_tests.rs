// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `GET /ui/api/costs/settings` on real files: what the Costs Settings tab
//! reads, and that it refuses a missing or unreadable file as the diff does.

use super::super::costs_settings::costs_settings;
use super::super::costs_standing::ordered;
use super::super::guard::Guard;
use super::test_support::{Route, client, decode};
use crate::cost_accounting::config::{AlertAction, AlertRule};
use crate::gateway::routes;
use axum::extract::State;
use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const SHA: &str = "sha256:581cc5aa280d8cd5950c2a9089b25380499625535d3d0e54ea71cc8fa93cc199";

/// A file with cost governance on and `alerts` written as `alerts` (None:
/// no alerts key).
fn governed(alerts: Option<&str>) -> String {
    let list = alerts.map_or_else(String::new, |list| format!("  alerts:\n{list}"));
    format!("secrets:\n  store: files\ncost_governance:\n  enabled: true\n{list}backends: {{}}\n")
}

async fn read(route: &Route) -> (StatusCode, Value) {
    let guard = Guard::for_route(routes::UI_COSTS_SETTINGS, &Method::GET, Some(client(true)));
    decode(costs_settings(State(route.state.clone()), guard).await).await
}

async fn read_ok(route: &Route) -> Value {
    let (status, body) = read(route).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn r1_the_read_lists_every_key_with_its_written_limit() {
    let text = format!(
        "secrets:\n  store: files\nauth:\n  enabled: true\n  api_keys:\n    - name: ci-bot\n      key_sha256: \"{SHA}\"\n    - name: docs\n      key_sha256: \"{SHA}\"\n    - name: cron\n      key_sha256: \"{SHA}\"\ncost_governance:\n  enabled: true\n  budgets:\n    daily: 40\n    per_key:\n      docs: 7.5\n      ci-bot: 25\n      gone: 3\nbackends: {{}}\n"
    );
    let route = Route::new(&text).await;
    let body = read_ok(&route).await;
    assert_eq!(
        body["keys"],
        json!([
            {"name": "ci-bot", "limit_usd": 25.0},
            {"name": "docs", "limit_usd": 7.5},
            {"name": "cron", "limit_usd": null},
        ]),
        "{body}"
    );
    assert_eq!(
        body["stale_limits"],
        json!([{"name": "gone", "limit_usd": 3.0}]),
        "{body}"
    );
    assert_eq!(body["daily_usd"], json!(40.0), "{body}");
    assert_eq!(body["auth_enabled"], json!(true), "{body}");
    assert_eq!(
        body["governance"],
        json!({"written": true, "running": false}),
        "{body}"
    );
    assert_eq!(
        body["at_limit"],
        json!({"action": "block", "index": 0, "exists": false, "defaults": true}),
        "{body}"
    );
    assert!(body["day_zone"].is_string(), "{body}");
    assert!(body.get("alert_rules").is_none(), "{body}");
    let text = body.to_string();
    assert!(!text.contains(SHA), "no key secret: {body}");
}

/// The fields Design B2 stages for each `at_limit` shape, posted to the diff
/// route over the file in that state, answer the rule lines expected.
#[tokio::test]
async fn r4_each_staged_edit_from_the_read_is_accepted_by_the_diff_route() {
    // exists: the last rule at 100 % gets the new action.
    let route = Route::new(&governed(Some(
        "    - at_percent: 50\n      action: log\n    - at_percent: 80\n      action: notify\n    - at_percent: 100\n      action: block\n",
    )))
    .await;
    let at = read_ok(&route).await["at_limit"].clone();
    assert_eq!(at["exists"], true, "{at}");
    let (status, body) = route
        .diff(json!([{"field": "cost_governance.alerts.action", "index": at["index"], "value": {"set": "notify"}}]))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let diff = body["diff"].as_str().unwrap_or_default();
    assert!(
        diff.contains("-      action: block\n") && diff.contains("+      action: \"notify\"\n"),
        "{body}"
    );

    // append: a new rule at the end, at 100 %.
    let route = Route::new(&governed(Some(
        "    - at_percent: 80\n      action: notify\n",
    )))
    .await;
    let at = read_ok(&route).await["at_limit"].clone();
    assert_eq!(
        (at["exists"].clone(), at["index"].clone()),
        (json!(false), json!(1)),
        "{at}"
    );
    let (status, body) = route
        .diff(json!([
            {"field": "cost_governance.alerts.at_percent", "index": 1, "value": {"set": 100}},
            {"field": "cost_governance.alerts.action", "index": 1, "value": {"set": "block"}},
        ]))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let diff = body["diff"].as_str().unwrap_or_default();
    assert!(
        diff.contains("+    - at_percent: 100\n") && diff.contains("+      action: \"block\"\n"),
        "{body}"
    );

    // defaults: the three default rules, the last with the choice.
    let route = Route::new(&governed(None)).await;
    let at = read_ok(&route).await["at_limit"].clone();
    assert_eq!(at["defaults"], true, "{at}");
    let mut fields = Vec::new();
    for (index, (percent, action)) in [(50, "log"), (80, "notify"), (100, "notify")]
        .into_iter()
        .enumerate()
    {
        fields.push(json!({"field": "cost_governance.alerts.at_percent", "index": index, "value": {"set": percent}}));
        fields.push(json!({"field": "cost_governance.alerts.action", "index": index, "value": {"set": action}}));
    }
    let (status, body) = route.diff(json!(fields)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let shown = body
        .get("diff")
        .map_or_else(|| body["patch"].to_string(), Value::to_string);
    for word in ["50", "80", "100", "log", "notify"] {
        assert!(shown.contains(word), "{word} in {body}");
    }
    assert!(!shown.contains("block"), "{body}");
}

/// No config file and an unreadable one: the same answer as the diff route.
#[tokio::test]
async fn r6_no_config_file_and_an_unreadable_file_refuse_like_the_diff_route() {
    let field = json!([{"field": "cost_governance.budgets.daily", "value": {"set": 5}}]);
    let route = Route::new(&governed(None)).await;
    std::fs::remove_file(route.path()).expect("remove");
    let (status, body) = read(&route).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (status, body),
        route.diff(field.clone()).await,
        "no config file"
    );

    let route = Route::new(&governed(None)).await;
    std::fs::remove_file(route.path()).expect("remove");
    std::fs::create_dir(route.path()).expect("a directory where the file was");
    let (status, body) = read(&route).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (status, body),
        route.diff(field).await,
        "an unreadable file"
    );
}

#[tokio::test]
async fn r7_unordered_rules_are_said_by_the_read() {
    let rule = |at_percent, action| AlertRule { at_percent, action };
    let cases: [(Option<&str>, Vec<AlertRule>); 4] = [
        (
            Some(
                "    - at_percent: 80\n      action: block\n    - at_percent: 100\n      action: notify\n",
            ),
            vec![rule(80, AlertAction::Block), rule(100, AlertAction::Notify)],
        ),
        (
            Some(
                "    - at_percent: 50\n      action: log\n    - at_percent: 80\n      action: notify\n    - at_percent: 100\n      action: block\n",
            ),
            vec![
                rule(50, AlertAction::Log),
                rule(80, AlertAction::Notify),
                rule(100, AlertAction::Block),
            ],
        ),
        (
            None,
            crate::cost_accounting::config::CostGovernanceConfig::default().alerts,
        ),
        (Some("    []\n"), vec![]),
    ];
    let mut said = Vec::new();
    for (written, rules) in cases {
        let body = read_ok(&Route::new(&governed(written)).await).await;
        let present = body.get("alert_rules") == Some(&json!("unordered"));
        assert_eq!(present, !ordered(&rules), "{written:?}: {body}");
        said.push(present);
    }
    assert_eq!(said, [true, false, false, false]);
}
