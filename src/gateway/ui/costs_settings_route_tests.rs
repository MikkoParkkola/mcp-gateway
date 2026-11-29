// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `GET /ui/api/costs/settings` over HTTP on real files, as an admin of a
//! gateway with auth on: what the Costs Settings tab reads, and that a
//! missing or unreadable file is refused as the settings diff refuses it.
//! Every read goes through the router, so the rows run before the route
//! exists and fail there for want of it.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::super::costs_standing::ordered;
use super::test_support::Route;
use crate::cost_accounting::config::{AlertAction, AlertRule};
use crate::gateway::router::tests::full_admin_auth_config;
use crate::gateway::router::{AppState, create_router};

/// The route under test, by its path: the rows compile where it is absent.
const COSTS_SETTINGS: &str = "/ui/api/costs/settings";

/// The settings fixture on `text`, on a gateway with auth on, so the read's
/// admin is a real caller.
async fn admin(text: &str) -> Route {
    Route::with_reload(text, false, &full_admin_auth_config()).await
}

/// One admin GET through the router; a body that is not JSON comes back as a
/// JSON string, so a missing route reads as a failed row, not a panic.
async fn get(state: &Arc<AppState>, uri: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("authorization", "Bearer scoped-key")
        .body(Body::empty())
        .expect("request");
    let response = create_router(Arc::clone(state))
        .oneshot(request)
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// One credential digest per key: the config refuses two keys that share one.
const SHA_CI: &str = "sha256:dcf1f059cedd01b2d9347bd1010bbabdbc54616cf25e2d6c5d103e63b64f0def";
const SHA_DOCS: &str = "sha256:46b42b4229cd7a39c564e780bb665a8bde4fdf722007e8473f167fe53ed4b995";
const SHA_CRON: &str = "sha256:c374eea599bb3c50ed4432ef57aee1263cdc3c83d1c1a3c4d7e19eef1af8439b";

/// A file with cost governance on and `alerts` written as `alerts` (None:
/// no alerts key).
fn governed(alerts: Option<&str>) -> String {
    let list = alerts.map_or_else(String::new, |list| format!("  alerts:\n{list}"));
    format!("secrets:\n  store: files\ncost_governance:\n  enabled: true\n{list}backends: {{}}\n")
}

async fn read(route: &Route) -> (StatusCode, Value) {
    get(&route.state, COSTS_SETTINGS).await
}

async fn read_ok(route: &Route) -> Value {
    let (status, body) = read(route).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// `fields` pass the diff route, then are saved; the answer is the alert rules
/// the saved file parses to, so a row checks what the edit means, not its lines.
async fn saved_rules(route: &Route, fields: Value) -> Vec<(u32, AlertAction)> {
    let (status, body) = route.diff(fields.clone()).await;
    assert_eq!(status, StatusCode::OK, "diff: {body}");
    let (status, body) = route.save(fields).await;
    assert_eq!(status, StatusCode::OK, "save: {body}");
    let doc: crate::yaml::Value = crate::yaml::from_str(&route.text()).expect("saved file parses");
    let alerts = doc.get("cost_governance").and_then(|g| g.get("alerts"));
    let rules: Vec<AlertRule> =
        crate::yaml::from_value(alerts.expect("saved alerts").clone()).expect("saved alerts parse");
    rules
        .iter()
        .map(|rule| (rule.at_percent, rule.action))
        .collect()
}

#[tokio::test]
async fn r1_the_read_lists_every_key_with_its_written_limit() {
    let text = format!(
        "secrets:\n  store: files\nauth:\n  enabled: true\n  api_keys:\n    - name: ci-bot\n      key_sha256: \"{SHA_CI}\"\n    - name: docs\n      key_sha256: \"{SHA_DOCS}\"\n    - name: cron\n      key_sha256: \"{SHA_CRON}\"\ncost_governance:\n  enabled: true\n  budgets:\n    daily: 40\n    per_key:\n      docs: 7.5\n      ci-bot: 25\n      gone: 3\nbackends: {{}}\n"
    );
    let route = admin(&text).await;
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
    // The allowlist: any member the read gains fails here until it is named.
    let mut members: Vec<&str> = body
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "at_limit",
            "auth_enabled",
            "daily_usd",
            "day_zone",
            "governance",
            "keys",
            "stale_limits"
        ],
        "{body}"
    );
    let text = body.to_string();
    for sha in [SHA_CI, SHA_DOCS, SHA_CRON] {
        let hex = sha.trim_start_matches("sha256:");
        assert!(
            !text.contains(hex),
            "no key digest, prefixed or bare: {body}"
        );
    }
    assert!(!text.contains("scoped-key"), "no bearer credential: {body}");
}

/// The fields Design B2 stages for each `at_limit` shape, posted to the diff
/// route over the file in that state, answer the rule lines expected.
#[tokio::test]
async fn r4_each_staged_edit_from_the_read_is_accepted_by_the_diff_route() {
    use AlertAction::{Block, Log, Notify};
    // exists: the last rule at 100 % gets the new action.
    let route = admin(&governed(Some(
        "    - at_percent: 50\n      action: log\n    - at_percent: 80\n      action: notify\n    - at_percent: 100\n      action: block\n",
    )))
    .await;
    let at = read_ok(&route).await["at_limit"].clone();
    assert_eq!(at["exists"], true, "{at}");
    let rules = saved_rules(
        &route,
        json!([{"field": "cost_governance.alerts.action", "index": at["index"], "value": {"set": "notify"}}]),
    )
    .await;
    assert_eq!(rules, [(50, Log), (80, Notify), (100, Notify)]);

    // append: a new rule at the end, at 100 %.
    let route = admin(&governed(Some(
        "    - at_percent: 80\n      action: notify\n",
    )))
    .await;
    let at = read_ok(&route).await["at_limit"].clone();
    assert_eq!(
        (at["exists"].clone(), at["index"].clone()),
        (json!(false), json!(1)),
        "{at}"
    );
    let rules = saved_rules(
        &route,
        json!([
            {"field": "cost_governance.alerts.at_percent", "index": 1, "value": {"set": 100}},
            {"field": "cost_governance.alerts.action", "index": 1, "value": {"set": "block"}},
        ]),
    )
    .await;
    assert_eq!(rules, [(80, Notify), (100, Block)]);

    // defaults: the three default rules, the last with the choice.
    let route = admin(&governed(None)).await;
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
    // Three new list elements are not an in-place edit (one new element, at the
    // list's end, is): the answer is the patch, never a diff.
    assert!(body.get("diff").is_none(), "{body}");
    let rules = patched_rules(body.get("patch").expect("a patch answer"));
    assert_eq!(rules, [(50, Log), (80, Notify), (100, Notify)]);
}

/// The rules a patch answer sets, by list index, each shown value read as YAML.
fn patched_rules(steps: &Value) -> Vec<(u32, AlertAction)> {
    let mut rules: Vec<(Option<u32>, Option<AlertAction>)> = Vec::new();
    for step in steps.as_array().expect("patch steps") {
        assert_eq!(step["op"], "set", "{step}");
        let path = step["path"].as_str().expect("a path");
        let rest = path
            .strip_prefix("cost_governance.alerts[")
            .expect("an alerts path");
        let (at, field) = rest.split_once("].").expect("an element's field");
        let at: usize = at.parse().expect("an index");
        let value = step["value"].as_str().expect("a shown value");
        if rules.len() <= at {
            rules.resize(at + 1, (None, None));
        }
        match field {
            "at_percent" => rules[at].0 = Some(crate::yaml::from_str(value).expect("a percent")),
            "action" => rules[at].1 = Some(crate::yaml::from_str(value).expect("an action")),
            other => panic!("a field the edit does not stage: {other}"),
        }
    }
    rules
        .into_iter()
        .map(|(percent, action)| (percent.expect("percent set"), action.expect("action set")))
        .collect()
}

/// No config file and an unreadable one: the same answer as the diff route.
#[tokio::test]
async fn r6_no_config_file_and_an_unreadable_file_refuse_like_the_diff_route() {
    let field = json!([{"field": "cost_governance.budgets.daily", "value": {"set": 5}}]);
    let route = admin(&governed(None)).await;
    std::fs::remove_file(route.path()).expect("remove");
    let (status, body) = read(&route).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (status, body),
        route.diff(field.clone()).await,
        "no config file"
    );

    let route = admin(&governed(None)).await;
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
        let body = read_ok(&admin(&governed(written)).await).await;
        let present = body.get("alert_rules") == Some(&json!("unordered"));
        assert_eq!(present, !ordered(&rules), "{written:?}: {body}");
        said.push(present);
    }
    assert_eq!(said, [true, false, false, false]);
}

/// A file emptied after start reads as the empty document: no keys, no
/// limits, and the defaults' at-the-limit edit.
#[tokio::test]
async fn r9_an_emptied_file_reads_as_the_empty_document() {
    let route = admin(&governed(None)).await;
    route.write("");
    let body = read_ok(&route).await;
    assert_eq!(body["keys"], json!([]), "{body}");
    assert_eq!(body["stale_limits"], json!([]), "{body}");
    // Present and null, not absent: indexing a missing member also reads null.
    assert_eq!(body.get("daily_usd"), Some(&Value::Null), "{body}");
    assert_eq!(
        body.get("governance").and_then(|g| g.get("written")),
        Some(&Value::Null),
        "{body}"
    );
    assert_eq!(
        body["at_limit"],
        json!({"action": "block", "index": 0, "exists": false, "defaults": true}),
        "{body}"
    );
}

/// YAML that does not parse is refused as the diff refuses it.
#[tokio::test]
async fn r10_yaml_that_does_not_parse_refuses_like_the_diff_route() {
    let field = json!([{"field": "cost_governance.budgets.daily", "value": {"set": 5}}]);
    let route = admin(&governed(None)).await;
    route.write("cost_governance: [enabled: true\n");
    let (status, body) = read(&route).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    // The diff's refusal also names the fields it was asked; the read is asked
    // none, so it carries no `fields` member. Everything else is the same.
    let (diff_status, mut diff_body) = route.diff(field).await;
    assert_eq!(
        diff_body["fields"],
        json!(["cost_governance.budgets.daily"])
    );
    diff_body
        .as_object_mut()
        .expect("an object")
        .remove("fields");
    assert_eq!((status, body), (diff_status, diff_body));
}

/// Alert rules that do not parse are refused, and the refusal never repeats
/// what the file holds: a value written into a rule stays out of the answer.
#[tokio::test]
async fn r11_alert_rules_that_do_not_parse_never_echo_the_file() {
    const CANARY: &str = "CANARY-5502-DO-NOT-ECHO";
    // The gateway starts on a valid file; the bad rule is written after, as an outside edit would.
    let route = admin(&governed(None)).await;
    route.write(&governed(Some(&format!(
        "    - at_percent: \"{CANARY}\"\n      action: block\n"
    ))));
    let (status, body) = read(&route).await;
    // The loader's own refusal (settings.rs answer: Invalid), not a missing route or a crash.
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "invalid", "{body}");
    assert!(
        !body.to_string().contains(CANARY),
        "the refusal repeats the file: {body}"
    );
}
