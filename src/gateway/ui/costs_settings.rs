// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Costs › Settings: what the tab's one "at the limit" choice edits, read
//! from the alert rules as gateway.yaml writes them (not as the running
//! gateway resolved them): the save's index is a position in the file's list.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};

use super::costs_standing::ordered;
use super::errors::no_reload_read;
use super::guard::Guard;
use super::settings::{Asked, answer};
use crate::config_reload::{UiRefused, written_document};
use crate::cost_accounting::config::{AlertAction, AlertRule};
use crate::cost_accounting::enforcer::evaluate_alerts;
use crate::gateway::router::AppState;
use crate::yaml::Value;

/// What a change of the at-the-limit choice stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AtLimitEdit {
    /// What happens at exactly the limit now: `"block"`, `"notify"`, `"log"`,
    /// or `None` when no rule acts there.
    pub(crate) action: Option<&'static str>,
    /// The rule the choice edits (`exists`), or the index a new rule takes.
    pub(crate) index: usize,
    /// A rule at 100 % is written; the choice edits its action.
    pub(crate) exists: bool,
    /// No `alerts` key: the choice writes the default list whole.
    pub(crate) defaults: bool,
}

const fn word(action: AlertAction) -> &'static str {
    match action {
        AlertAction::Block => "block",
        AlertAction::Notify => "notify",
        AlertAction::Log => "log",
    }
}

/// The edit for `written`, the `alerts` list as the file has it (`None` with
/// no `alerts` key). With several rules at 100 % the last one is edited: it
/// is the one the enforcer obeys. With none, what happens at the limit is the
/// enforcer's own answer there.
pub(crate) fn at_limit_edit(written: Option<&[AlertRule]>) -> AtLimitEdit {
    let Some(rules) = written else {
        // The defaults' rule at 100 % blocks.
        return AtLimitEdit {
            action: Some("block"),
            index: 0,
            exists: false,
            defaults: true,
        };
    };
    if let Some(index) = rules.iter().rposition(|rule| rule.at_percent == 100) {
        return AtLimitEdit {
            action: Some(word(rules[index].action)),
            index,
            exists: true,
            defaults: false,
        };
    }
    AtLimitEdit {
        action: evaluate_alerts(rules, 1.0, 1.0).map(word),
        index: rules.len(),
        exists: false,
        defaults: false,
    }
}

/// The written members of the answer, from the document as the file has it.
fn written_members(doc: &Value) -> Result<serde_json::Map<String, serde_json::Value>, UiRefused> {
    use serde_json::json;
    let governance = doc.get("cost_governance");
    let budgets = governance.and_then(|g| g.get("budgets"));
    let per_key = budgets
        .and_then(|b| b.get("per_key"))
        .and_then(Value::as_mapping);
    let limit_of = |name: &str| per_key.and_then(|m| m.get(name)).and_then(Value::as_f64);
    let auth = doc.get("auth");
    let names: Vec<String> = auth
        .and_then(|a| a.get("api_keys"))
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let keys: Vec<_> = names
        .iter()
        .map(|name| json!({"name": name, "limit_usd": limit_of(name)}))
        .collect();
    let mut stale: Vec<(String, Option<f64>)> = per_key
        .into_iter()
        .flatten()
        .filter_map(|(name, limit)| name.as_str().map(|n| (n.to_owned(), limit.as_f64())))
        .filter(|(name, _)| !names.contains(name))
        .collect();
    stale.sort_by(|a, b| a.0.cmp(&b.0));
    let written: Option<Vec<AlertRule>> = match governance.and_then(|g| g.get("alerts")) {
        None => None,
        Some(list) => Some(crate::yaml::from_value(list.clone()).map_err(|e| {
            UiRefused::Invalid(format!(
                "gateway.yaml's cost_governance.alerts does not parse: {e}"
            ))
        })?),
    };
    let edit = at_limit_edit(written.as_deref());
    let mut members = serde_json::Map::new();
    members.insert(
        "auth_enabled".to_owned(),
        json!(
            auth.and_then(|a| a.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        ),
    );
    members.insert(
        "daily_usd".to_owned(),
        json!(budgets.and_then(|b| b.get("daily")).and_then(Value::as_f64)),
    );
    members.insert("keys".to_owned(), json!(keys));
    members.insert(
        "stale_limits".to_owned(),
        json!(
            stale
                .iter()
                .map(|(name, limit)| json!({"name": name, "limit_usd": limit}))
                .collect::<Vec<_>>()
        ),
    );
    members.insert(
        "at_limit".to_owned(),
        json!({"action": edit.action, "index": edit.index, "exists": edit.exists, "defaults": edit.defaults}),
    );
    // The default list, used with no alerts key, is ordered.
    if written.as_deref().is_some_and(|rules| !ordered(rules)) {
        members.insert("alert_rules".to_owned(), json!("unordered"));
    }
    members.insert(
        "written_enabled".to_owned(),
        json!(
            governance
                .and_then(|g| g.get("enabled"))
                .and_then(Value::as_bool)
        ),
    );
    Ok(members)
}

/// `GET /ui/api/costs/settings`: each key's limit, the gateway's daily limit
/// and the at-the-limit rule as gateway.yaml writes them, for the Settings
/// tab to edit. Names and numbers only. A missing or unreadable file is
/// refused as the settings diff refuses it.
pub(super) async fn costs_settings(State(state): State<Arc<AppState>>, guard: Guard) -> Response {
    use serde_json::json;
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }
    let Some(ctx) = state.meta_mcp.reload_context() else {
        return no_reload_read().into_response();
    };
    let read = tokio::task::spawn_blocking(move || {
        written_document(&ctx).and_then(|doc| written_members(&doc))
    })
    .await;
    let mut members = match read {
        Ok(Ok(members)) => members,
        Ok(Err(refusal)) => return answer(refusal, Asked::Diff),
        // The read itself panicked. The diff route reads on the handler's own task, so its
        // panic reaches the router's CatchPanicLayer (router/mod.rs); this one is handed back
        // to the same layer, so both routes answer a crashed read alike.
        Err(join) => std::panic::resume_unwind(join.into_panic()),
    };
    let written = members
        .remove("written_enabled")
        .unwrap_or(serde_json::Value::Null);
    members.insert(
        "governance".to_owned(),
        json!({"written": written, "running": state.meta_mcp.budget_enforcer.is_some()}),
    );
    members.insert("day_zone".to_owned(), json!(state.meta_mcp.day_zone()));
    Json(serde_json::Value::Object(members)).into_response()
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "costs_settings_tests.rs"]
mod tests;
