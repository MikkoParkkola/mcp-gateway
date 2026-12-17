// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! D1 envelope cells that need no gateway: reserved keys, v1/v2 chains,
//! governance records, the outcome table and the trace id (D1-T9, T10, T11,
//! T14, T19).

use std::path::Path;
use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::AuditOutcome;
use crate::Error;
use crate::security::TransparencyLogger;
use crate::security::transparency_log::{TransparencyLogConfig, recompute_entry_hash, verify_log};

fn logger(path: &Path) -> TransparencyLogger {
    TransparencyLogger::open(Arc::new(TransparencyLogConfig {
        enabled: true,
        path: path.to_string_lossy().into_owned(),
        key_id: "d1".to_string(),
        ..TransparencyLogConfig::default()
    }))
    .expect("open log")
}

/// The one place these cells call the logger.
fn append(logger: &TransparencyLogger, fields: Map<String, Value>) -> std::io::Result<String> {
    logger.append_event(fields, &super::AuditEnvelope::gateway())
}

fn fields(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}

fn entries(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .expect("read log")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("entry is JSON"))
        .collect()
}

/// D1-T9. The envelope keys are reserved like the chain keys.
#[test]
fn caller_cannot_forge_envelope_fields() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let log = logger(&dir.path().join("a.jsonl"));
    for key in ["schema_version", "trace_id", "outcome", "error_code", "who"] {
        let result = append(
            &log,
            fields(&[("event", json!("x")), (key, json!("forged"))]),
        );
        assert!(
            result.is_err(),
            "a writer supplied `{key}` and it was accepted"
        );
    }
}

/// D1-T10, positive control. Entries without the envelope (v1) and with it
/// (v2) verify in one file.
#[test]
fn v1_and_v2_entries_verify_in_one_chain() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("a.jsonl");
    // Written the way a 3.x gateway wrote them: no envelope keys at all,
    // chained by hand with the published hash rule.
    let mut prev = "genesis".to_string();
    let mut lines = String::new();
    for counter in 1..=2u64 {
        let mut entry = json!({
            "counter": counter,
            "prev_entry_hash": prev,
            "caller": "ci",
            "tool": "t",
        });
        let hash = recompute_entry_hash(&entry).expect("hash v1 entry");
        entry["entry_hash"] = json!(hash);
        prev = hash;
        lines.push_str(&entry.to_string());
        lines.push('\n');
    }
    std::fs::write(&path, lines).expect("write v1 entries");
    let v2 = logger(&path);
    append(&v2, fields(&[("event", json!("v2"))])).expect("v2 append");
    let result = verify_log(&path).expect("verify");
    assert!(result.ok, "mixed chain must verify");
    // The two v1 entries, the `audit_log_identified` record the upgrade
    // writes when it mints the log's id, then the v2 entry.
    assert_eq!(entries(&path).len(), 4);
}

/// D1-T11. A governance mutation by an OIDC actor carries the envelope, and
/// `who` names the `(issuer, sub)` the actor id encodes.
#[test]
fn governance_event_carries_envelope() {
    use crate::control_plane::{
        ControlPlaneAction, ControlPlaneAuditEvent, ControlPlaneRollbackPlan, ControlPlaneStore,
        FileControlPlaneStore,
    };
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("audit.jsonl");
    let store =
        FileControlPlaneStore::open(dir.path().join("store"), Arc::new(logger(&path))).unwrap();
    let actor = crate::key_server::oidc::VerifiedIdentity::for_test(
        "123".to_string(),
        "x@corp.com".to_string(),
        None,
        vec![],
        "https://a.example".to_string(),
    )
    .stable_actor_id();
    store
        .append_audit(&ControlPlaneAuditEvent {
            grant_change: None,
            ui_decision: None,
            capability_approval: None,
            event_id: "e1".to_string(),
            actor_id: actor,
            action: ControlPlaneAction::MutateGrant,
            target_id: "g1".to_string(),
            reason: "ticket-1".to_string(),
            rollback: ControlPlaneRollbackPlan {
                summary: "s".to_string(),
                step: "r".to_string(),
            },
        })
        .expect("append governance event");
    let entry = entries(&path).pop().expect("one entry");
    assert_eq!(entry["schema_version"], json!(2), "{entry}");
    assert_eq!(entry["outcome"], json!("ok"), "{entry}");
    assert_eq!(entry["who"]["subject"], json!("123"), "{entry}");
    assert_eq!(
        entry["who"]["authority"],
        json!("https://a.example"),
        "{entry}"
    );
    assert!(!entry.to_string().contains("x@corp.com"), "{entry}");
}

fn forbidden(code: i32) -> Error {
    Error::Forbidden {
        code,
        status: 403,
        message: "no".to_string(),
    }
}

/// An expected `(outcome, error_code)`; `None` means no record.
type Row = (&'static str, Option<i32>);

/// D1-T14. One row per line of the D1-d.2 table, matched on the variant: the
/// -32001 refusal and `BackendNotFound` share a code and not an outcome.
#[test]
fn outcome_mapping_covers_every_row() {
    let json_err = serde_json::from_str::<Value>("{").unwrap_err();
    let rows: Vec<(crate::Result<Value>, Option<Row>)> = vec![
        (Ok(json!({"isError": false})), Some(("ok", None))),
        (Ok(json!({"content": []})), Some(("ok", None))),
        (Ok(json!({"isError": true})), Some(("tool_error", None))),
        (Err(forbidden(-32003)), Some(("denied", Some(-32003)))),
        (
            Err(Error::json_rpc(-32004, "grant")),
            Some(("denied", Some(-32004))),
        ),
        (
            Err(Error::json_rpc(-32001, "isolation")),
            Some(("denied", Some(-32001))),
        ),
        (
            Err(Error::ResponseFirewallRefused),
            Some(("denied", Some(-32600))),
        ),
        (Err(Error::Json(json_err)), Some(("invalid", Some(-32700)))),
        (
            Err(Error::Protocol("p".into())),
            Some(("invalid", Some(-32600))),
        ),
        (
            Err(Error::BackendNotFound("b".into())),
            Some(("invalid", Some(-32001))),
        ),
        (
            Err(Error::ToolNotFound("t".into())),
            Some(("invalid", Some(-32001))),
        ),
        (
            Err(Error::json_rpc(-32602, "params")),
            Some(("invalid", Some(-32602))),
        ),
        (Err(Error::AuditUnavailable), None),
        (
            Err(Error::Transport("down".into())),
            Some(("error", Some(-32000))),
        ),
        (
            Err(Error::BackendTimeout("slow".into())),
            Some(("error", Some(-32000))),
        ),
        (
            Err(Error::CircuitOpen {
                backend: "b".into(),
                last_failure: None,
            }),
            Some(("error", Some(-32000))),
        ),
        (
            Err(Error::Internal("bug".into())),
            Some(("error", Some(-32603))),
        ),
        (
            Err(Error::json_rpc(-32000, "kill switch")),
            Some(("error", Some(-32000))),
        ),
    ];
    for (result, want) in rows {
        let got = AuditOutcome::from_result(&result).map(|o| (o.label(), o.error_code()));
        assert_eq!(got, want, "row {result:?}");
    }
}

/// D1-T19. A writer with no trace id gets the scope's, or a minted one.
#[tokio::test]
async fn non_invoke_writer_gets_trace_id() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("a.jsonl");
    let log = Arc::new(logger(&path));
    let inner = Arc::clone(&log);
    crate::gateway::trace::with_trace_id("gw-scope-1".to_string(), async move {
        append(&inner, fields(&[("event", json!("in"))])).expect("append in scope");
    })
    .await;
    append(&log, fields(&[("event", json!("out"))])).expect("append outside scope");
    // A fresh log opens with its genesis housekeeping record (#2275).
    let all: Vec<Value> = entries(&path)
        .into_iter()
        .filter(|e| e["event"] == json!("in") || e["event"] == json!("out"))
        .collect();
    assert_eq!(all[0]["trace_id"], json!("gw-scope-1"), "{}", all[0]);
    let minted = all[1]["trace_id"].as_str().unwrap_or_default();
    assert!(minted.starts_with("gw-"), "{}", all[1]);
}

/// E1-f / D2: the shared HTTP-status table, every row, with and without a
/// code from the answer.
#[test]
fn http_status_maps_to_outcome() {
    use axum::http::StatusCode as S;
    let rows = [
        (S::OK, None, ("ok", None)),
        (S::NO_CONTENT, Some(-32600), ("ok", None)),
        (S::UNAUTHORIZED, None, ("denied", Some(-32600))),
        (S::FORBIDDEN, None, ("denied", Some(-32600))),
        (S::FORBIDDEN, Some(-32004), ("denied", Some(-32004))),
        (S::BAD_REQUEST, None, ("invalid", Some(-32602))),
        (S::NOT_FOUND, None, ("invalid", Some(-32602))),
        (S::CONFLICT, None, ("error", Some(-32603))),
        (S::SERVICE_UNAVAILABLE, None, ("error", Some(-32603))),
        (
            S::INTERNAL_SERVER_ERROR,
            Some(-32005),
            ("error", Some(-32005)),
        ),
        (S::METHOD_NOT_ALLOWED, None, ("error", Some(-32603))),
    ];
    for (status, code, want) in rows {
        let got = AuditOutcome::from_http_status(status, code);
        assert_eq!((got.label(), got.error_code()), want, "{status} {code:?}");
    }
    let defaults = [
        AuditOutcome::Ok,
        AuditOutcome::ToolError,
        AuditOutcome::Denied(1),
        AuditOutcome::Invalid(1),
        AuditOutcome::Error(1),
    ]
    .map(AuditOutcome::default_code);
    assert_eq!(
        defaults,
        [None, None, Some(-32600), Some(-32602), Some(-32603)]
    );
}

/// C6 and A1 (live): a backend's own `INVALID_PARAMS` is audited `invalid` as
/// the gateway's twin is; a backend's -32001 / -32004 is the backend's
/// error, never the gateway's denial, which stays `denied` (control).
#[test]
fn a_backends_own_codes_are_audited_as_the_backends() {
    let backend = |code: i32| {
        Err(crate::Error::backend_json_rpc(
            crate::protocol::JsonRpcError {
                code,
                message: "backend says no".to_owned(),
                data: None,
            },
        ))
    };
    let label = |result: &crate::Result<Value>| {
        AuditOutcome::from_result(result).map(|o| (o.label(), o.error_code()))
    };
    assert_eq!(label(&backend(-32602)), Some(("invalid", Some(-32602))));
    assert_eq!(label(&backend(-32001)), Some(("error", Some(-32001))));
    assert_eq!(label(&backend(-32004)), Some(("error", Some(-32004))));
    let gateway = Err(crate::Error::json_rpc(-32001, "not found"));
    assert_eq!(label(&gateway), Some(("denied", Some(-32001))));
}

/// W1 (ROTATE.2), a guard row: a `who` written before the old-secret flag
/// existed reads back and writes out byte for byte, so old records keep
/// their bytes and hashes. It passes before the route lands; its red is the
/// mutant M8 (the flag written when false).
#[test]
fn w1_a_who_without_the_flag_keeps_its_bytes() {
    let old = r#"{"credential_kind":"api_key","principal":"0a1b2c3d4e5f","account":"ops"}"#;
    let read = super::AuditWho::from_persisted(old.as_bytes()).expect("an old who reads");
    assert!(!read.previous_secret, "an old who read as flagged");
    assert_eq!(serde_json::to_string(&read).expect("a who"), old);
}

/// W2 (ROTATE.2), a guard row: the flag is left out when false and written
/// when true, and the strict reader takes both. Its red is the mutants M8
/// (the flag written when false) and "the reader drops `previous_secret`".
#[test]
fn w2_the_flag_is_written_only_when_set() {
    let mut who = super::AuditWho::gateway();
    let plain = serde_json::to_value(&who).expect("a who");
    assert!(plain.get("previous_secret").is_none(), "{plain}");
    who.previous_secret = true;
    let flagged = serde_json::to_value(&who).expect("a who");
    assert_eq!(flagged["previous_secret"], true, "{flagged}");
    for written in [plain, flagged] {
        let bytes = serde_json::to_vec(&written).expect("bytes");
        let read = super::AuditWho::from_persisted(&bytes).expect("the reader takes it");
        assert_eq!(serde_json::to_value(&read).expect("a who"), written);
    }
}

/// W3k (ROTATE.2, the flag-route delta): only an API key has a previous
/// secret, so the request's match flag reaches its `who` for the API-key
/// kind alone. A pin: it passes on the mechanical commit; its red is the
/// mutant "`from_parts` sets the field for any kind".
#[test]
fn w3k_only_an_api_key_who_carries_the_flag() {
    use super::CredentialKind;
    let who = |kind, matched| {
        super::AuditWho::from_parts(
            kind,
            crate::gateway::record_principal::RecordPrincipal::none(),
            Some("ops"),
            None,
            matched,
        )
    };
    assert!(
        who(CredentialKind::ApiKey, true).previous_secret,
        "control: an API key's own match is kept"
    );
    assert!(!who(CredentialKind::ApiKey, false).previous_secret);
    for kind in [
        CredentialKind::StaticBearer,
        CredentialKind::LocalTransport,
        CredentialKind::None,
        CredentialKind::DashboardSession,
        CredentialKind::KeyServerToken,
        CredentialKind::OidcBearer,
    ] {
        // Every kind but the API key: a new kind fails to compile at this
        // match until it is named, the prompt to add it to the list above.
        match kind {
            CredentialKind::ApiKey => unreachable!("the API key is the control above"),
            CredentialKind::None
            | CredentialKind::LocalTransport
            | CredentialKind::StaticBearer
            | CredentialKind::DashboardSession
            | CredentialKind::KeyServerToken
            | CredentialKind::OidcBearer => {}
        }
        assert!(
            !who(kind, true).previous_secret,
            "{kind:?} carried the old-secret flag"
        );
    }
}

/// One meaning of a blocked call: only a rule's refusal (`denied`) is
/// blocked, for the outcome and for its record word alike; an invalid call,
/// an error and a tool error are not.
#[test]
fn only_a_denial_is_blocked_by_outcome_and_by_word() {
    let every = [
        AuditOutcome::Ok,
        AuditOutcome::ToolError,
        AuditOutcome::Denied(-32001),
        AuditOutcome::Invalid(-32602),
        AuditOutcome::Error(-32603),
    ];
    for outcome in every {
        // A new variant must be placed here before this row compiles.
        let expected = match outcome {
            AuditOutcome::Denied(_) => true,
            AuditOutcome::Ok
            | AuditOutcome::ToolError
            | AuditOutcome::Invalid(_)
            | AuditOutcome::Error(_) => false,
        };
        assert_eq!(outcome.is_blocked(), expected, "{outcome:?}");
        assert_eq!(
            AuditOutcome::is_blocked_label(outcome.label()),
            expected,
            "{outcome:?} as {:?}",
            outcome.label()
        );
    }
    assert!(
        !AuditOutcome::is_blocked_label("blocked"),
        "not a record word"
    );
}
