// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A key write's intent names who wrote which key; every other kind's intent
//! keeps naming the gateway, as before.

use std::sync::Arc;

use serde_json::Value;

use super::reload_context::replace::{
    Audit, AuditPosture, FileRevision, GatewayAuth, Intent, IntentKind,
};
use crate::security::audit::AuditWho;

/// An audit log in `dir`, and the posture of a gateway with auth on over it.
fn posture(
    dir: &Arc<tempfile::TempDir>,
) -> (Arc<crate::security::TransparencyLogger>, AuditPosture) {
    let log = Arc::new(
        crate::security::TransparencyLogger::open(Arc::new(
            crate::security::transparency_log::TransparencyLogConfig {
                enabled: true,
                path: dir
                    .path()
                    .join("audit.jsonl")
                    .to_string_lossy()
                    .into_owned(),
                key_id: "key-write-intent".to_string(),
                ..Default::default()
            },
        ))
        .expect("open log"),
    );
    // The log keeps its directory until its last handle.
    log.keep_test_dir(Arc::clone(dir));
    let posture = AuditPosture::of(Some(Arc::clone(&log)), GatewayAuth::On);
    (log, posture)
}

/// The one intent record `log` holds (a new log opens with its own
/// segment record first).
fn only_record(log: &crate::security::TransparencyLogger) -> Value {
    let records: Vec<Value> = std::fs::read_to_string(log.path())
        .expect("the log was written")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON record"))
        .filter(|record| {
            record["event"]
                .as_str()
                .is_some_and(|event| event.ends_with("_intent"))
        })
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    records.into_iter().next().expect("one record")
}

fn admin() -> AuditWho {
    AuditWho {
        credential_kind: None,
        principal: crate::gateway::record_principal::RecordPrincipal::none(),
        account: "admin-alpha".to_owned(),
        authority: None,
        subject: None,
        previous_secret: false,
    }
}

/// Append `audit`'s own intent, as the writer does, against `base`; the id
/// the sink answers with.
fn append(audit: Audit) -> super::reload_context::replace::IntentId {
    let Audit::Required {
        mut sink,
        kind,
        writer,
    } = audit
    else {
        panic!("an audit log means a required audit");
    };
    let intent = Intent {
        kind,
        base: FileRevision::of(b"before"),
        outside_change: false,
        recovery_intent_id: None,
        writer,
    };
    sink.append(&intent).expect("the append succeeds")
}

#[test]
fn a_key_write_intent_names_its_actor_and_key() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (log, posture) = posture(&dir);
    let audit = posture
        .key_write(IntentKind::KeyCreate, admin(), "alpha")
        .expect("an audited posture");
    append(audit);
    let record = only_record(&log);
    assert_eq!(record["event"], "config_key_create_intent", "{record}");
    assert_eq!(record["subject"], "alpha", "{record}");
    assert_eq!(record["who"]["account"], "admin-alpha", "{record}");
}

#[test]
fn every_other_kind_keeps_naming_the_gateway() {
    let gateway = serde_json::to_value(AuditWho::gateway()).expect("serializes");
    for kind in [
        IntentKind::Save { fields: Vec::new() },
        IntentKind::Adopt,
        IntentKind::Restore,
        IntentKind::Recovery,
    ] {
        let dir = crate::test_dir_keep::kept_tempdir();
        let (log, posture) = posture(&dir);
        append(posture.audit(kind.clone()).expect("an audited posture"));
        let record = only_record(&log);
        assert_eq!(record["who"], gateway, "{kind:?}: {record}");
        assert!(record.get("subject").is_none(), "{kind:?}: {record}");
    }
}

/// On a clock that cannot be read, every kind's intent is still appended:
/// undated, marked as such, and its id is still its line's own hash. The
/// clock is this thread's, and the sink appends on the caller's thread, so
/// the guard reaches the writer; were the stamp taken elsewhere it would be
/// a real time, and the row fails.
#[test]
fn r3w_every_kind_on_an_unreadable_clock_is_kept_undated() {
    let mut undated = Vec::new();
    for kind in every_kind() {
        let dir = crate::test_dir_keep::kept_tempdir();
        let (log, posture) = posture(&dir);
        let audit = audit_of(posture, &kind);
        let id = {
            let _clock = crate::clock::test_clock::before_epoch();
            append(audit)
        };
        let record = only_record(&log);
        let Some(at) = record.get("timestamp") else {
            undated.push(format!("{kind:?}"));
            continue;
        };
        assert!(at.is_null(), "{kind:?}: {record}");
        assert_eq!(record["clock_invalid"], true, "{kind:?}: {record}");
        assert_eq!(record["entry_hash"], id.0.as_str(), "{kind:?}: {record}");
    }
    assert!(
        undated.is_empty(),
        "the intent has no timestamp member, for: {undated:?}"
    );
}

/// Every intent kind the writer appends.
fn every_kind() -> [IntentKind; 7] {
    [
        IntentKind::Recovery,
        IntentKind::Save {
            fields: vec!["gateway.name".to_owned()],
        },
        IntentKind::Adopt,
        IntentKind::Restore,
        IntentKind::KeyCreate,
        IntentKind::KeyRevoke,
        IntentKind::Backend {
            operation: super::reload_context::replace::BackendOp::Add,
            backend: "b".to_owned(),
        },
    ]
}

/// `kind`'s audit as its own route builds it: a key write names its key, a
/// settings save its caller, every other kind the gateway.
fn audit_of(posture: AuditPosture, kind: &IntentKind) -> Audit {
    match kind {
        IntentKind::KeyCreate | IntentKind::KeyRevoke => {
            posture.key_write(kind.clone(), admin(), "alpha")
        }
        IntentKind::Save { .. } => posture.save_write(kind.clone(), admin()),
        _ => posture.audit(kind.clone()),
    }
    .expect("an audited posture")
}

/// Every kind's intent carries the writer's own time, read between the
/// clock readings before and after its append (both included), with no
/// clock marker; its hash covers that time (the line's hash recomputes as
/// written, and no longer once the time is moved by a second); and its id
/// is that hash.
#[test]
fn r3w_every_kind_carries_the_writers_time() {
    let rehash = crate::security::transparency_log::recompute_entry_hash;
    let mut undated = Vec::new();
    for kind in every_kind() {
        let dir = crate::test_dir_keep::kept_tempdir();
        let (log, posture) = posture(&dir);
        let audit = audit_of(posture, &kind);
        let before = crate::clock::utc_now().expect("a readable clock");
        let id = append(audit);
        let after = crate::clock::utc_now().expect("a readable clock");
        let record = only_record(&log);
        let Some(at) = record.get("timestamp") else {
            undated.push(format!("{kind:?}"));
            continue;
        };
        let at = at
            .as_str()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .unwrap_or_else(|| panic!("{kind:?}: not an RFC 3339 time: {record}"))
            .with_timezone(&chrono::Utc);
        assert!(
            before <= at && at <= after,
            "{kind:?}: {before} <= {at} <= {after}"
        );
        assert!(record.get("clock_invalid").is_none(), "{kind:?}: {record}");
        assert_eq!(record["entry_hash"], id.0.as_str(), "{kind:?}: {record}");
        assert_eq!(
            record["entry_hash"],
            rehash(&record).expect("a hash"),
            "{kind:?}: the line's hash recomputes"
        );
        let mut moved = record.clone();
        moved["timestamp"] = (at + crate::duration_bound::delta!(seconds, 1))
            .to_rfc3339()
            .into();
        assert_ne!(
            record["entry_hash"],
            rehash(&moved).expect("a hash"),
            "{kind:?}: the hash covers the time"
        );
    }
    assert!(
        undated.is_empty(),
        "the intent has no timestamp member, for: {undated:?}"
    );
}
