// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

use super::keys_create::{BeforeLock, InjectWriter};
use super::keys_create_fixture_tests::{
    Call, Fixture, Sent, Setup, admin_client, item, single_user_solo,
};
use crate::config_reload::{FileRevision, ReplaceError, ReplaceOutcome};

// Rows for `POST /ui/api/keys/{name}/rotate`. Every `post` runs the key
// fixture's leak check against the value a rotation would hand out.

/// A routine rotation of `name`, carrying the file's present revision.
fn rotation(fx: &Fixture, name: &str) -> Call {
    let mut call = Call::new(&json!({"reason": "routine", "revision": fx.revision()}));
    call.uri = format!("/ui/api/keys/{name}/rotate");
    call
}

/// Posts `call` and requires gateway.yaml to keep every byte.
fn untouched(fx: &Fixture, call: Call) -> Sent {
    let before = fx.bytes();
    let sent = fx.post(call);
    assert_eq!(fx.bytes(), before, "gateway.yaml moved: {}", sent.body);
    sent
}

fn retry_after(sent: &Sent) -> Option<&str> {
    sent.headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case("retry-after"))
        .map(|(_, value)| value.as_str())
}

/// A refusal body holding nothing but its code.
fn only(code: &str) -> Value {
    json!({ "error": code })
}

/// `call` with a revision no file ever had.
fn outdated(mut call: Call) -> Call {
    let mut body: Value = serde_json::from_str(&call.body).expect("a JSON body");
    body["revision"] = json!("0000");
    call.body = body.to_string();
    call
}

/// `call` sent by a key holder who is no admin.
fn by_non_admin(mut call: Call) -> Call {
    call.client = admin_client();
    call.client.admin = false;
    call
}

/// gateway.yaml of `single_user_solo` plus one entry added by hand and never
/// reloaded: the gateway would leave single-user mode, so that key waits.
fn with_waiting_key(fx: &Fixture) -> String {
    format!(
        "{}{}",
        fx.text(),
        item("late", "late-rotate-row-secret-0123456789", "")
    )
}

/// R11: each refusal before the writer on its own, then pairs of faults where
/// the one checked first must answer. gateway.yaml never changes.
#[test]
fn r11_rotation_preconditions_answer_in_order() {
    let open = Fixture::new(Setup::default());
    let sent = untouched(&open, by_non_admin(rotation(&open, "root")));
    assert_eq!(sent.status, StatusCode::FORBIDDEN, "{}", sent.body);

    let absent = Fixture::new(Setup {
        file: false,
        ..Setup::default()
    });
    let sent = untouched(&absent, rotation(&absent, "root"));
    assert_eq!(
        (sent.status, sent.json()),
        (StatusCode::CONFLICT, only("no_config_file"))
    );

    // Reload off, or a file the loader refuses: nothing was tried, so a 409
    // that tells no one to retry.
    let off = Fixture::new(Setup {
        reload: false,
        ..Setup::default()
    });
    let broken = Fixture::new(Setup::default());
    std::fs::write(broken.path(), "backends: [\n").expect("break the file");
    for fx in [&off, &broken] {
        let sent = untouched(fx, rotation(fx, "root"));
        let unloaded = only("reload is off or gateway.yaml could not be loaded");
        assert_eq!((sent.status, sent.json()), (StatusCode::CONFLICT, unloaded));
        assert_eq!(retry_after(&sent), None, "{:?}", sent.headers);
    }

    let fx = Fixture::new(Setup::default());
    let sent = untouched(&fx, rotation(&fx, "nobody"));
    assert_eq!(sent.status, StatusCode::NOT_FOUND, "{}", sent.body);
    assert_eq!(sent.json()["error"], "no_such_key", "{}", sent.body);
    let sent = untouched(&fx, outdated(rotation(&fx, "root")));
    let current = json!({"error": "stale", "current": fx.revision()});
    assert_eq!((sent.status, sent.json()), (StatusCode::CONFLICT, current));

    // Two faults at once.
    for call in [
        by_non_admin(outdated(rotation(&fx, "root"))),
        by_non_admin(rotation(&fx, "nobody")),
    ] {
        let sent = untouched(&fx, call);
        assert_eq!(sent.status, StatusCode::FORBIDDEN, "{}", sent.body);
    }
    let sent = untouched(&fx, outdated(rotation(&fx, "nobody")));
    assert_eq!(sent.status, StatusCode::NOT_FOUND, "{}", sent.body);

    // A key waits, but the caller is no admin: the 403 names no key.
    let waits = Fixture::new(single_user_solo());
    crate::gateway::test_helpers::write_owner_only(waits.path(), &with_waiting_key(&waits))
        .expect("the hand edit");
    let sent = untouched(&waits, by_non_admin(rotation(&waits, "solo")));
    assert_eq!(sent.status, StatusCode::FORBIDDEN, "{}", sent.body);
    assert!(
        !sent.body.contains("waiting_keys") && !sent.body.contains("late"),
        "{}",
        sent.body
    );
}

type Answer = Arc<dyn Fn() -> Result<ReplaceOutcome, ReplaceError> + Send + Sync>;

/// What a rotation's reply to one injected writer answer must carry.
enum Reply {
    /// Exactly this body.
    Body(Value),
    /// This code; the rest of the body is the shared helper's.
    Code(&'static str),
    /// The shared waiting-key 409, naming exactly these keys.
    Waiting(&'static [&'static str]),
}

/// R13: the writer is replaced by a fixed answer, one per way it can end.
/// Status, body and `Retry-After` follow the shared mapping, with this
/// route's own sentence; nothing is written and no value leaks.
#[test]
fn r13_each_writer_answer_has_its_reply() {
    use crate::config_reload::{
        Decision, RELOAD_RESTARTING, RELOAD_STOPPING, RefusalClass, Waiting,
        restart_pending_decision,
    };
    use crate::gateway::restart_config_floor::Refusal as Gate;
    use crate::secret_store::{SaveError, StoreError};
    // The shared decision builds the waiting-key types; nothing else may.
    let asked = |file: Vec<String>| {
        let candidate = Waiting::Yes {
            keys: vec!["late".into()],
            status: String::new(),
        };
        restart_pending_decision(&candidate, file)
    };
    let pending = move || match asked(vec!["late".into()]) {
        Decision::Pending(waiting) => waiting,
        _ => panic!("premise: a waiting file key is Pending"),
    };
    let key_list = move || match asked(Vec::new()) {
        Decision::Invalid(refusal) => refusal,
        _ => panic!("premise: no waiting file key is Invalid"),
    };
    let not_done = || Reply::Body(only("the key was not rotated"));
    let busy = || Reply::Body(only("a restart is being prepared; retry"));
    let ending =
        |code: &str, message: &str| Reply::Body(json!({"error": code, "message": message}));
    let journal = || std::path::PathBuf::from("journal");
    let rows: Vec<(&str, Answer, StatusCode, Option<&str>, Reply)> = vec![
        (
            "stale",
            Arc::new(|| {
                Err(ReplaceError::Stale {
                    current: FileRevision::of(b"later"),
                })
            }),
            StatusCode::CONFLICT,
            None,
            Reply::Body(json!({"error": "stale", "current": FileRevision::of(b"later").as_str()})),
        ),
        (
            "busy",
            Arc::new(|| Err(ReplaceError::Busy)),
            StatusCode::CONFLICT,
            Some("1"),
            Reply::Body(only("the config is being written; retry")),
        ),
        (
            "gate busy",
            Arc::new(|| Err(ReplaceError::Gated(Gate::Busy))),
            StatusCode::CONFLICT,
            Some("1"),
            busy(),
        ),
        (
            "gate replay owed",
            Arc::new(|| Err(ReplaceError::Gated(Gate::ReplayOwed))),
            StatusCode::CONFLICT,
            Some("1"),
            busy(),
        ),
        (
            "gate restarting",
            Arc::new(|| Err(ReplaceError::Gated(Gate::Restarting))),
            StatusCode::CONFLICT,
            None,
            ending("restarting", RELOAD_RESTARTING),
        ),
        (
            "gate stopping",
            Arc::new(|| Err(ReplaceError::Gated(Gate::Stopping))),
            StatusCode::CONFLICT,
            None,
            ending("stopping", RELOAD_STOPPING),
        ),
        (
            "keys wait",
            Arc::new(move || {
                Err(ReplaceError::ReloadRefused {
                    class: RefusalClass::RestartPending { waiting: pending() },
                    reason: "r".into(),
                })
            }),
            StatusCode::CONFLICT,
            None,
            Reply::Waiting(&["late"]),
        ),
        (
            "key list",
            Arc::new(move || {
                Err(ReplaceError::ReloadRefused {
                    class: RefusalClass::KeyList(key_list()),
                    reason: "r".into(),
                })
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Reply::Body(
                json!({"error": "invalid", "message": key_list().sentence(), "rotated": false}),
            ),
        ),
        (
            "reload refused",
            Arc::new(|| {
                Err(ReplaceError::ReloadRefused {
                    class: RefusalClass::Internal,
                    reason: "r".into(),
                })
            }),
            StatusCode::CONFLICT,
            None,
            Reply::Body(only("reload_refused")),
        ),
        (
            "no audit log",
            Arc::new(|| Err(ReplaceError::NoAuditLog)),
            StatusCode::CONFLICT,
            None,
            Reply::Body(only("audit_unavailable")),
        ),
        (
            "audit refused",
            Arc::new(|| Err(ReplaceError::AuditRefused("a".into()))),
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            Reply::Body(only("audit_unavailable")),
        ),
        (
            "no config file",
            Arc::new(|| Err(ReplaceError::NoConfigFile)),
            StatusCode::CONFLICT,
            None,
            Reply::Body(only("no_config_file")),
        ),
        (
            "config refused",
            Arc::new(|| Err(ReplaceError::ConfigRefused("c".into()))),
            StatusCode::CONFLICT,
            None,
            Reply::Body(only("reload is off or gateway.yaml could not be loaded")),
        ),
        (
            "writer refused",
            Arc::new(|| {
                Err(ReplaceError::WriterRefused {
                    code: "foreign-owner",
                    text: "w".into(),
                })
            }),
            StatusCode::CONFLICT,
            None,
            not_done(),
        ),
        (
            "refused",
            Arc::new(|| Err(ReplaceError::Refused("x".into()))),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            not_done(),
        ),
        (
            "unsupported",
            Arc::new(|| Err(ReplaceError::Unsupported("x".into()))),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            not_done(),
        ),
        (
            "stage",
            Arc::new(|| Err(ReplaceError::Stage("x".into()))),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            not_done(),
        ),
        (
            "write",
            Arc::new(|| Err(ReplaceError::Write("x".into()))),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            not_done(),
        ),
        (
            "secrets",
            Arc::new(|| {
                Err(ReplaceError::Secrets(SaveError::Store(StoreError::Failed(
                    "x".into(),
                ))))
            }),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            not_done(),
        ),
        (
            "rollback failed",
            Arc::new(move || {
                Err(ReplaceError::RollbackFailed {
                    journal: journal(),
                    error: "x".into(),
                })
            }),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            Reply::Code("state_uncertain"),
        ),
        (
            "unconfirmed",
            Arc::new(move || {
                Err(ReplaceError::Unconfirmed {
                    journal: journal(),
                    error: "x".into(),
                })
            }),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            Reply::Code("state_uncertain"),
        ),
        (
            "failed",
            Arc::new(|| Err(ReplaceError::Failed("x".into()))),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            Reply::Code("state_uncertain"),
        ),
    ];
    let fx = Fixture::new(Setup::default());
    for (label, answer, status, wait, reply) in rows {
        let mut call = rotation(&fx, "root");
        call.inject = Some(InjectWriter(answer));
        let sent = untouched(&fx, call);
        assert_eq!(sent.status, status, "{label}: {}", sent.body);
        assert_eq!(retry_after(&sent), wait, "{label}: {:?}", sent.headers);
        let body = sent.json();
        match reply {
            Reply::Body(expected) => assert_eq!(body, expected, "{label}"),
            Reply::Code(code) => assert_eq!(body["error"], code, "{label}: {body}"),
            Reply::Waiting(keys) => {
                let members: Vec<&String> = body
                    .as_object()
                    .map(|o| o.keys().collect())
                    .unwrap_or_default();
                assert_eq!(members.len(), 3, "{label}: {body}");
                assert_eq!(body["error"], "restart_pending", "{label}: {body}");
                assert_eq!(body["waiting_keys"], json!(keys), "{label}: {body}");
                assert!(body["message"].is_string(), "{label}: {body}");
            }
        }
    }
}

/// P5: the route's own checks pass with no key waiting; then, just before the
/// route asks for the config lock, gateway.yaml gains a hand-added key that
/// would wait. The writer compares the revision first, so the reply is the
/// 409 stale naming the file as it is now, not the waiting-key answer, and
/// the file stays exactly as the hand edit left it.
#[test]
fn p5_a_key_that_waits_after_the_checks_is_a_stale_file() {
    let fx = Fixture::new(single_user_solo());
    let edited = with_waiting_key(&fx);
    let (path, text) = (fx.path(), edited.clone());
    let mut call = rotation(&fx, "solo");
    call.before_lock = Some(BeforeLock(Arc::new(move || {
        crate::gateway::test_helpers::write_owner_only(&path, &text).expect("the hand edit");
    })));
    let sent = fx.post(call);
    let now = FileRevision::of(edited.as_bytes());
    let stale = json!({"error": "stale", "current": now.as_str()});
    assert_eq!((sent.status, sent.json()), (StatusCode::CONFLICT, stale));
    assert!(!sent.body.contains("waiting_keys"), "{}", sent.body);
    assert_eq!(
        fx.bytes(),
        edited.as_bytes(),
        "the file is not the hand edit"
    );
}
