// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

use super::keys_create::{BeforeLock, InjectWriter};
use super::keys_create_fixture_tests::{
    Call, Fixture, KNOWN, ROOT, Sent, Setup, admin_client, item, single_user_solo, spec,
};
use crate::config::ApiKeyConfig;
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

/// The instant the success rows' clock is held at.
const NOW: u64 = 1_793_880_000;
/// What a routine rotation leaves the old value: a quarter of an hour.
const GRACE: u64 = 15 * 60;

fn instant(secs: u64) -> chrono::DateTime<chrono::Utc> {
    let secs = i64::try_from(secs).expect("an instant before 2262");
    chrono::DateTime::from_timestamp(secs, 0).expect("a real instant")
}

/// `call` with its `reason` set.
fn because(mut call: Call, reason: &str) -> Call {
    let mut body: Value = serde_json::from_str(&call.body).expect("a JSON body");
    body["reason"] = json!(reason);
    call.body = body.to_string();
    call
}

/// Posts `call`, which must succeed, and gives back the 200's body.
fn rotated(fx: &Fixture, call: Call) -> Value {
    let sent = fx.post(call);
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(
        sent.cache_control.as_deref(),
        Some("no-store"),
        "{:?}",
        sent.headers
    );
    sent.json()
}

/// The file's entry for `name`, as the loader reads it.
fn entry(fx: &Fixture, name: &str) -> ApiKeyConfig {
    let keys = fx.file_keys();
    keys.into_iter()
        .find(|k| k.name == name)
        .expect("the entry is in the file")
}

/// Whether the live table takes `secret` at `secs`.
fn accepted_at(fx: &Fixture, secret: &str, secs: u64) -> bool {
    fx.live
        .generation()
        .auth()
        .validate_token_at(secret, instant(secs))
        .is_some()
}

/// R1: a routine rotation hands out the new value once, keeps the old one for
/// the grace, and writes the old digest back as a literal with its end.
#[test]
fn r1_routine_keeps_the_old_value_for_a_quarter_hour() {
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(Setup::default());
    let answer = rotated(&fx, rotation(&fx, "root"));
    assert_eq!(answer["secret"], KNOWN, "{answer}");
    assert_eq!(answer["name"], "root", "{answer}");
    assert_eq!(answer["ended_grace"], false, "{answer}");
    assert_eq!(answer["revision"], fx.revision(), "{answer}");
    let ends = instant(NOW + GRACE);
    let said = answer["grace_ends"].as_str().expect("a grace end");
    assert_eq!(
        chrono::DateTime::parse_from_rfc3339(said).expect("RFC 3339"),
        ends,
        "{answer}"
    );
    let written = entry(&fx, "root");
    assert_eq!(written.key_sha256.as_deref(), Some(spec(KNOWN).as_str()));
    assert_eq!(
        written.previous_key_sha256.as_deref(),
        Some(spec(ROOT).as_str())
    );
    assert_eq!(written.previous_expires_at, Some(ends));
    assert!(accepted_at(&fx, KNOWN, NOW + 1), "the new value is refused");
    assert!(
        accepted_at(&fx, ROOT, NOW + 1),
        "the old value is refused inside the grace"
    );
}

/// R3: a leaked rotation ends the old value at once and writes no grace.
#[test]
fn r3_leaked_ends_the_old_value_now() {
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(Setup::default());
    let answer = rotated(&fx, because(rotation(&fx, "root"), "leaked"));
    assert_eq!(answer["grace_ends"], Value::Null, "{answer}");
    assert_eq!(answer["ended_grace"], false, "{answer}");
    let written = entry(&fx, "root");
    assert_eq!(
        (written.previous_key_sha256, written.previous_expires_at),
        (None, None)
    );
    assert!(accepted_at(&fx, KNOWN, NOW + 1), "the new value is refused");
    assert!(
        !accepted_at(&fx, ROOT, NOW + 1),
        "the old value still works"
    );
}

/// R2: the old value works up to the last second of the grace, not at its end.
#[test]
fn r2_the_old_value_stops_when_the_grace_ends() {
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(Setup::default());
    rotated(&fx, rotation(&fx, "root"));
    assert!(
        accepted_at(&fx, ROOT, NOW + GRACE - 1),
        "refused inside the grace"
    );
    assert!(
        !accepted_at(&fx, ROOT, NOW + GRACE),
        "still accepted at the grace's end"
    );
}

/// The one reply to a body that is not exactly `reason` and `revision`.
fn bad_body() -> Value {
    json!({
        "error": "invalid_body",
        "message": "the body must be {\"reason\", \"revision\"}, reason routine or leaked, and nothing else",
    })
}

/// A secret-shaped string a body might carry where it does not belong.
const PASTED: &str = "mcpgw_rotate-row-pasted-value-0123456789abcd";

/// Posts `body` to rotate `root`: a fixed 422 that never repeats the body.
fn refused_body(body: Value) {
    let fx = Fixture::new(Setup::default());
    let mut call = rotation(&fx, "root");
    call.body = body.to_string();
    let sent = untouched(&fx, call);
    assert_eq!(
        (sent.status, sent.json()),
        (StatusCode::UNPROCESSABLE_ENTITY, bad_body())
    );
    for place in [&sent.body, &sent.logs] {
        assert!(
            !place.contains(PASTED),
            "the pasted value came back: {place}"
        );
    }
}

/// R4: there is no grace to choose; a body that tries is refused whole.
#[test]
fn r4_a_grace_in_the_body_is_refused() {
    let fx = Fixture::new(Setup::default());
    refused_body(json!({"reason": "routine", "revision": fx.revision(), "grace": PASTED}));
}

/// R5: a reason that is neither routine nor leaked is refused the same way.
#[test]
fn r5_an_unknown_reason_is_refused() {
    let fx = Fixture::new(Setup::default());
    refused_body(json!({"reason": PASTED, "revision": fx.revision()}));
}

/// The value a second rotation in the same row hands out.
const SECOND: &str = "mcpgw_rotate-row-second-value-0123456789abcd";

/// R6: a second routine rotation inside the first one's grace ends that
/// grace: the original value stops at once, and the value the first rotation
/// handed out becomes the one in grace.
#[test]
fn r6_a_second_rotation_ends_the_first_grace() {
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(Setup::default());
    rotated(&fx, rotation(&fx, "root"));
    let mut again = rotation(&fx, "root");
    again.known = Some(SECOND.to_owned());
    let answer = rotated(&fx, again);
    assert_eq!(answer["ended_grace"], true, "{answer}");
    let written = entry(&fx, "root");
    assert_eq!(
        written.previous_key_sha256.as_deref(),
        Some(spec(KNOWN).as_str())
    );
    assert!(
        !accepted_at(&fx, ROOT, NOW + 1),
        "the original value still works"
    );
    assert!(
        accepted_at(&fx, KNOWN, NOW + GRACE - 1),
        "the first value is refused in its grace"
    );
    assert!(
        !accepted_at(&fx, KNOWN, NOW + GRACE),
        "the first value outlives the grace"
    );
    assert!(
        accepted_at(&fx, SECOND, NOW + 1),
        "the second value is refused"
    );
}

/// The default gateway, its `root` entry ending at `secs` in the file and live.
fn root_ending_at(secs: u64) -> Setup {
    let ends = instant(secs);
    let extra = format!(
        "      admin: true\n      expires_at: \"{}\"\n",
        ends.to_rfc3339()
    );
    let mut setup = Setup {
        text: super::keys_create_fixture_tests::yaml_of(&[item("root", ROOT, &extra)]),
        ..Setup::default()
    };
    setup.running.api_keys[0].expires_at = Some(ends);
    setup
}

/// R7: a key that ends in five minutes cannot hand its old value a longer
/// grace; the reply and the file both carry the key's own end.
#[test]
fn r7_the_grace_stops_at_the_keys_own_end() {
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(root_ending_at(NOW + 300));
    let answer = rotated(&fx, rotation(&fx, "root"));
    let said = answer["grace_ends"].as_str().expect("a grace end");
    let said = chrono::DateTime::parse_from_rfc3339(said).expect("RFC 3339");
    assert_eq!(said, instant(NOW + 300), "{answer}");
    assert_eq!(
        entry(&fx, "root").previous_expires_at,
        Some(instant(NOW + 300))
    );
}

/// R8: an entry already past its end is not rotated.
#[test]
fn r8_an_ended_key_is_refused() {
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(root_ending_at(NOW - 1));
    let sent = untouched(&fx, rotation(&fx, "root"));
    assert_eq!(sent.status, StatusCode::CONFLICT, "{}", sent.body);
    assert_eq!(sent.json()["error"], "expired", "{}", sent.body);
}

/// R8b: a clock that cannot be read while the route decides is the clock's
/// own 503, never a claim that the key has ended or the body is wrong.
#[test]
fn r8b_an_unreadable_clock_is_its_own_refusal() {
    let fx = Fixture::new(Setup::default());
    let unreadable = Arc::new(std::sync::Mutex::new(None));
    let slot = Arc::clone(&unreadable);
    let mut call = rotation(&fx, "root");
    call.before_lock = Some(BeforeLock(Arc::new(move || {
        *slot.lock().expect("the slot") = Some(crate::clock::test_clock::before_epoch());
    })));
    let sent = untouched(&fx, call);
    drop(unreadable);
    let clock = only("the clock cannot be read");
    assert_eq!(
        (sent.status, sent.json()),
        (StatusCode::SERVICE_UNAVAILABLE, clock)
    );
}

/// R12: the file's entry no longer is the credential the gateway runs, so
/// rotating it would rotate something else. Four ways it can differ; each is
/// refused the same way and nothing is written or handed out.
#[test]
fn r12_a_file_entry_unlike_the_live_one_is_refused() {
    let admin = "      admin: true\n";
    let later = instant(NOW + 600).to_rfc3339();
    let with_pair = format!(
        "{admin}      previous_key_sha256: \"{}\"\n      previous_expires_at: \"{later}\"\n",
        spec("rotate-row-earlier-value")
    );
    let yaml = super::keys_create_fixture_tests::yaml_of;
    let mut principals = Setup {
        text: yaml(&[item(
            "root",
            ROOT,
            &format!("{admin}      principal: \"aaaaaaaaaaaa\"\n"),
        )]),
        ..Setup::default()
    };
    principals.running.api_keys[0].principal = Some("bbbbbbbbbbbb".into());
    let cases = [
        (
            "another digest",
            Setup {
                text: yaml(&[item("root", "rotate-row-other-value", admin)]),
                ..Setup::default()
            },
            "root",
        ),
        ("another principal", principals, "root"),
        (
            "a previous pair only the file has",
            Setup {
                text: yaml(&[item("root", ROOT, &with_pair)]),
                ..Setup::default()
            },
            "root",
        ),
        (
            "no live entry",
            Setup {
                text: yaml(&[
                    item("root", ROOT, admin),
                    item("spare", "rotate-row-spare-value", ""),
                ]),
                ..Setup::default()
            },
            "spare",
        ),
    ];
    for (label, setup, name) in cases {
        let fx = Fixture::new(setup);
        let sent = untouched(&fx, rotation(&fx, name));
        let refused = (StatusCode::CONFLICT, only("target_changed"));
        assert_eq!((sent.status, sent.json()), refused, "{label}");
    }
}

/// The hand steps of a routine rotation, principal first: a digest changed by
/// hand on an entry with no principal of its own would give it a new identity.
const HAND_STEPS: &str = "first give the entry a principal that keeps its present identity \
     (docs/MULTI_USER.md), then run `mcp-gateway hash-key` on a new value, put the digest \
     it prints in the entry's key_sha256, and reload";

/// R13b: the writer says done, yet the gateway runs the old digest: no
/// success, no value, and the way back says to read the list, then use
/// another admin credential or the bearer token, then the hand steps.
#[test]
fn r13b_written_but_not_live_is_uncertain() {
    let fx = Fixture::new(Setup {
        split_live: Some(Setup::default().running),
        ..Setup::default()
    });
    let sent = fx.post(rotation(&fx, "root"));
    assert_eq!(
        sent.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        sent.body
    );
    let recovery = format!(
        "the rotation may or may not have been written: read GET /ui/api/keys again; if this was \
         your own credential and it no longer works, rotate the key again with another admin \
         credential or the configured bearer token; with neither, {HAND_STEPS}"
    );
    assert_eq!(
        sent.json(),
        json!({"error": "state_uncertain", "recovery": recovery})
    );
    assert!(!sent.body.contains(KNOWN), "{}", sent.body);
}

/// gateway.yaml with its `root` entry under a YAML anchor, which the in-place
/// editor will not change.
fn anchored_root() -> Setup {
    let entry = format!(
        "    - &held\n      name: root\n      key_sha256: \"{}\"\n      backends: [\"*\"]\n      admin: true\n",
        spec(ROOT)
    );
    Setup {
        text: super::keys_create_fixture_tests::yaml_of(&[entry]),
        ..Setup::default()
    }
}

/// R14: a file the editor cannot change in place names the steps by hand.
/// Leaked starts by ending the old value; routine starts with the principal,
/// and names the field, never a principal's value.
#[test]
fn r14_an_entry_the_editor_cannot_change_gets_the_hand_steps() {
    let fx = Fixture::new(anchored_root());
    let path = fx.path().display().to_string();
    let sent = untouched(&fx, because(rotation(&fx, "root"), "leaked"));
    let leaked = format!(
        "{path} cannot be edited in place; nothing was written. Set expires_at to now on this \
         entry and reload, then create a replacement."
    );
    let not_written = |message: String| json!({"error": "not_written", "message": message});
    assert_eq!(
        (sent.status, sent.json()),
        (StatusCode::CONFLICT, not_written(leaked))
    );
    let sent = untouched(&fx, rotation(&fx, "root"));
    let routine = format!(
        "{path} cannot be edited in place; nothing was written. To rotate by hand, {HAND_STEPS}."
    );
    assert_eq!(
        (sent.status, sent.json()),
        (StatusCode::CONFLICT, not_written(routine))
    );
    // The temporary path is random text; only the rest of the answer counts.
    let rest = sent.body.replace(&path, "");
    let hex_run = rest.as_bytes().windows(12).any(|w| {
        w.iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    });
    assert!(!hex_run, "a principal value in the answer: {}", sent.body);
}

/// R15: the new digest is live on the next call, as create's new key is.
#[test]
fn r15_the_rotated_value_works_at_once() {
    let fx = Fixture::new(Setup::default());
    rotated(&fx, because(rotation(&fx, "root"), "leaked"));
    assert!(fx.live.generation().auth().validate_token(KNOWN).is_some());
}
