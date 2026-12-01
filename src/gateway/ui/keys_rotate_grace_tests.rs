// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// The key rotate route's successes and its grace: what a routine or leaked
// rotation hands out, writes and keeps working, on a clock the rows hold.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::keys_create::InjectWriter;
use super::keys_create_fixture_tests::{
    Call, Fixture, KNOWN, ROOT, Setup, admin_client, item, single_user_solo, spec,
};
use super::keys_rotate_tests::{
    generation_count, retry_after, rotation, uncertain_recovery, untouched,
};
use crate::config::ApiKeyConfig;
use crate::config_reload::{FileRevision, ReplaceOutcome};
use std::sync::Arc;

/// The instant the success rows' clock is held at.
pub(super) const NOW: u64 = 1_793_880_000;
/// What a routine rotation leaves the old value: a quarter of an hour.
const GRACE: u64 = 15 * 60;

pub(super) fn instant(secs: u64) -> chrono::DateTime<chrono::Utc> {
    let secs = i64::try_from(secs).expect("an instant before 2262");
    chrono::DateTime::from_timestamp(secs, 0).expect("a real instant")
}

/// `call` with its `reason` set.
pub(super) fn because(mut call: Call, reason: &str) -> Call {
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
    let (hook, made) = generation_count();
    let mut call = rotation(&fx, "root");
    call.on_generate = Some(hook);
    let answer = rotated(&fx, call);
    // The hook is wired: a rotation that hands out a value makes exactly one.
    assert_eq!(
        made.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "values made"
    );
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

/// R3b: a leaked rotation made while a routine one's grace runs ends both old
/// values, the original and the one the routine rotation handed out, writes
/// no previous pair, and stops a watch the original opened in the grace.
#[test]
fn r3b_a_leak_inside_a_grace_ends_both_old_values() {
    const HOLDER: &str = "3b3b3b3b3b3b";
    let at_rotation = crate::clock::test_clock::at_secs(NOW);
    let mut setup = Setup {
        text: super::keys_create_fixture_tests::yaml_of(&[item(
            "root",
            ROOT,
            &format!("      admin: true\n      principal: \"{HOLDER}\"\n"),
        )]),
        ..Setup::default()
    };
    setup.running.api_keys[0].principal = Some(HOLDER.into());
    let fx = Fixture::new(setup);
    rotated(&fx, rotation(&fx, "root"));
    let services = fx.state.meta_mcp.events_services(
        Arc::clone(&fx.live),
        crate::events::LiveCredentials::default(),
    );
    let original = crate::events::ApiKeyRef {
        name: "root".to_owned(),
        principal: HOLDER.to_owned(),
        digest_tag: Some(crate::gateway::auth::secret_tag(ROOT)),
    };
    assert!(
        services.admits(Some(&original), "x"),
        "premise: the original value's watch is open in the grace"
    );
    let mut leak = because(rotation(&fx, "root"), "leaked");
    leak.known = Some(SECOND.to_owned());
    let answer = rotated(&fx, leak);
    assert_eq!(answer["ended_grace"], true, "{answer}");
    let written = entry(&fx, "root");
    assert_eq!(
        (written.previous_key_sha256, written.previous_expires_at),
        (None, None)
    );
    drop(at_rotation);
    let _next = crate::clock::test_clock::at_secs(NOW + 1);
    assert!(!accepted_at(&fx, ROOT, NOW + 1), "the original value works");
    assert!(
        !accepted_at(&fx, KNOWN, NOW + 1),
        "the routine rotation's value works"
    );
    assert!(accepted_at(&fx, SECOND, NOW + 1), "control: the new value");
    assert!(
        !services.admits(Some(&original), "x"),
        "the original value's watch outlived the leak"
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

/// R15: the new digest is live on the next call, as create's new key is.
#[test]
fn r15_the_rotated_value_works_at_once() {
    let fx = Fixture::new(Setup::default());
    rotated(&fx, because(rotation(&fx, "root"), "leaked"));
    assert!(fx.live.generation().auth().validate_token(KNOWN).is_some());
}

/// A1: the write-ahead intent carries the reason in its own event name, the
/// caller, the entry and the revision the rotation started from.
#[test]
fn a1_the_intent_names_the_reason_caller_entry_and_base() {
    for (reason, event, other) in [
        (
            "routine",
            "config_key_rotate_routine_intent",
            "config_key_rotate_leaked_intent",
        ),
        (
            "leaked",
            "config_key_rotate_leaked_intent",
            "config_key_rotate_routine_intent",
        ),
    ] {
        let fx = Fixture::new(Setup::default());
        let base = fx.revision();
        rotated(&fx, because(rotation(&fx, "root"), reason));
        let intents = fx.records(event);
        assert_eq!(intents.len(), 1, "{reason}: {}", fx.audit_text());
        assert!(
            fx.records(other).is_empty(),
            "{reason}: the other reason's event"
        );
        assert!(
            fx.records("config_key_create_intent").is_empty(),
            "{reason}: a create intent"
        );
        assert_eq!(intents[0]["subject"], "root", "{reason}");
        assert_eq!(intents[0]["who"], fx.who(&admin_client()), "{reason}");
        assert_eq!(intents[0]["base_revision"], base, "{reason}");
    }
}

/// A2: an audit log that refuses the intent refuses the rotation: nothing is
/// written and no value is handed out.
#[test]
fn a2_an_intent_the_log_refuses_stops_the_rotation() {
    use crate::security::transparency_log::rotation_fault::WriteFault;
    let fx = Fixture::new(Setup::default());
    let log = fx.state.transparency_log.clone().expect("an audit log");
    log.arm_write_fault(Some(WriteFault::WriteError));
    let sent = untouched(&fx, rotation(&fx, "root"));
    let refused = (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error": "audit_unavailable"}),
    );
    assert_eq!((sent.status, sent.json()), refused);
    assert_eq!(
        log.write_faults_fired(),
        1,
        "the fault never reached the intent"
    );
}

/// A3: the admin-action record names the entry, the action and the reason.
#[test]
fn a3_the_admin_action_names_entry_action_and_reason() {
    let fx = Fixture::new(Setup::default());
    rotated(&fx, because(rotation(&fx, "root"), "leaked"));
    let actions = fx.records("admin_action");
    let ours: Vec<&Value> = actions.iter().filter(|r| r["method"] == "POST").collect();
    assert_eq!(ours.len(), 1, "{}", fx.audit_text());
    let fields = (&ours[0]["key"], &ours[0]["action"], &ours[0]["reason"]);
    assert_eq!(fields, (&json!("root"), &json!("rotate"), &json!("leaked")));
}

/// R10, the watch leg: an event watch opened with the old value lives or ends
/// by the reason. Leaked ends it at its next check; routine keeps it to the
/// last second of the grace and ends it at the grace's end. The key carries
/// an explicit principal, the same in the file and live, so the watch can
/// name it.
#[test]
fn r10_a_watch_opened_with_the_old_value_follows_the_reason() {
    const PRINCIPAL: &str = "0a1b2c3d4e5f";
    for reason in ["leaked", "routine"] {
        let clock = crate::clock::test_clock::at_secs(NOW);
        let extra = format!("      admin: true\n      principal: \"{PRINCIPAL}\"\n");
        let mut setup = Setup {
            text: super::keys_create_fixture_tests::yaml_of(&[item("root", ROOT, &extra)]),
            ..Setup::default()
        };
        setup.running.api_keys[0].principal = Some(PRINCIPAL.into());
        let fx = Fixture::new(setup);
        let services = fx.state.meta_mcp.events_services(
            std::sync::Arc::clone(&fx.live),
            crate::events::LiveCredentials::default(),
        );
        let watch = crate::events::ApiKeyRef {
            name: "root".to_owned(),
            principal: PRINCIPAL.to_owned(),
            digest_tag: Some(crate::gateway::auth::secret_tag(ROOT)),
        };
        assert!(
            services.admits(Some(&watch), "x"),
            "{reason}: control, before the rotation"
        );
        rotated(&fx, because(rotation(&fx, "root"), reason));
        drop(clock);
        if reason == "leaked" {
            let _later = crate::clock::test_clock::at_secs(NOW + 1);
            assert!(
                !services.admits(Some(&watch), "x"),
                "a leaked rotation left the watch open"
            );
            continue;
        }
        let inside = crate::clock::test_clock::at_secs(NOW + GRACE - 1);
        assert!(
            services.admits(Some(&watch), "x"),
            "routine: the watch ended inside the grace"
        );
        drop(inside);
        let _ended = crate::clock::test_clock::at_secs(NOW + GRACE);
        assert!(
            !services.admits(Some(&watch), "x"),
            "routine: the watch outlived the grace"
        );
    }
}

/// The secret of the rate-limited key in the Q rows.
const SVC: &str = "rotate-row-limited-service-secret";

/// The default gateway plus `svc`, two calls a minute, and a client breaker
/// that opens after two failures, in the file and live alike, so the
/// rotation's reload keeps both settings.
fn limited(principal: Option<&str>) -> Setup {
    let explicit = principal.map_or(String::new(), |p| format!("      principal: \"{p}\"\n"));
    let svc = item("svc", SVC, &format!("      rate_limit: 2\n{explicit}"));
    let text = format!(
        "secrets:\n  store: files\nbackends: {{}}\nauth:\n  enabled: true\n  client_circuit_breaker:\n    \
         failure_threshold: 2\n    success_threshold: 1\n    reset_timeout: 60s\n  api_keys:\n{}{svc}",
        super::keys_create_fixture_tests::root_item()
    );
    let mut setup = Setup {
        text,
        ..Setup::default()
    };
    setup.running.api_keys.push(ApiKeyConfig {
        name: "svc".into(),
        key_sha256: Some(spec(SVC)),
        backends: vec!["*".into()],
        rate_limit: 2,
        principal: principal.map(str::to_owned),
        ..Default::default()
    });
    setup.running.client_circuit_breaker = Some(crate::config::CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        reset_timeout: std::time::Duration::from_secs(60),
    });
    setup
}

/// Spends the first of `svc`'s two calls under its old value, opens its
/// breaker, rotates it, and gives back the live table after the rotation.
fn spend_then_rotate(fx: &Fixture) -> std::sync::Arc<crate::config_reload::Generation> {
    let before = fx.live.generation();
    let old = before
        .auth()
        .validate_token(SVC)
        .expect("premise: the old value works");
    assert!(
        before.auth().check_authenticated_client_rate_limit(&old),
        "premise: in the window"
    );
    before.auth().record_client_failure(&old);
    before.auth().record_client_failure(&old);
    let open = Some(crate::failsafe::CircuitState::Open);
    assert_eq!(
        before.auth().client_circuit_state(&old),
        open,
        "premise: the breaker opened"
    );
    rotated(fx, rotation(fx, "svc"));
    fx.live.generation()
}

/// Q1: a key with its own principal keeps its rate-limit window and its open
/// breaker across a rotation through the route: the new value has one call
/// left, then is limited, and the breaker stays open.
#[test]
fn q1_an_explicit_principal_keeps_its_window_and_breaker() {
    let fx = Fixture::new(limited(Some("0a1b2c3d4e5f")));
    let after = spend_then_rotate(&fx);
    let new = after
        .auth()
        .validate_token(KNOWN)
        .expect("the new value works");
    assert!(
        after.auth().check_authenticated_client_rate_limit(&new),
        "the window's last call was refused"
    );
    assert!(
        !after.auth().check_authenticated_client_rate_limit(&new),
        "the new value got a fresh window"
    );
    let open = Some(crate::failsafe::CircuitState::Open);
    assert_eq!(
        after.auth().client_circuit_state(&new),
        open,
        "the breaker closed across the rotation"
    );
}

/// Q2: a key with no principal of its own gets the live one written into its
/// entry, so its window carries over just the same.
#[test]
fn q2_a_derived_principal_is_written_so_the_window_carries_over() {
    let fx = Fixture::new(limited(None));
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(SVC.as_bytes()).into();
    let live = crate::gateway::auth::configured_key_principal(None, &digest);
    let after = spend_then_rotate(&fx);
    assert_eq!(
        entry(&fx, "svc").principal.as_deref(),
        Some(live.storage_form())
    );
    let new = after
        .auth()
        .validate_token(KNOWN)
        .expect("the new value works");
    assert!(
        after.auth().check_authenticated_client_rate_limit(&new),
        "the window's last call was refused"
    );
    assert!(
        !after.auth().check_authenticated_client_rate_limit(&new),
        "the new value got a fresh window"
    );
}

/// P2b, the second half: a writer answer of done whose reload was held for a
/// restart is the uncertain answer, with no value.
#[test]
fn p2b_a_reload_held_for_a_restart_is_uncertain() {
    let recovery = uncertain_recovery();
    // P2b's second half (erratum to frozen :127): the writer says done but the
    // reload held the change for a restart, which a rotation never asks for.
    // The same uncertain answer, and no value.
    let fx = Fixture::new(Setup::default());
    let mut call = rotation(&fx, "root");
    call.inject = Some(InjectWriter(Arc::new(|| {
        Ok(ReplaceOutcome {
            revision: Some(FileRevision::of(b"held")),
            kept_beside: None,
            reload: crate::config_reload::ReplaceReload::HeldForRestart {
                refusal: "held".into(),
                keys: vec!["root".into()],
            },
            secrets: Vec::new(),
            intent_id: None,
            reload_applied: false,
        })
    })));
    let held = fx.post(call);
    assert_eq!(
        held.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        held.body
    );
    assert_eq!(
        held.json(),
        json!({"error": "state_uncertain", "recovery": recovery})
    );
    assert!(!held.body.contains(KNOWN), "{}", held.body);
}

/// P2b (erratum r2 to frozen :127): a hand-added key that would wait, in a
/// file a start would refuse though it loads (two replicas under the modern
/// protocol). The first-key question finds that file faulty, not waiting, so
/// the route goes on and the writer refuses the candidate: its plain 409,
/// never the waiting-key answer. The premise is asserted before the request,
/// so a wrong reading of the loader fails here, not in the answer.
#[test]
fn p2b_a_file_a_start_would_refuse_is_the_writers_refusal() {
    for reason in ["routine", "leaked"] {
        let fx = Fixture::new(single_user_solo());
        let late = item("late", "rotate-row-late-value-0123456789", "");
        let edited = format!("{}{late}server:\n  replicas: 2\n", fx.text());
        crate::gateway::test_helpers::write_owner_only(fx.path(), &edited).expect("the hand edit");
        let path = fx.path();
        let Ok(super::config_file::Gateway::File { config, .. }) =
            super::config_file::load_gateway(Some(&path))
        else {
            panic!("premise: the hand-edited file does not load through the route's read");
        };
        let published = fx.live.generation();
        let overlay = crate::config::EnvOverlay::none();
        match crate::config_reload::waiting_first_key(
            fx.live.running(),
            &published,
            &config,
            &overlay,
        ) {
            crate::config_reload::Waiting::Faulty { cause, .. } => {
                assert_eq!(
                    format!("{cause:?}"),
                    "Start",
                    "premise: faulty for another cause"
                );
            }
            other => panic!("premise: the first-key question did not find it faulty: {other:?}"),
        }
        let names = crate::config_reload::waiting_names(&published, &config);
        assert_eq!(names, ["late"], "premise: the waiting names");
        let sent = untouched(&fx, because(rotation(&fx, "solo"), reason));
        let refused = (StatusCode::CONFLICT, json!({"error": "reload_refused"}));
        assert_eq!((sent.status, sent.json()), refused, "{reason}");
        assert_eq!(retry_after(&sent), None, "{reason}: {:?}", sent.headers);
        assert!(
            !sent.body.contains("waiting_keys"),
            "{reason}: {}",
            sent.body
        );
    }
}

/// R9: a key whose digest an environment reference gives rotates, and the
/// previous digest it gets is a literal one. So when the variable later
/// changes and the file reloads, the old value still works inside the grace.
/// The variable lives in an env file of the fixture's own, never in the
/// process environment.
#[test]
fn r9_an_env_referenced_key_keeps_a_literal_previous_digest() {
    const VAR: &str = "ZQ_ROTATE_R9_ROOT";
    let _clock = crate::clock::test_clock::at_secs(NOW);
    let fx = Fixture::new(Setup::default());
    let env_path = fx.dir.path().join("rotate.env");
    crate::gateway::test_helpers::write_owner_only(&env_path, format!("{VAR}={}\n", spec(ROOT)))
        .expect("the env file");
    let overlay = Arc::new(crate::config::EnvOverlay::from_paths(std::slice::from_ref(
        &env_path,
    )));
    let files = crate::config::ResolvedEnvFiles::new(vec![env_path.clone()], false);
    let env = Arc::new(crate::config::LiveEnv::new(overlay, files));
    let quoted = serde_json::to_string(&env_path.to_string_lossy().as_ref()).expect("a path");
    let body = fx.text().replace(&spec(ROOT), &format!("env:{VAR}"));
    crate::gateway::test_helpers::write_owner_only(
        fx.path(),
        format!("env_files:\n  - {quoted}\n{body}"),
    )
    .expect("the referencing file");
    let context = crate::test_reload::reloader(&fx.state, &fx.path()).with_env(env);
    fx.state.meta_mcp.set_reload_context(Arc::new(context));
    rotated(&fx, rotation(&fx, "root"));
    let previous = entry(&fx, "root").previous_key_sha256.unwrap_or_default();
    assert_eq!(
        previous,
        spec(ROOT),
        "the previous digest is not the literal old digest"
    );
    crate::gateway::test_helpers::write_owner_only(
        &env_path,
        format!("{VAR}={}\n", spec("rotate-row-r9-other-value")),
    )
    .expect("the env change");
    let reload = fx
        .state
        .meta_mcp
        .reload_context()
        .expect("a reload context");
    fx.rt
        .block_on(reload.reload_outcome())
        .expect("the reload applies");
    assert!(
        accepted_at(&fx, ROOT, NOW + 1),
        "the old value stopped working inside the grace"
    );
}
