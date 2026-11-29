// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! K5, the identity fields a reload changes on a kept key, observed in the
//! audit record the next call writes: `name` is the record's `who.account`,
//! and `principal` keys its `who.principal`.

use serde_json::Value;

use super::live_key_authz_tests::FIXTURE_SETTINGS;
use super::ui_tool_call_tests::{
    ADMIN, Fx, fixture, install_slow_gated, invoke, post_mcp, records, sent,
};

/// The admin key `fixture` starts with, as a reload writes it: `name` and
/// `principal` as given, the secret still `ADMIN`.
fn admin_key_yaml(name: &str, principal: Option<&str>) -> String {
    let digest = crate::config::api_key_digest_spec(ADMIN.as_bytes());
    let mut text = format!(
        "{FIXTURE_SETTINGS}auth:\n  enabled: true\n  api_keys:\n    - name: {name}\n      key_sha256: \"{digest}\"\n      backends: [\"*\"]\n      admin: true\n"
    );
    if let Some(principal) = principal {
        use std::fmt::Write as _;
        let _ = writeln!(text, "      principal: \"{principal}\"");
    }
    text
}

/// Reload `text` into `fx`'s gateway.
async fn reload(fx: &Fx, dir: &std::path::Path, text: String) {
    let path = dir.join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write");
    crate::test_reload::reloader(&fx.state, &path)
        .reload_outcome()
        .await
        .expect("the key edit applies");
}

/// [`reaching_whos`] with the admin key.
async fn call_whos(fx: &Fx) -> Vec<Value> {
    reaching_whos(fx, ADMIN).await
}

/// One `gateway_invoke` call with `key` as the bearer; the `who` of every
/// record it wrote.
async fn call_whos_as(fx: &Fx, key: &str) -> Vec<Value> {
    let before = records(fx).len();
    let _ = post_mcp(fx, key, invoke("read"), None).await;
    let whos: Vec<Value> = records(fx)
        .into_iter()
        .skip(before)
        .filter_map(|record| record.get("who").cloned())
        .collect();
    assert!(
        !whos.is_empty(),
        "premise: the call wrote a record with a who"
    );
    whos
}

/// K5 `name` (MIK-9255.IDENT.4): a kept key renamed by reload is recorded
/// under its new name on the next call.
#[tokio::test]
async fn k5_a_key_renamed_by_reload_is_recorded_under_its_new_name() {
    let fx = fixture().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    for who in call_whos(&fx).await {
        assert_eq!(
            who["account"], ADMIN,
            "premise: recorded under its first name: {who}"
        );
    }

    reload(&fx, dir.path(), admin_key_yaml("k5-renamed-admin", None)).await;

    for who in call_whos(&fx).await {
        assert_eq!(
            who["account"], "k5-renamed-admin",
            "the next call is recorded under the old name: {who}"
        );
    }
}

/// K5 `principal` (MIK-9255.IDENT.5): a principal written by reload on a kept
/// key keys the next call's record (the digest-derived one did before).
#[tokio::test]
async fn k5_a_principal_written_by_reload_keys_the_next_record() {
    let fx = fixture().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let principal_of = |whos: &[Value]| -> Value {
        let first = whos[0]["principal"].clone();
        assert!(
            whos.iter().all(|who| who["principal"] == first),
            "premise: one call, one principal: {whos:?}"
        );
        assert!(
            first.as_str().is_some_and(|p| !p.is_empty()),
            "premise: a keyed principal: {first}"
        );
        first
    };
    let before = principal_of(&call_whos(&fx).await);

    reload(&fx, dir.path(), admin_key_yaml(ADMIN, Some("0123456789ab"))).await;
    let after = principal_of(&call_whos(&fx).await);
    assert_ne!(
        after, before,
        "the next call's record kept the principal from before the reload"
    );

    // A second, distinct principal keys a record of its own: the value
    // follows the field, not merely "some value other than before".
    reload(&fx, dir.path(), admin_key_yaml(ADMIN, Some("abcdef012345"))).await;
    let second = principal_of(&call_whos(&fx).await);
    assert!(
        second != after && second != before,
        "a second principal did not key a record of its own: {second}"
    );

    // The same principal written again keys the same record: the change
    // above is the field, not the reload itself.
    reload(&fx, dir.path(), admin_key_yaml(ADMIN, Some("abcdef012345"))).await;
    assert_eq!(
        principal_of(&call_whos(&fx).await),
        second,
        "an unchanged principal recorded differently"
    );
}

/// The secret the admin key has after the hand rotation in the rows below.
const ROTATED: &str = "k-admin-rotated";

/// gateway.yaml with the fixture's admin key rotated by hand and named
/// `name`: its secret is now `ROTATED`, and the old one, `ADMIN`, is still
/// accepted in a grace that has not ended.
fn rotated_yaml(name: &str) -> String {
    let spec = |secret: &str| crate::config::api_key_digest_spec(secret.as_bytes());
    format!(
        "{FIXTURE_SETTINGS}auth:\n  enabled: true\n  api_keys:\n    - name: {name}\n      key_sha256: \"{}\"\n      \
         previous_key_sha256: \"{}\"\n      previous_expires_at: \"2099-01-01T00:00:00Z\"\n      \
         backends: [\"*\"]\n      admin: true\n",
        spec(ROTATED),
        spec(ADMIN)
    )
}

/// [`call_whos_as`] for a call that must reach the backend: a refused call
/// writes records too, so a row judging them proves nothing about a call.
async fn reaching_whos(fx: &Fx, key: &str) -> Vec<Value> {
    let before = sent(fx);
    let whos = call_whos_as(fx, key).await;
    assert_eq!(
        sent(fx),
        before + 1,
        "premise: the call reached the backend"
    );
    whos
}

/// W3 (ROTATE.2): inside a rotation's grace, a call made with the old secret
/// is recorded as such, and a call with the new one is not: the flag is in
/// every record the old-secret call wrote and in none the other wrote.
#[tokio::test]
async fn w3_a_call_with_the_old_secret_in_the_grace_is_flagged() {
    let fx = fixture().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    reload(&fx, dir.path(), rotated_yaml(ADMIN)).await;
    for who in reaching_whos(&fx, ADMIN).await {
        assert_eq!(
            who["previous_secret"], true,
            "the old secret's call is not flagged: {who}"
        );
    }
    for who in reaching_whos(&fx, ROTATED).await {
        assert!(
            who.get("previous_secret").is_none(),
            "the new secret's call is flagged: {who}"
        );
    }
}

/// L1 (ROTATE.4): a call with the old secret inside the grace logs one DEBUG
/// line, the fixed sentence naming the key, and nothing that identifies or
/// spells either secret. The key is named apart from its old secret here, so
/// "names the key" and "spells the secret" can be told apart. A guard row:
/// it passes on landed code; its red is the mutant M9 (the line also logs
/// the digest tag).
#[test]
fn l1_the_old_secret_line_names_only_the_key() {
    let logged = crate::test_log_capture::records(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let fx = fixture().await;
            let dir = crate::test_dir_keep::kept_tempdir();
            reload(&fx, dir.path(), rotated_yaml("l1-ops")).await;
            let _ = reaching_whos(&fx, ADMIN).await;
        });
    });
    let sentence = "API key authenticated with its previous secret";
    let lines: Vec<&Value> = logged
        .iter()
        .filter(|line| line["fields"]["message"] == sentence)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["level"], "DEBUG", "{}", lines[0]);
    assert_eq!(lines[0]["fields"]["key"], "l1-ops", "{}", lines[0]);
    let text = lines[0].to_string();
    for secret in [ADMIN, ROTATED] {
        let digest = crate::config::api_key_digest_spec(secret.as_bytes());
        let hex = digest.trim_start_matches("sha256:");
        for spelling in [
            secret,
            hex,
            &hex[..12],
            &crate::gateway::auth::secret_tag(secret),
        ] {
            assert!(
                !text.contains(spelling),
                "the line spells {spelling}: {text}"
            );
        }
    }
}

/// W3b (ROTATE.2): the flag records the call's own match, not what the key
/// table says when the record is finally written. A call made with the old
/// secret inside the grace is parked at the backend, so no record of it
/// exists yet; a leaked rotation then drops that secret from the table; the
/// call is let go, and the record it writes still says it came with the old
/// secret.
#[tokio::test]
async fn w3b_the_flag_is_the_calls_own_match() {
    use std::ops::ControlFlow;
    let fx = fixture().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    reload(&fx, dir.path(), rotated_yaml(ADMIN)).await;
    let gate = install_slow_gated(&fx).await;
    let first_record = records(&fx).len();
    let calls_before = sent(&fx);
    let dropped = format!(
        "{FIXTURE_SETTINGS}auth:\n  enabled: true\n  api_keys:\n    - name: {ADMIN}\n      key_sha256: \"{}\"\n      \
         backends: [\"*\"]\n      admin: true\n",
        crate::config::api_key_digest_spec(ROTATED.as_bytes())
    );
    let leak_then_release = async {
        let parked = crate::test_wait::wait_until(crate::test_wait::HANG_BOUND, || async {
            if sent(&fx) > calls_before {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue("the parked call has not reached the backend".to_owned())
            }
        })
        .await;
        parked.expect("premise: the call reached the backend");
        reload(&fx, dir.path(), dropped).await;
        gate.notify_one();
    };
    let _ = tokio::join!(
        post_mcp(&fx, ADMIN, invoke("slow"), None),
        leak_then_release
    );
    let whos: Vec<Value> = records(&fx)
        .into_iter()
        .skip(first_record)
        .filter_map(|record| record.get("who").cloned())
        .collect();
    assert!(
        !whos.is_empty(),
        "premise: the parked call wrote a record with a who"
    );
    for who in whos {
        assert_eq!(
            who["previous_secret"], true,
            "the parked call lost its own match: {who}"
        );
    }
}
