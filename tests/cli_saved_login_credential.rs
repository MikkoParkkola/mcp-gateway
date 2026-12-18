// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Credential rows: the saved login's gateway gets the saved key and never
//! `MCP_GATEWAY_TOKEN`; a blank token still refuses; a redirect and a lost
//! answer neither leak the key nor resend; a body that echoes the key is
//! masked. Through the built binary against mock gateways; Linux only. Rows
//! marked (G) pass on today's code.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[path = "common/saved_login_dest.rs"]
mod dest;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use dest::{Gw, Home, KEY, Reply, SIGNED_IN, bearer};

/// Answer the login probe signed-in, and everything else with `other`.
fn probe_then(other: impl Fn(&dest::Seen) -> Reply + Send + Sync + 'static) -> Gw {
    Gw::start(move |r| {
        if r.path.starts_with("/ui/api/registry") || r.path.starts_with("/ui/api/reload") {
            other(r)
        } else {
            Reply::Json(SIGNED_IN.to_owned())
        }
    })
}

/// Row 6: with `MCP_GATEWAY_TOKEN` set and no destination named, the saved
/// gateway gets the saved key; the environment token reaches no one.
#[test]
fn the_environment_token_is_never_sent_to_the_saved_gateway() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    home.run(
        &["registry", "search", "x"],
        &[("MCP_GATEWAY_TOKEN", "env-token-4")],
    );
    let seen = saved.requests();
    assert_eq!(seen.len(), 1, "the saved gateway was asked once");
    assert_eq!(
        seen[0].auth,
        bearer(),
        "the saved key, not the environment token"
    );
    assert!(listener.requests().is_empty(), "the listener was asked");
}

/// Row 17 (G): a blank or non-Unicode `MCP_GATEWAY_TOKEN` still refuses, on
/// the implicit path and with a named gateway, and sends nothing.
#[test]
fn a_blank_token_still_refuses_both_ways() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for blank in ["", "   "] {
        let implicit = home.run(&["registry", "search"], &[("MCP_GATEWAY_TOKEN", blank)]);
        let named = home.run(
            &["registry", "search", "--gateway", &saved.base],
            &[("MCP_GATEWAY_TOKEN", blank)],
        );
        for (how, out) in [("implicit", implicit), ("named", named)] {
            assert_eq!(
                out.code,
                Some(2),
                "{how} {blank:?}: refused: {}",
                out.stderr
            );
        }
    }
    for args in [
        vec!["registry", "search"],
        vec!["registry", "search", "--gateway", &saved.base],
    ] {
        let raw = home.run_raw_env(&args, "MCP_GATEWAY_TOKEN", b"k\xff");
        assert_ne!(raw.code, Some(0), "{args:?}: non-Unicode token refused");
        assert!(
            raw.stderr.contains("not valid Unicode"),
            "{args:?}: the token diagnostic: {}",
            raw.stderr
        );
    }
    assert!(
        saved.requests().is_empty() && listener.requests().is_empty(),
        "a request was sent"
    );
}

/// Row 18: a saved gateway that redirects, to another origin or to another
/// path of its own, is asked once and the redirect is not followed.
#[test]
fn a_redirect_from_the_saved_gateway_is_not_followed() {
    let target = Gw::ok();
    for to in [
        format!("{}/ui/api/registry/search", target.base),
        "/ui/api/registry/elsewhere".to_owned(),
    ] {
        let shown = to.clone();
        let saved = probe_then(move |_| Reply::Redirect(to.clone()));
        let listener = Gw::ok();
        let home = Home::new(&listener);
        home.login(&saved);
        let out = home.run(&["registry", "search", "x"], &[]);
        assert_eq!(
            saved.requests().len(),
            1,
            "{shown}: the saved gateway received the request, once: {}",
            out.stderr
        );
        assert!(
            target.requests().is_empty(),
            "{shown}: the redirect target was asked"
        );
        assert!(listener.requests().is_empty(), "the listener was asked");
    }
}

/// A change whose answer is lost after the gateway received it: one request,
/// exit 8, and the outcome is called unknown, never a plain failure.
#[test]
fn a_change_whose_answer_is_lost_is_reported_unknown() {
    let saved = probe_then(|_| Reply::Drop);
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.login(&saved);
    let out = home.run(&["config", "reload", "--yes"], &[]);
    assert_eq!(
        saved.requests().len(),
        1,
        "exactly one request: {}",
        out.stderr
    );
    assert_eq!(
        out.code,
        Some(8),
        "the uncertain-outcome exit: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("may have applied"),
        "unknown outcome: {}",
        out.stderr
    );
    assert!(listener.requests().is_empty(), "the listener was asked");
}

/// Echo row: a gateway that echoes the saved key. A value is masked, an error
/// body is masked, and a key that masks onto another key of the object is
/// renamed with both entries kept; stdout and stderr never hold the key.
#[test]
fn a_body_that_echoes_the_saved_key_is_masked() {
    // The redactor masks an echoed key as `[redacted]`; a key that masks onto
    // another key of the object is renamed, never merged or dropped.
    let bodies = [
        (
            200,
            format!(r#"{{"entries":[],"total":0,"query":"{KEY}"}}"#),
        ),
        (200, format!(r#"{{"{KEY}":1,"[redacted]":2}}"#)),
        (400, format!(r#"{{"error":"bad key {KEY}"}}"#)),
    ];
    for (status, body) in bodies {
        let want = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.as_object().map(serde_json::Map::len));
        let saved = probe_then(move |_| Reply::Status(status, body.clone()));
        let listener = Gw::ok();
        let home = Home::new(&listener);
        home.login(&saved);
        let out = home.run(&["registry", "search", "x", "--json"], &[]);
        assert_eq!(
            saved.requests().len(),
            1,
            "{status}: the saved gateway was asked"
        );
        let all = format!("{}{}", out.stdout, out.stderr);
        assert!(all.contains("[redacted]"), "{status}: masked: {all}");
        if status == 200 {
            assert_eq!(out.code, Some(0), "{status}: printed: {all}");
            let shown: serde_json::Value = serde_json::from_str(&out.stdout)
                .unwrap_or_else(|e| panic!("{status}: stdout is not JSON ({e}): {}", out.stdout));
            let object = shown.as_object().expect("an object");
            assert_eq!(
                Some(object.len()),
                want,
                "{status}: no entry is dropped or merged: {shown}"
            );
        } else {
            assert_eq!(out.code, Some(4), "{status}: the gateway's refusal: {all}");
            assert!(all.contains("bad key"), "{status}: its message: {all}");
        }
        assert!(
            !out.stdout.contains(KEY),
            "{status}: key on stdout: {}",
            out.stdout
        );
        assert!(
            !out.stderr.contains(KEY),
            "{status}: key on stderr: {}",
            out.stderr
        );
    }
}

/// A body without the key prints unchanged: the same bytes by the saved
/// login and by the explicit `--gateway` of the same origin.
#[test]
fn a_body_without_the_key_is_printed_unchanged() {
    let saved = probe_then(|_| Reply::Json(r#"{"entries":[],"total":0,"query":"x"}"#.to_owned()));
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.login(&saved);
    let implicit = home.run(&["registry", "search", "x"], &[]);
    let named = home.run(&["registry", "search", "x", "--gateway", &saved.base], &[]);
    assert_eq!(
        named.code,
        Some(0),
        "the explicit form works: {}",
        named.stderr
    );
    assert!(
        !named.stdout_raw.is_empty(),
        "the answer is printed: {}",
        named.stderr
    );
    assert_eq!(
        implicit.stdout_raw, named.stdout_raw,
        "stdout is the gateway's answer, byte for byte"
    );
    assert_eq!(implicit.code, named.code);
}
