// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Destination rows: a typed remote command given neither `--gateway` nor
//! `MCP_GATEWAY_URL` goes to the saved login's gateway, never to the config
//! listener, and a named gateway never receives a login saved for another
//! origin. Through the built binary against mock gateways; Linux only, where
//! the saved login lives in owner-only files in the throwaway home.
//!
//! Rows marked (G) pass on today's code and guard behaviour the change must
//! keep; the rest fail today at the assertion named in their message.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[path = "common/saved_login_dest.rs"]
mod dest;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use dest::{Gw, Home, Reply, bearer};

/// The five typed reads, each with a file it may need.
fn reads(home: &Home) -> Vec<Vec<String>> {
    let yaml = home.write("w.yaml", "name: w\n");
    let words = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    vec![
        words(&["registry", "search", "x"]),
        words(&["config", "show"]),
        words(&["cap", "remote", "list"]),
        words(&["cap", "remote", "show", "w"]),
        {
            let mut v = words(&["cap", "remote", "validate", "w", "--file"]);
            v.push(yaml);
            v
        },
    ]
}

/// Row 1: a read follows the saved login, with no prompt and no terminal.
#[test]
fn a_read_goes_to_the_saved_logins_gateway() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for argv in reads(&home) {
        saved.clear();
        let args: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = home.run(&args, &[]);
        let seen = saved.requests();
        assert_eq!(
            seen.len(),
            1,
            "{argv:?}: one request to the saved gateway; {}",
            out.stderr
        );
        assert_eq!(seen[0].auth, bearer(), "{argv:?}: the saved key");
        assert!(
            listener.requests().is_empty(),
            "{argv:?}: the config listener was asked"
        );
    }
}

/// Row 2 (G): with no saved login the config listener is the destination, and
/// the environment token goes to it.
#[test]
fn without_a_saved_login_the_listener_is_asked() {
    let listener = Gw::ok();
    let home = Home::new(&listener);
    home.run(
        &["registry", "search", "x"],
        &[("MCP_GATEWAY_TOKEN", "env-token-1")],
    );
    let seen = listener.requests();
    assert_eq!(seen.len(), 1, "one request to the listener");
    assert_eq!(seen[0].auth, "Bearer env-token-1");
}

/// Row 7 (G): a named gateway that differs from the saved origin by host,
/// scheme or port gets no saved key, and the saved gateway is not asked.
#[test]
fn a_named_gateway_never_gets_a_login_saved_for_another_origin() {
    let (saved, listener, other) = (Gw::ok(), Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let port = saved.port().to_owned();
    let same_port_other_host = format!("http://localhost:{port}");
    let same_port_other_scheme = format!("https://127.0.0.1:{port}");
    for target in [
        other.base.clone(),
        same_port_other_host,
        same_port_other_scheme,
    ] {
        let by_flag = home.run(&["registry", "search", "--gateway", &target], &[]);
        let by_env = home.run(&["registry", "search"], &[("MCP_GATEWAY_URL", &target)]);
        for (how, out) in [("flag", by_flag), ("env", by_env)] {
            assert_ne!(out.code, Some(0), "{how} {target}: refused");
            assert!(
                !out.stderr.contains(dest::KEY),
                "{how} {target}: key printed"
            );
        }
        for gw in [&saved, &listener, &other] {
            assert!(gw.requests().is_empty(), "{target}: a request was sent");
        }
    }
}

/// Precedence (G): flag, environment and saved login name three gateways; only
/// the flag's gateway sees a request, and it gets the environment token.
#[test]
fn the_flag_beats_the_environment_and_the_saved_login() {
    let (saved, listener, from_env, from_flag) = (Gw::ok(), Gw::ok(), Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    home.run(
        &["registry", "search", "--gateway", &from_flag.base],
        &[
            ("MCP_GATEWAY_URL", &from_env.base),
            ("MCP_GATEWAY_TOKEN", "env-token-2"),
        ],
    );
    let seen = from_flag.requests();
    assert_eq!(seen.len(), 1, "the flag's gateway");
    assert_eq!(seen[0].auth, "Bearer env-token-2");
    for gw in [&saved, &listener, &from_env] {
        assert!(gw.requests().is_empty(), "another gateway was asked");
    }
}

/// Row 8: a saved profile that is present but unreadable sends nothing, to
/// the config listener included.
#[test]
fn an_unreadable_profile_sends_nothing() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    home.corrupt_profile();
    let out = home.run(&["registry", "search", "x"], &[]);
    assert_ne!(out.code, Some(0), "refused: {}", out.stderr);
    assert!(
        saved.requests().is_empty() && listener.requests().is_empty(),
        "a request was sent"
    );
}

/// Row 9: a saved gateway that rejects the key, or does not answer, ends in
/// its own error; nothing goes to the config listener.
#[test]
fn a_saved_gateway_that_fails_is_not_replaced_by_the_listener() {
    for reply in [
        (|| Reply::Json(r#"{"error":"unauthorized"}"#.to_owned())) as fn() -> Reply,
        || Reply::Drop,
    ] {
        let saved = Gw::start(move |r| {
            if r.path.starts_with("/ui/api/registry") {
                reply()
            } else {
                Reply::Json(dest::SIGNED_IN.to_owned())
            }
        });
        let listener = Gw::ok();
        let home = Home::new(&listener);
        home.login(&saved);
        let out = home.run(&["registry", "search", "x"], &[]);
        assert_eq!(
            saved.requests().len(),
            1,
            "the saved gateway was asked once: {}",
            out.stderr
        );
        assert_ne!(out.code, Some(0), "the failure is reported");
        assert!(listener.requests().is_empty(), "the listener was asked");
    }
}

/// Row 16 (G): an empty, invalid or non-UTF-8 destination sends nothing, and
/// the saved gateway is not used instead.
#[test]
fn an_unusable_destination_sends_nothing() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for value in ["", "not a url", "ftp://127.0.0.1:9"] {
        let by_env = home.run(&["registry", "search"], &[("MCP_GATEWAY_URL", value)]);
        let by_flag = home.run(&["registry", "search", "--gateway", value], &[]);
        for (how, out) in [("env", by_env), ("flag", by_flag)] {
            assert_ne!(out.code, Some(0), "{how} {value:?}: refused");
        }
    }
    let raw = home.run_raw_env(
        &["registry", "search"],
        "MCP_GATEWAY_URL",
        b"http://\xff\xfe",
    );
    assert_ne!(raw.code, Some(0), "non-UTF-8 environment value refused");
    assert!(
        saved.requests().is_empty() && listener.requests().is_empty(),
        "a request was sent"
    );
}
