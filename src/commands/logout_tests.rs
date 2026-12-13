// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `logout` rows: no request, the named sentences, no key in the output, and
//! no flags.

use super::{
    KEY_STILL_ON_GATEWAY, NO_STORED_PROFILE, ONLY_STORED_PROFILE, env_token_selected, logout_lines,
};
use crate::cli::{Cli, Command};
use crate::commands::cli_exit::saved_login::fixture::{files_profile, private_dir};

const CANARY: &[u8] = b"canary-key-7f3a91c2d4e8b605";

/// C1: logout sends nothing. The profile's origin is a local listener; a
/// connection made before logout returns waits in its queue, so a request
/// sent by any path is counted without a timing wait.
#[test]
fn logout_sends_no_request() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let root = private_dir();
    files_profile(root.path(), &origin, CANARY);
    let lines = logout_lines(root.path(), None, false);
    assert!(lines.is_ok(), "C1: the logout itself");
    let kind = listener.accept().err().map(|e| e.kind());
    assert_eq!(kind, Some(std::io::ErrorKind::WouldBlock), "C1: a request");
}

/// C2: the gateway sentence once after a removal; the no-profile sentence
/// alone when there was none.
#[test]
fn logout_names_what_it_did() {
    let root = private_dir();
    files_profile(root.path(), "https://gateway.test", CANARY);
    let lines = logout_lines(root.path(), None, false)
        .ok()
        .unwrap_or_default();
    let said = |line: &str| lines.iter().filter(|l| **l == line).count();
    assert_eq!(said(KEY_STILL_ON_GATEWAY), 1, "C2: {lines:?}");
    assert_eq!(said(NO_STORED_PROFILE), 0, "C2: {lines:?}");
    let again = logout_lines(root.path(), None, false)
        .ok()
        .unwrap_or_default();
    assert_eq!(again, vec![NO_STORED_PROFILE], "C2: no profile");
}

/// C3: with the environment token selected, it also says only the stored
/// profile was touched.
#[test]
fn logout_notes_an_environment_token() {
    for (env, noted) in [(true, 1), (false, 0)] {
        let root = private_dir();
        files_profile(root.path(), "https://gateway.test", CANARY);
        let lines = logout_lines(root.path(), None, env)
            .ok()
            .unwrap_or_default();
        let count = lines.iter().filter(|l| **l == ONLY_STORED_PROFILE).count();
        assert_eq!(count, noted, "C3 env {env}: {lines:?}");
        assert!(lines.contains(&KEY_STILL_ON_GATEWAY), "C3 env {env}");
    }
}

/// C3b: a set, non-blank token is selected; unset or blank is not.
#[test]
fn only_a_non_blank_token_counts_as_selected() {
    assert!(env_token_selected(Some("k")), "C3b: set");
    assert!(!env_token_selected(Some("")), "C3b: empty");
    assert!(!env_token_selected(Some("  \t")), "C3b: blank");
    assert!(!env_token_selected(None), "C3b: unset");
}

/// C4: the stored key is in no printed line.
#[test]
fn logout_prints_no_key() {
    let root = private_dir();
    files_profile(root.path(), "https://gateway.test", CANARY);
    let lines = logout_lines(root.path(), None, true)
        .ok()
        .unwrap_or_default();
    let canary = std::str::from_utf8(CANARY).unwrap();
    assert!(!lines.is_empty(), "C4: nothing printed");
    assert!(lines.iter().all(|l| !l.contains(canary)), "C4: {lines:?}");
}

/// C5: `logout` takes no arguments.
#[test]
fn logout_has_no_flags() {
    use clap::Parser as _;
    let parsed = Cli::try_parse_from(["mcp-gateway", "logout"]);
    assert!(matches!(
        parsed.map(|c| c.command),
        Ok(Some(Command::Logout))
    ));
    let flagged = Cli::try_parse_from(["mcp-gateway", "logout", "--profile", "x"]);
    let kind = flagged.err().map(|e| e.kind());
    assert_eq!(kind, Some(clap::error::ErrorKind::UnknownArgument), "C5");
}

/// C6: neither logout file names an HTTP client or a gateway call.
#[test]
fn logout_code_names_no_http_client() {
    let files = [
        ("commands", include_str!("logout.rs")),
        ("credential", include_str!("../cli/credential/logout.rs")),
    ];
    for (which, text) in files {
        for banned in ["reqwest", "hyper", "TcpStream", "admin_call", "transport("] {
            assert!(!text.contains(banned), "C6: {which} names {banned}");
        }
    }
}
