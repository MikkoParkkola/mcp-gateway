// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! More `auth status` rows, kept apart for the file-size ceiling: the gateway line against the request the gateway
//! got, a redirect, and the token winning over an installed saved login.

use super::*;

/// Review finding 1: the key, every byte of it percent-encoded into the gateway's path, still counts as printed
/// once decoded: text and `--json` are withheld and the accepted exit (0) holds.
#[tokio::test]
async fn a_percent_encoded_key_in_the_gateway_is_withheld() {
    use std::fmt::Write as _;
    const SECRET: &str = "pct-key-10642";
    let mut path = String::from("/");
    for byte in SECRET.bytes() {
        let _ = write!(path, "%{byte:02X}");
    }
    let stand_in = gateway(json(200, SIGNED_IN)).await;
    let target = format!("{}{path}", stand_in.base);
    for json_flag in [false, true] {
        let mut flags = vec!["--gateway", target.as_str()];
        if json_flag {
            flags.push("--json");
        }
        let out = status(&flags, Ok(SECRET.to_owned())).await;
        check_eq!(
            (out.exit(), out.stdout().is_empty(), out.stderr()),
            (CliExit::Ok, true, WITHHELD),
            "json={json_flag}"
        );
    }
    finish();
}

/// The prefix of the path a stand-in received for the status route, or a marker when it got something else.
fn probed_prefix(stand_in: &Gateway) -> String {
    let path = stand_in
        .requests()
        .first()
        .map(|seen| seen.path.clone())
        .unwrap_or_default();
    match path.strip_suffix("/ui/api/status") {
        Some(prefix) => prefix.to_owned(),
        None => format!("<not the status route: {path}>"),
    }
}

/// Review delta 1: whatever `--gateway` spells (slashes doubled or trailing, `.`, `..`, an encoded dot), the gateway
/// line shows the prefix of the request that went out.
#[tokio::test]
async fn the_gateway_line_is_the_prefix_probed() {
    let spellings = [
        "/gw/", "/gw//", "/a/./b", "/a/b/..", "/a/b/../", "/a/%2e/b", "/a//b/..",
    ];
    for spelling in spellings {
        let stand_in = gateway(json(200, SIGNED_IN)).await;
        let text = printed(&probe(&format!("{}{spelling}", stand_in.base)).await);
        let line = format!("gateway: {}{}\n", stand_in.base, probed_prefix(&stand_in));
        check!(
            text.contains(&line),
            "{spelling}: want {line:?} in {text:?}"
        );
    }
    finish();
}

/// A 307 pointing at a live gateway is the answer itself (unchecked, 6); the place it points to is never asked.
#[tokio::test]
async fn a_redirect_is_an_answer_not_a_hop() {
    let destination = gateway(json(200, SIGNED_IN)).await;
    let location = format!("{}/ui/api/status", destination.base);
    let redirecting = gateway(Reply::Http {
        status: 307,
        headers: vec![("location", location)],
        body: Vec::new(),
    })
    .await;
    let out = probe(&redirecting.base).await;
    judged(
        &out,
        CliExit::Gateway,
        "unchecked",
        "the gateway answered HTTP 307",
        "a 307",
    );
    check_eq!(destination.requests().len(), 0, "the 307 was followed");
    finish();
}

/// A saved login exists for this very gateway, yet a set `MCP_GATEWAY_TOKEN` is the only bearer that arrives, and a
/// blank one stops before sending anything.
#[tokio::test]
async fn the_token_overrides_a_saved_login() {
    use super::super::super::cli_exit::saved_login::Installed;
    use super::super::super::cli_exit::saved_login::fixture::{
        echoing, files_profile, private_dir,
    };
    let (base, bearers, _server) = echoing(200).await;
    let profile_root = private_dir();
    files_profile(profile_root.path(), &base, b"saved-profile-key-10642");
    let _installed = Installed::new(profile_root.path().to_path_buf(), Arc::new(NoKeys));
    let flags = ["--gateway", base.as_str()];
    let _ = status(&flags, ok_token()).await;
    let refused = status(&flags, Err(TokenError::Blank)).await;
    check_eq!(
        refused.exit(),
        CliExit::Usage,
        "a blank token: {}",
        refused.stderr()
    );
    let sent = bearers.lock().expect("lock").clone();
    check_eq!(sent, vec![TOKEN.to_string()], "the bearers the gateway saw");
    finish();
}

/// A gateway that refuses the key: when it was the saved login's, stderr names `login` with the wording `api` and
/// `dashboard-link` use; when it was the set token's, stderr stays empty (the credential line names the variable).
/// The verdict document and the exit are the same either way.
#[tokio::test]
async fn a_rejected_saved_key_names_login() {
    use super::super::super::cli_exit::saved_login::Installed;
    use super::super::super::cli_exit::saved_login::fixture::{
        echoing, files_profile, private_dir,
    };
    use super::super::super::cli_exit::{CredentialSource, token_remedy};
    let (base, _bearers, _server) = echoing(401).await;
    let profile_root = private_dir();
    files_profile(profile_root.path(), &base, b"saved-profile-key-10642");
    let _installed = Installed::new(profile_root.path().to_path_buf(), Arc::new(NoKeys));
    let flags = ["--gateway", base.as_str()];
    let saved = status(&flags, Err(TokenError::Missing)).await;
    check_eq!(
        saved.exit(),
        CliExit::AuthRefused,
        "saved: {}",
        saved.stderr()
    );
    check!(
        printed(&saved).ends_with("verdict: rejected (the gateway refused this key)\n"),
        "saved: {:?}",
        printed(&saved)
    );
    check_eq!(
        saved.stderr(),
        format!("{}\n", token_remedy(&base, CredentialSource::Saved)),
        "a rejected saved key names login"
    );
    let set = status(&flags, ok_token()).await;
    check_eq!(set.exit(), CliExit::AuthRefused, "token: {}", set.stderr());
    check_eq!(set.stderr(), "", "a rejected token names no login");
    finish();
}

/// A 403 is a permission answer, not a revoked key: no login remedy, as `api` words it.
#[tokio::test]
async fn a_forbidden_saved_key_names_no_login() {
    use super::super::super::cli_exit::saved_login::Installed;
    use super::super::super::cli_exit::saved_login::fixture::{
        echoing, files_profile, private_dir,
    };
    let (base, _bearers, _server) = echoing(403).await;
    let profile_root = private_dir();
    files_profile(profile_root.path(), &base, b"saved-profile-key-10642");
    let _installed = Installed::new(profile_root.path().to_path_buf(), Arc::new(NoKeys));
    let denied = status(&["--gateway", base.as_str()], Err(TokenError::Missing)).await;
    check_eq!(
        denied.exit(),
        CliExit::AuthRefused,
        "403: {}",
        denied.stderr()
    );
    check_eq!(denied.stderr(), "", "a 403 names no login");
    finish();
}
