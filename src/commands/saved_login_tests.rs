// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The saved login: sent only to the origin it was saved for, never over a set
//! or blank `MCP_GATEWAY_TOKEN`, refused when it cannot be read, and never
//! printed.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use mcp_gateway::cli::api::{ApiArgs, ApiMethod};
use mcp_gateway::cli::dashboard_link::DashboardLinkTls;

use super::super::api::{ApiRequest, run_api_with};
use super::super::dashboard_link::{LinkTls, TOKEN_ENV, admin_call_url};
use super::CliOutcome;
use super::saved_login::fixture::{
    MARKER, echoing, echoing_paths, files_profile, no_config, private_dir,
};
use super::saved_login::{Installed, PROFILE};
use crate::cli::credential::{Profile, write_profile};
use crate::config::keychain::{KeychainError, KeychainRead};
use crate::secret_store::StoreKind;
use crate::wiped_bytes::WipedBytes;

/// Two loopback origins: nothing listens on either, so a send fails fast.
const A: &str = "http://127.0.0.1:1";
const B: &str = "http://127.0.0.1:2";
const SAVED: &str = "saved-profile-secret-7f3a";
const ENV: &str = "env-token-91c2";
const NO_CREDENTIAL: &str =
    "error: No gateway credential is available.\nSet MCP_GATEWAY_TOKEN to a valid token for";

/// A keychain holding one answer for every entry, counting its reads.
struct Keys {
    answer: Result<Vec<u8>, KeychainError>,
    reads: AtomicUsize,
}

impl KeychainRead for Keys {
    fn read(&self, _name: &str) -> Result<WipedBytes, KeychainError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.answer.clone().map(WipedBytes::new)
    }
}

fn keys(answer: Result<Vec<u8>, KeychainError>) -> Arc<Keys> {
    Arc::new(Keys {
        answer,
        reads: AtomicUsize::new(0),
    })
}

/// Saves profile `default` for `origin` with its key in the keychain.
fn keychain_profile(root: &Path, origin: &str) {
    let profile = Profile {
        origin: origin.to_owned(),
        entry: "row.default.entry".to_owned(),
        backend: StoreKind::Keychain,
    };
    write_profile(root, PROFILE, &profile).expect("profile");
}

fn args() -> ApiArgs {
    ApiArgs {
        method: ApiMethod::Get,
        path: "/ui/api/status".to_owned(),
        data: None,
        if_match: None,
        limit: None,
        json: false,
        gateway: mcp_gateway::cli::dashboard_link::GatewayArg::default(),
        tls: DashboardLinkTls::default(),
    }
}

/// `api GET /ui/api/status` at `base` with `env` as `MCP_GATEWAY_TOKEN`: the
/// outcome, and the bearer of each request the command sent.
async fn api(base: &str, env: Option<&str>) -> (CliOutcome, Vec<String>) {
    let sent = std::sync::Mutex::new(Vec::new());
    let out = run_api_with(
        &args(),
        base,
        &LinkTls::default(),
        |name| {
            (name == TOKEN_ENV)
                .then(|| env.map(str::to_owned))
                .flatten()
        },
        || panic!("no stdin"),
        |request: ApiRequest| {
            sent.lock().unwrap().push(request.token.clone());
            // The future owns the request: the call borrows from it.
            async move {
                admin_call_url(
                    request.method,
                    request.url,
                    &request.token,
                    &request.tls,
                    None,
                    None,
                )
                .await
            }
        },
    )
    .await;
    (out, sent.into_inner().unwrap())
}

fn code(out: &CliOutcome) -> u8 {
    out.exit().code()
}

/// The AC row: a profile saved for A, a command aimed at B. Refused before any
/// request, the key never read, and the refusal names both origins.
#[tokio::test]
async fn r1_two_origins_profile_for_a_aimed_at_b_refuses_and_sends_nothing() {
    let dir = private_dir();
    keychain_profile(dir.path(), A);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let (out, sent) = api(B, None).await;
    assert!(sent.is_empty(), "a request went out: {sent:?}");
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
    assert_eq!(code(&out), 3, "{}", out.stderr());
    assert_eq!(
        out.stderr(),
        format!(
            "error: The saved login is for {A}, not {B}.\nSet MCP_GATEWAY_TOKEN to a valid token for {B}, then retry.\n"
        )
    );
}

/// The saved key goes to the origin it was saved for, from either store.
#[tokio::test]
async fn r2_matching_origin_sends_the_profile_secret() {
    let dir = private_dir();
    keychain_profile(dir.path(), A);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let (_, sent) = api(A, None).await;
    assert_eq!(sent, [SAVED], "keychain profile");
    drop(saved);

    let dir = private_dir();
    files_profile(dir.path(), A, SAVED.as_bytes());
    let _saved = Installed::new(dir.path().to_path_buf(), keys(Err(KeychainError::Missing)));
    let (_, sent) = api(A, None).await;
    assert_eq!(sent, [SAVED], "files profile");
}

/// A set token wins: the profile is never consulted.
#[tokio::test]
async fn r3_env_token_wins_over_a_profile() {
    let dir = private_dir();
    keychain_profile(dir.path(), A);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let (_, sent) = api(A, Some(ENV)).await;
    assert_eq!(sent, [ENV]);
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0);
}

/// A blank token refuses even with a matching profile.
#[tokio::test]
async fn r4_blank_env_token_with_a_profile_refuses_and_sends_nothing() {
    let dir = private_dir();
    keychain_profile(dir.path(), A);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    for blank in ["", "  "] {
        let (out, sent) = api(A, Some(blank)).await;
        assert!(sent.is_empty(), "{blank:?}: sent {sent:?}");
        assert_eq!(code(&out), 2, "{blank:?}: {}", out.stderr());
    }
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0);
}

/// No root, and a root without a profile: today's refusal, unchanged.
#[tokio::test]
async fn r7_no_profile_keeps_the_pinned_no_credential_refusal() {
    let dir = private_dir();
    for root in [dir.path().join("absent"), dir.path().to_path_buf()] {
        let _saved = Installed::new(root.clone(), keys(Ok(SAVED.as_bytes().to_vec())));
        let (out, sent) = api(A, None).await;
        assert!(sent.is_empty(), "{}: sent {sent:?}", root.display());
        assert_eq!(code(&out), 3);
        assert!(out.stderr().starts_with(NO_CREDENTIAL), "{}", out.stderr());
    }
}

/// A profile that cannot be read refuses locally (exit 1), nothing sent.
#[tokio::test]
async fn r5_unreadable_profile_refuses_and_sends_nothing() {
    let dir = private_dir();
    files_profile(dir.path(), A, SAVED.as_bytes());
    let profile = dir.path().join("profiles").join("default.json");
    std::fs::write(&profile, b"{ not a profile").expect("corrupt the profile");
    let _saved = Installed::new(dir.path().to_path_buf(), keys(Err(KeychainError::Missing)));
    let (out, sent) = api(A, None).await;
    assert!(sent.is_empty(), "corrupt: sent {sent:?}");
    assert_eq!(code(&out), 1, "corrupt: {}", out.stderr());

    for failure in [KeychainError::Locked, KeychainError::Timeout] {
        let dir = private_dir();
        keychain_profile(dir.path(), A);
        let _saved = Installed::new(dir.path().to_path_buf(), keys(Err(failure.clone())));
        let (out, sent) = api(A, None).await;
        assert!(sent.is_empty(), "{failure:?}: sent {sent:?}");
        assert_eq!(code(&out), 1, "{failure:?}: {}", out.stderr());
    }
}

/// A saved key that is empty, blank, not UTF-8 or holds a control character
/// refuses before dispatch, and its bytes never reach stderr. Valid keys are
/// never trimmed (r2 sends the exact bytes).
#[tokio::test]
async fn r6_bad_saved_secrets_refuse_and_send_nothing() {
    for bad in [&b""[..], b"   ", b"zq\xff\xfezq", b"zq\x07zq", b"zq\nzq"] {
        let dir = private_dir();
        keychain_profile(dir.path(), A);
        let _saved = Installed::new(dir.path().to_path_buf(), keys(Ok(bad.to_vec())));
        let (out, sent) = api(A, None).await;
        assert!(sent.is_empty(), "{bad:?}: sent {sent:?}");
        assert_eq!(code(&out), 1, "{bad:?}: {}", out.stderr());
        assert!(!out.stderr().contains("zq"), "{bad:?}: {}", out.stderr());
        assert!(
            !out.stderr().contains("MCP_GATEWAY_TOKEN holds"),
            "{bad:?}: blames the token: {}",
            out.stderr()
        );
    }
}

/// A saved key with whitespace at either end (a space, a tab or Unicode
/// whitespace) is refused before any request: the wire may strip it, and a
/// bearer echoed without it would slip past redaction against the stored value.
#[tokio::test]
async fn saved_key_with_edge_whitespace_refuses_and_sends_nothing() {
    // Spaces at either end, a trailing horizontal tab, and an em space: any
    // whitespace at an edge refuses, ASCII or not.
    for bad in [
        &b" zqkey"[..],
        b"zqkey ",
        b"zqkey  ",
        b"zqkey\t",
        "\u{2003}zqkey".as_bytes(),
    ] {
        let dir = private_dir();
        keychain_profile(dir.path(), A);
        let _saved = Installed::new(dir.path().to_path_buf(), keys(Ok(bad.to_vec())));
        let (out, sent) = api(A, None).await;
        assert!(sent.is_empty(), "{bad:?}: sent {} bearer(s)", sent.len());
        assert_eq!(code(&out), 1, "{bad:?}: {}", out.stderr());
        assert!(!out.stderr().contains("zqkey"), "{bad:?}: {}", out.stderr());
    }
}

/// A stored value that is not a tuple origin never matches, and the refusal
/// does not echo it.
#[tokio::test]
async fn r9_a_non_tuple_origin_never_matches() {
    for stored in ["null", "the configured gateway", "data:text/plain,zq"] {
        let dir = private_dir();
        keychain_profile(dir.path(), stored);
        let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
        let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
        let (out, sent) = api(A, None).await;
        assert!(sent.is_empty(), "{stored}: sent {sent:?}");
        assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "{stored}");
        assert_eq!(code(&out), 1, "{stored}: {}", out.stderr());
        assert!(!out.stderr().contains(stored), "{stored}: {}", out.stderr());
    }
}

/// Origins compare as origins: host case and an explicit default port are the
/// same origin; another scheme or port is not.
#[tokio::test]
async fn origins_compare_by_scheme_host_and_port() {
    for (stored, aimed, same) in [
        ("HTTPS://GW.INVALID:443", "https://gw.invalid", true),
        ("https://gw.invalid", "https://GW.invalid:443", true),
        ("http://gw.invalid", "https://gw.invalid", false),
        ("https://gw.invalid:8443", "https://gw.invalid", false),
        // An IPv6 literal compares in its normalised form.
        ("https://[0:0:0:0:0:0:0:1]:8443", "https://[::1]:8443", true),
        // A trailing dot names another host to the URL parser: refused.
        ("https://gw.invalid.", "https://gw.invalid", false),
        ("https://gw.invalid", "https://gw.invalid.", false),
    ] {
        let dir = private_dir();
        keychain_profile(dir.path(), stored);
        let _saved = Installed::new(
            dir.path().to_path_buf(),
            keys(Ok(SAVED.as_bytes().to_vec())),
        );
        let (out, sent) = api(aimed, None).await;
        if same {
            assert_eq!(sent, [SAVED], "{stored} -> {aimed}: {}", out.stderr());
        } else {
            assert!(sent.is_empty(), "{stored} -> {aimed}: sent {sent:?}");
            assert_eq!(code(&out), 3, "{stored} -> {aimed}: {}", out.stderr());
        }
    }
}

/// A gateway URL with a path is refused before the saved key is read, even
/// for the origin the login was saved for.
#[tokio::test]
async fn a_gateway_url_with_a_path_refuses_before_the_key_is_read() {
    let dir = private_dir();
    keychain_profile(dir.path(), "https://gw.invalid");
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let (out, sent) = api("https://gw.invalid/ui", None).await;
    assert!(sent.is_empty(), "sent {sent:?}");
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
    assert_ne!(code(&out), 0, "{}", out.stderr());
    assert!(!out.stderr().contains(SAVED), "{}", out.stderr());
}

/// A gateway URL carrying userinfo is refused before the saved key is read,
/// even though its origin matches the saved login's.
#[tokio::test]
async fn a_gateway_url_with_userinfo_refuses_before_the_key_is_read() {
    for aimed in ["https://u:p@gw.invalid", "https://u@gw.invalid"] {
        let dir = private_dir();
        keychain_profile(dir.path(), "https://gw.invalid");
        let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
        let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
        let (out, sent) = api(aimed, None).await;
        assert!(sent.is_empty(), "{aimed}: sent {} bearer(s)", sent.len());
        assert_eq!(
            keychain.reads.load(Ordering::SeqCst),
            0,
            "{aimed}: the key was read"
        );
        assert_eq!(code(&out), 2, "{aimed}: {}", out.stderr());
    }
}

/// dashboard-link, events and audit lookup-email refuse a gateway URL with a
/// path before the saved key is read and before any request, as api does.
#[tokio::test]
async fn a_path_gateway_url_refuses_before_the_key_is_read_in_every_reader() {
    use super::super::dashboard_link::{TokenError, dashboard_link_outcome, events_outcome};
    use mcp_gateway::cli::dashboard_link::{DashboardLinkArgs, GatewayArg};
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    let (base, seen, server) = echoing(200).await;
    let dir = private_dir();
    keychain_profile(dir.path(), &base);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let gateway = || GatewayArg {
        url: Some(format!("{base}/prefix")),
    };
    let link = DashboardLinkArgs {
        gateway: gateway(),
        ..DashboardLinkArgs::default()
    };
    let events = DeadLettersArgs {
        action: DeadLetterAction::List,
        id: None,
        all: false,
        subscription: None,
        reason: None,
        gateway: gateway(),
        tls: DashboardLinkTls::default(),
    };
    let lookup = mcp_gateway::cli::audit_lookup::LookupEmailArgs {
        email_stdin: true,
        cursor_stdin: false,
        gateway: gateway(),
        limit: None,
        from: None,
        to: None,
        tls: DashboardLinkTls::default(),
    };
    let outcomes = [
        (
            "dashboard-link",
            dashboard_link_outcome(link, no_config, None, None, Err(TokenError::Missing)).await,
        ),
        (
            "events",
            events_outcome(&events, no_config, None, None, Err(TokenError::Missing)).await,
        ),
        (
            "audit lookup-email",
            super::super::audit_lookup::lookup_outcome(
                lookup,
                no_config,
                None,
                None,
                &b"row@example.test\n"[..],
                |_| None,
            )
            .await,
        ),
    ];
    server.abort();
    assert_eq!(seen.lock().unwrap().len(), 0, "a request went out");
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
    for (command, out) in &outcomes {
        assert_eq!(code(out), 2, "{command}: {}", out.stderr());
    }
}

/// Control: with `MCP_GATEWAY_TOKEN` set, a gateway behind a path prefix keeps
/// working as before; only the saved-login path refuses a prefixed URL.
#[tokio::test]
async fn a_set_token_still_reaches_a_prefixed_gateway() {
    use super::super::dashboard_link::events_outcome;
    use mcp_gateway::cli::dashboard_link::GatewayArg;
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    let (base, seen, paths, server) = echoing_paths(200).await;
    let dir = private_dir();
    keychain_profile(dir.path(), &base);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let events = DeadLettersArgs {
        action: DeadLetterAction::List,
        id: None,
        all: false,
        subscription: None,
        reason: None,
        gateway: GatewayArg {
            url: Some(format!("{base}/prefix")),
        },
        tls: DashboardLinkTls::default(),
    };
    let out = events_outcome(&events, no_config, None, None, Ok(ENV.to_owned())).await;
    server.abort();
    assert_eq!(*seen.lock().unwrap(), [ENV], "{}", out.stderr());
    // The request kept the prefix: the route a gateway behind it is served on.
    assert_eq!(
        *paths.lock().unwrap(),
        ["/prefix/ui/api/events/dead-letters"],
        "{}",
        out.stderr()
    );
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
}

/// A user name or password in the gateway URL is refused on every path: here
/// with a set token, in a reader that keeps a prefixed gateway working.
#[tokio::test]
async fn userinfo_is_refused_with_a_set_token_too() {
    use super::super::dashboard_link::events_outcome;
    use mcp_gateway::cli::dashboard_link::GatewayArg;
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    let (base, seen, server) = echoing(200).await;
    let dir = private_dir();
    keychain_profile(dir.path(), &base);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let with_user = base.replacen("http://", "http://u:p@", 1);
    let events = DeadLettersArgs {
        action: DeadLetterAction::List,
        id: None,
        all: false,
        subscription: None,
        reason: None,
        gateway: GatewayArg {
            url: Some(with_user),
        },
        tls: DashboardLinkTls::default(),
    };
    let out = events_outcome(&events, no_config, None, None, Ok(ENV.to_owned())).await;
    server.abort();
    assert!(seen.lock().unwrap().is_empty(), "a request went out");
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
    assert_eq!(code(&out), 2, "{}", out.stderr());
}

/// On the saved-login path the request is built from the validated origin, not
/// the raw string: a base the URL parser reads as "/" (a trailing backslash)
/// reaches exactly the route asked for, or is refused.
#[tokio::test]
async fn a_saved_login_request_goes_to_the_validated_origin() {
    use super::super::dashboard_link::{TokenError, events_outcome};
    use mcp_gateway::cli::dashboard_link::GatewayArg;
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    let (base, seen, paths, server) = echoing_paths(200).await;
    let dir = private_dir();
    keychain_profile(dir.path(), &base);
    let _saved = Installed::new(
        dir.path().to_path_buf(),
        keys(Ok(SAVED.as_bytes().to_vec())),
    );
    let events = DeadLettersArgs {
        action: DeadLetterAction::List,
        id: None,
        all: false,
        subscription: None,
        reason: None,
        gateway: GatewayArg {
            url: Some(format!("{base}\\")),
        },
        tls: DashboardLinkTls::default(),
    };
    let out = events_outcome(&events, no_config, None, None, Err(TokenError::Missing)).await;
    server.abort();
    let paths = paths.lock().unwrap().clone();
    // The URL parses to the root, so it is accepted: exactly one request, to
    // the route asked for, carrying the saved key.
    assert_eq!(
        paths,
        ["/ui/api/events/dead-letters"],
        "{}",
        out.stderr()
    );
    assert_eq!(*seen.lock().unwrap(), [SAVED]);
}

/// A gateway URL with a query or a fragment is refused on the saved-login path
/// before the key is read or any request is sent.
#[tokio::test]
async fn a_query_or_fragment_gateway_url_refuses_before_the_key_is_read() {
    use super::super::dashboard_link::{TokenError, events_outcome};
    use mcp_gateway::cli::dashboard_link::GatewayArg;
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    for suffix in ["/?x=1", "/#f"] {
        let (base, seen, server) = echoing(200).await;
        let dir = private_dir();
        keychain_profile(dir.path(), &base);
        let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
        let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
        let events = DeadLettersArgs {
            action: DeadLetterAction::List,
            id: None,
            all: false,
            subscription: None,
            reason: None,
            gateway: GatewayArg {
                url: Some(format!("{base}{suffix}")),
            },
            tls: DashboardLinkTls::default(),
        };
        let out = events_outcome(&events, no_config, None, None, Err(TokenError::Missing)).await;
        server.abort();
        assert!(
            seen.lock().unwrap().is_empty(),
            "{suffix}: a request went out"
        );
        assert_eq!(
            keychain.reads.load(Ordering::SeqCst),
            0,
            "{suffix}: the key was read"
        );
        assert_eq!(code(&out), 2, "{suffix}: {}", out.stderr());
    }
}

/// A password with an empty user name is userinfo too: refused before the key
/// is read and before any request, on the saved-login and the token path.
#[tokio::test]
async fn a_password_without_a_user_name_is_refused_on_both_paths() {
    use super::super::dashboard_link::events_outcome;
    use mcp_gateway::cli::dashboard_link::GatewayArg;
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    let dir = private_dir();
    keychain_profile(dir.path(), "https://gw.invalid");
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let (out, sent) = api("https://:secret@gw.invalid", None).await;
    assert!(
        sent.is_empty(),
        "saved login: sent {} bearer(s)",
        sent.len()
    );
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
    assert_eq!(code(&out), 2, "saved login: {}", out.stderr());
    drop(saved);

    let (base, seen, server) = echoing(200).await;
    let events = DeadLettersArgs {
        action: DeadLetterAction::List,
        id: None,
        all: false,
        subscription: None,
        reason: None,
        gateway: GatewayArg {
            url: Some(base.replacen("http://", "http://:secret@", 1)),
        },
        tls: DashboardLinkTls::default(),
    };
    let out = events_outcome(&events, no_config, None, None, Ok(ENV.to_owned())).await;
    server.abort();
    assert!(seen.lock().unwrap().is_empty(), "token: a request went out");
    assert_eq!(code(&out), 2, "token: {}", out.stderr());
}

/// A gateway URL that does not parse is named as such on the saved-login path,
/// not answered with the cleartext-target sentence.
#[tokio::test]
async fn an_unparseable_gateway_url_gets_its_own_message() {
    use super::super::dashboard_link::{TokenError, events_outcome};
    use mcp_gateway::cli::dashboard_link::GatewayArg;
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    let dir = private_dir();
    keychain_profile(dir.path(), A);
    let keychain = keys(Ok(SAVED.as_bytes().to_vec()));
    let _saved = Installed::new(dir.path().to_path_buf(), keychain.clone());
    let events = DeadLettersArgs {
        action: DeadLetterAction::List,
        id: None,
        all: false,
        subscription: None,
        reason: None,
        gateway: GatewayArg {
            url: Some("http://[::1".to_owned()),
        },
        tls: DashboardLinkTls::default(),
    };
    let out = events_outcome(&events, no_config, None, None, Err(TokenError::Missing)).await;
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the key was read");
    assert_eq!(code(&out), 2, "{}", out.stderr());
    assert!(
        out.stderr()
            .starts_with("error: Gateway URL could not be parsed.\n"),
        "{}",
        out.stderr()
    );
}

/// A token set to a value that is not Unicode refuses (exit 1); it is never
/// read as unset, so the saved login is never consulted for it.
#[cfg(unix)]
#[test]
fn non_unicode_env_token_refuses_and_never_reads_the_profile() {
    use std::os::unix::ffi::OsStringExt as _;
    let got = super::saved_login::env_token_from(|name| {
        (name == TOKEN_ENV).then(|| std::ffi::OsString::from_vec(vec![b'a', 0xff]))
    });
    match got {
        Err(error) => assert_eq!(error.kind.code(), 1),
        // Only the length: a failing row must never print a token.
        Ok(token) => panic!(
            "a non-Unicode token was read as a value ({} bytes, set: {})",
            token.as_deref().map_or(0, str::len),
            token.is_some()
        ),
    }
}

/// The root is `<home>/.config/mcp-gateway` for an absolute home only.
#[test]
fn profile_root_is_under_an_absolute_home_only() {
    use super::saved_login::profile_root_from;
    let home = std::env::temp_dir();
    assert_eq!(
        profile_root_from(Some(home.clone())),
        Some(home.join(".config").join("mcp-gateway"))
    );
    assert_eq!(profile_root_from(Some("relative/home".into())), None);
    assert_eq!(profile_root_from(None), None);
}

/// Each command, through its own entry, sends the saved key to a gateway that
/// echoes it on success and on refusal; neither stream prints it.
#[tokio::test]
async fn r8_profile_secret_never_printed() {
    use super::super::dashboard_link::{TokenError, dashboard_link_outcome, events_outcome};
    use mcp_gateway::cli::dashboard_link::{DashboardLinkArgs, GatewayArg};
    use mcp_gateway::cli::events::{DeadLetterAction, DeadLettersArgs};
    for status in [200, 401] {
        let (base, seen, server) = echoing(status).await;
        let dir = private_dir();
        keychain_profile(dir.path(), &base);
        let _saved = Installed::new(
            dir.path().to_path_buf(),
            keys(Ok(SAVED.as_bytes().to_vec())),
        );
        let gateway = || GatewayArg {
            url: Some(base.clone()),
        };
        let mut outcomes = vec![("api", api(&base, None).await.0)];
        let link = DashboardLinkArgs {
            gateway: gateway(),
            ..DashboardLinkArgs::default()
        };
        outcomes.push((
            "dashboard-link",
            dashboard_link_outcome(link, no_config, None, None, Err(TokenError::Missing)).await,
        ));
        let events = DeadLettersArgs {
            action: DeadLetterAction::List,
            id: None,
            all: false,
            subscription: None,
            reason: None,
            gateway: gateway(),
            tls: DashboardLinkTls::default(),
        };
        outcomes.push((
            "events",
            events_outcome(&events, no_config, None, None, Err(TokenError::Missing)).await,
        ));
        let lookup = mcp_gateway::cli::audit_lookup::LookupEmailArgs {
            email_stdin: true,
            cursor_stdin: false,
            gateway: gateway(),
            limit: None,
            from: None,
            to: None,
            tls: DashboardLinkTls::default(),
        };
        outcomes.push((
            "audit lookup-email",
            super::super::audit_lookup::lookup_outcome(
                lookup,
                no_config,
                None,
                None,
                &b"row@example.test\n"[..],
                |_| None,
            )
            .await,
        ));
        server.abort();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), outcomes.len(), "{status}: requests {seen:?}");
        assert!(
            seen.iter().all(|bearer| bearer == SAVED),
            "{status}: {seen:?}"
        );
        for (command, out) in &outcomes {
            let stdout = String::from_utf8_lossy(out.stdout());
            assert!(
                !stdout.contains(SAVED),
                "{command} {status} stdout: {stdout}"
            );
            assert!(
                !out.stderr().contains(SAVED),
                "{command} {status} stderr: {}",
                out.stderr()
            );
        }
        if status == 200 {
            // The lookup printed a real page: its rendered row carries the marker
            // and the saved key in `subject`, redacted.
            let (_, audit) = &outcomes[3];
            let stdout = String::from_utf8_lossy(audit.stdout());
            assert_eq!(code(audit), 0, "audit: {}", audit.stderr());
            assert!(stdout.contains(MARKER), "audit printed no page: {stdout}");
        }
    }
}
