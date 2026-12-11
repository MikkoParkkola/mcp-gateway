// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for `auth status`: `auth status` probes GET /ui/api/status and prints accepted, rejected or unchecked; the shared
//! endpoint check refuses a base with a query or fragment for the four commands that resolve through `resolved()`.

use std::sync::Arc;

use mcp_gateway::cli::auth::AuthCommand;

use super::super::dashboard_link::TokenError;
use super::*;

const WITHHELD: &str = "auth status: output withheld because it contained the key.\n";
const QUERY_WHAT: &str = "Gateway URL must not carry a query or fragment.";
const QUERY_HOW: &str = "Remove the part after ? or #, then retry.";
const SIGNED_IN: &str = r#"{"auth":{"enabled":true,"signed_in":true}}"#;

/// `auth status` with `flags` after its name, through the rows' entry.
async fn status(flags: &[&str], token: Result<String, TokenError>) -> CliOutcome {
    let mut full = vec!["auth", "status"];
    full.extend_from_slice(flags);
    let Command::Auth(AuthCommand::Status(args)) = parse(&full) else {
        panic!("not auth status")
    };
    super::super::auth_status::status_outcome(args, loaded, None, None, token).await
}

/// `auth status --gateway <base>` with the rows' token.
async fn probe(base: &str) -> CliOutcome {
    status(&["--gateway", base], ok_token()).await
}

fn printed(out: &CliOutcome) -> String {
    String::from_utf8_lossy(out.stdout()).into_owned()
}

/// A verdict as probed: its exit, the verdict word and the reason on stdout, nothing on stderr, and never the key.
fn judged(out: &CliOutcome, exit: CliExit, verdict: &str, reason: &str, case: &str) {
    let text = printed(out);
    check_eq!((out.exit(), out.stderr()), (exit, ""), "{case}: {text:?}");
    check!(
        text.contains(verdict) && text.contains(reason),
        "{case}: want {verdict} / {reason} in {text:?}"
    );
    check!(!text.contains(TOKEN), "{case}: the key was printed: {text:?}");
}

/// A gateway that sends `status` with a body shorter than it declares, then closes: the answer is lost after its
/// headers arrived.
async fn cut(status: u16) -> Gateway {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            log.lock().expect("lock").push(read_request(&mut socket).await);
            let head = format!(
                "HTTP/1.1 {status} Cut\r\ncontent-type: application/json\r\ncontent-length: 64\r\nconnection: close\r\n\r\n{{\"a"
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    Gateway { base, seen }
}

/// The verdict is read from `auth.enabled` and `auth.signed_in`, both JSON booleans, never from the 200 alone; a 200
/// never goes through the status table, so a body marker cannot turn it into another exit.
#[tokio::test]
async fn a_200_is_judged_by_its_auth_facts() {
    let no_facts = "the gateway's answer has no usable auth facts";
    let not_checked = "the gateway did not check the key";
    for (case, body, exit, verdict, reason) in [
        ("signed in", SIGNED_IN, CliExit::Ok, "accepted", "signed this key in"),
        (
            "signed in, with a may-have-run marker",
            r#"{"disposition":"may_have_run","auth":{"enabled":true,"signed_in":true}}"#,
            CliExit::Ok,
            "accepted",
            "signed this key in",
        ),
        (
            "auth off",
            r#"{"auth":{"enabled":false,"signed_in":false}}"#,
            CliExit::Gateway,
            "unchecked",
            "authentication is off on this gateway",
        ),
        (
            "not signed in",
            r#"{"auth":{"enabled":true,"signed_in":false}}"#,
            CliExit::Gateway,
            "unchecked",
            not_checked,
        ),
        ("no auth member", r#"{"items":[]}"#, CliExit::Gateway, "unchecked", no_facts),
        (
            "signed_in as text",
            r#"{"auth":{"enabled":true,"signed_in":"true"}}"#,
            CliExit::Gateway,
            "unchecked",
            no_facts,
        ),
        (
            "enabled missing",
            r#"{"auth":{"signed_in":true}}"#,
            CliExit::Gateway,
            "unchecked",
            no_facts,
        ),
        ("not JSON", "signed_in true", CliExit::Gateway, "unchecked", no_facts),
    ] {
        let gw = gateway(json(200, body)).await;
        judged(&probe(&gw.base).await, exit, verdict, reason, case);
        check_eq!(
            gw.requests()
                .iter()
                .map(|seen| (seen.method.clone(), seen.path.clone()))
                .collect::<Vec<_>>(),
            vec![("GET".to_string(), "/ui/api/status".to_string())],
            "{case}: one GET of the status route"
        );
    }
    finish();
}

/// 401 and 403 are rejected (3) whatever their body says (E3); any other answer takes the shared table's exit and is
/// unchecked with "the gateway answered HTTP <number>", never the gateway's own text; a success the table passes
/// (204) is unchecked, 6 (E4).
#[tokio::test]
async fn other_answers_take_the_shared_table() {
    let refused = "the gateway refused this key";
    let forbidden = "this key lacks permission on this gateway";
    for (case, status_code, body, exit, verdict, reason) in [
        ("401", 401, r#"{"message":"denied"}"#, CliExit::AuthRefused, "rejected", refused),
        (
            "401 with a may-have-run marker",
            401,
            r#"{"disposition":"may_have_run"}"#,
            CliExit::AuthRefused,
            "rejected",
            refused,
        ),
        ("403", 403, "{}", CliExit::AuthRefused, "rejected", forbidden),
        (
            "403 naming an unsupported version",
            403,
            r#"{"error":{"code":"unsupported_version"}}"#,
            CliExit::AuthRefused,
            "rejected",
            forbidden,
        ),
        (
            "404",
            404,
            "{}",
            CliExit::NotFound,
            "unchecked",
            "the gateway answered HTTP 404",
        ),
        (
            "500 with a reason",
            500,
            r#"{"message":"reason-text-77"}"#,
            CliExit::Gateway,
            "unchecked",
            "the gateway answered HTTP 500",
        ),
        (
            "502 that may have run",
            502,
            r#"{"disposition":"may_have_run"}"#,
            CliExit::UncertainOutcome,
            "unchecked",
            "the gateway answered HTTP 502",
        ),
        (
            "204",
            204,
            "",
            CliExit::Gateway,
            "unchecked",
            "the gateway answered HTTP 204",
        ),
    ] {
        let gw = gateway(json(status_code, body)).await;
        let out = probe(&gw.base).await;
        judged(&out, exit, verdict, reason, case);
        check!(
            !printed(&out).contains("reason-text-77") && !printed(&out).contains("denied"),
            "{case}: the gateway's text was printed"
        );
    }
    finish();
}

/// An answer lost after its headers keeps its status: a cut 401 or 403 is still rejected (E3), a cut 200 is
/// unchecked and 5, a cut 500 takes the table's 6; an answer lost before any header, and a refused connection, are 5.
#[tokio::test]
async fn lost_answers_keep_the_status_they_carried() {
    let unreachable = "the gateway could not be reached";
    for (case, status_code, exit, verdict, reason) in [
        ("cut 401", 401, CliExit::AuthRefused, "rejected", "the gateway refused this key"),
        (
            "cut 403",
            403,
            CliExit::AuthRefused,
            "rejected",
            "this key lacks permission on this gateway",
        ),
        ("cut 200", 200, CliExit::Network, "unchecked", unreachable),
        (
            "cut 500",
            500,
            CliExit::Gateway,
            "unchecked",
            "the gateway answered HTTP 500",
        ),
    ] {
        let gw = cut(status_code).await;
        judged(&probe(&gw.base).await, exit, verdict, reason, case);
        check_eq!(gw.requests().len(), 1, "{case}: one request");
    }
    let closed = gateway(Reply::Close).await;
    judged(
        &probe(&closed.base).await,
        CliExit::Network,
        "unchecked",
        unreachable,
        "closed before any header",
    );
    let free = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let nobody = format!("http://{}", free.local_addr().expect("addr"));
    drop(free);
    judged(
        &probe(&nobody).await,
        CliExit::Network,
        "unchecked",
        unreachable,
        "connection refused",
    );
    finish();
}

/// What stops the command before the probe is the shared error, with no verdict and nothing on stdout: a blank
/// token (2), a cleartext target off loopback (2), a lone client certificate (2), an unreadable CA file (1).
#[tokio::test]
async fn refusals_before_the_probe_print_the_shared_error() {
    let gw = gateway(json(200, SIGNED_IN)).await;
    let blank = status(&["--gateway", &gw.base], Err(TokenError::Blank)).await;
    failed(
        &blank,
        CliExit::Usage,
        "MCP_GATEWAY_TOKEN is empty.",
        "Unset or replace MCP_GATEWAY_TOKEN, then retry.",
        "blank token",
    );
    let blank_json = status(&["--gateway", &gw.base, "--json"], Err(TokenError::Blank)).await;
    let error: serde_json::Value = serde_json::from_str(blank_json.stderr()).unwrap_or_default();
    check_eq!(
        (blank_json.exit(), blank_json.stdout(), error["schema_version"].as_i64()),
        (CliExit::Usage, &b""[..], Some(1)),
        "blank token, --json: the shared JSON error"
    );
    check_eq!(gw.requests().len(), 0, "nothing sent for a blank token");
    failed(
        &probe("http://192.0.2.1:9").await,
        CliExit::Usage,
        "Gateway URL must use HTTPS or loopback HTTP.",
        "Use an HTTPS gateway URL or a loopback HTTP URL.",
        "cleartext",
    );
    let lone = status(
        &["--gateway", &gw.base, "--client-cert", "/nonexistent/c.pem"],
        ok_token(),
    )
    .await;
    check_eq!(
        (lone.exit(), lone.stdout(), lone.stderr().starts_with("error: ")),
        (CliExit::Usage, &b""[..], true),
        "a lone client certificate: {}",
        lone.stderr()
    );
    let no_ca = status(
        &["--gateway", "https://127.0.0.1:9", "--ca-cert", "/nonexistent/ca.pem"],
        ok_token(),
    )
    .await;
    check_eq!(
        (no_ca.exit(), no_ca.stdout(), no_ca.stderr().starts_with("error: ")),
        (CliExit::LocalFailure, &b""[..], true),
        "an unreadable CA file: {}",
        no_ca.stderr()
    );
    finish();
}

/// The saved login here is on files; a keychain read fails the row.
struct NoKeys;

impl crate::config::keychain::KeychainRead for NoKeys {
    fn read(
        &self,
        _name: &str,
    ) -> Result<crate::wiped_bytes::WipedBytes, crate::config::keychain::KeychainError> {
        panic!("a files profile read the keychain")
    }
}

/// The verdict names where the key came from and shows it only as the fixed mask: `MCP_GATEWAY_TOKEN` when set,
/// else the saved login, which is sent to the gateway it was saved for.
#[tokio::test]
async fn the_source_is_named_and_the_key_masked() {
    use super::super::cli_exit::saved_login::Installed;
    use super::super::cli_exit::saved_login::fixture::{files_profile, private_dir};
    const SAVED: &str = "saved-key-10642-c4";
    let gw = gateway(json(200, SIGNED_IN)).await;
    let env = printed(&probe(&gw.base).await);
    check!(
        env.contains("MCP_GATEWAY_TOKEN") && env.contains("********") && !env.contains(TOKEN),
        "the environment token: {env:?}"
    );
    let dir = private_dir();
    files_profile(dir.path(), &gw.base, SAVED.as_bytes());
    let _saved = Installed::new(dir.path().to_path_buf(), Arc::new(NoKeys));
    let out = status(&["--gateway", &gw.base], Err(TokenError::Missing)).await;
    let saved = printed(&out);
    check_eq!(out.exit(), CliExit::Ok, "the saved login: {saved:?}");
    check!(
        saved.contains("saved login") && saved.contains("********") && !saved.contains(SAVED),
        "the saved login: {saved:?}"
    );
    check_eq!(gw.requests().len(), 2, "both probes went out");
    let json_out = status(&["--gateway", &gw.base, "--json"], ok_token()).await;
    let document: serde_json::Value =
        serde_json::from_slice(json_out.stdout()).unwrap_or_default();
    check_eq!(
        (
            json_out.exit(),
            document["schema_version"].as_i64(),
            document["verdict"].as_str()
        ),
        (CliExit::Ok, Some(1), Some("accepted")),
        "--json: {document}"
    );
    finish();
}

/// A key equal to fixed words of the verdict: stdout is withheld, stderr says so, and the probe's exit stands (E2);
/// a key the withheld line holds too leaves stderr empty (E1).
#[tokio::test]
async fn a_key_inside_the_verdict_withholds_it_and_keeps_the_exit() {
    let key = || Ok("gateway".to_string());
    let rejected = gateway(json(401, "{}")).await;
    let closed = gateway(Reply::Close).await;
    let off = gateway(json(200, r#"{"auth":{"enabled":false,"signed_in":false}}"#)).await;
    for (case, base, exit) in [
        ("rejected", &rejected.base, CliExit::AuthRefused),
        ("unreachable", &closed.base, CliExit::Network),
        ("auth off", &off.base, CliExit::Gateway),
    ] {
        for flags in [vec!["--gateway", base.as_str()], vec!["--gateway", base.as_str(), "--json"]] {
            let out = status(&flags, key()).await;
            check_eq!(
                (out.exit(), out.stdout(), out.stderr()),
                (exit, &b""[..], WITHHELD),
                "{case} {flags:?}"
            );
        }
    }
    let out = status(&["--gateway", &rejected.base], Ok("key".to_string())).await;
    check_eq!(
        (out.exit(), out.stdout(), out.stderr()),
        (CliExit::AuthRefused, &b""[..], ""),
        "a key the withheld line holds too"
    );
    finish();
}

/// A stdout the reader closed early.
struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A closed stdout keeps auth status's verdict exit; dashboard-link still ends with 0 there.
#[tokio::test]
async fn a_closed_reader_keeps_only_the_verdict_exit() {
    let rejected = gateway(json(401, "{}")).await;
    let Command::Auth(AuthCommand::Status(args)) =
        parse(&["auth", "status", "--gateway", &rejected.base])
    else {
        panic!("not auth status")
    };
    let mut stderr = Vec::new();
    let exit = super::super::auth_status::print_auth_status(
        args,
        loaded,
        None,
        None,
        ok_token(),
        &mut Closed,
        &mut stderr,
    )
    .await;
    check_eq!(exit, CliExit::AuthRefused, "auth status, reader gone");
    let link = gateway(json(200, r#"{"link":"https://gw.test/x"}"#)).await;
    let Command::DashboardLink(args) = parse(&["dashboard-link", "--gateway", &link.base]) else {
        panic!("not dashboard-link")
    };
    let mut stderr = Vec::new();
    let exit = super::super::dashboard_link::print_dashboard_link(
        args,
        loaded,
        None,
        None,
        ok_token(),
        &mut Closed,
        &mut stderr,
    )
    .await;
    check_eq!(exit, CliExit::Ok, "dashboard-link, reader gone");
    finish();
}

/// With a token, a base carrying a query or a fragment is refused before any request by every command that
/// resolves through `resolved()`: a route's own query is appended to the base, so one in the base would garble it.
#[tokio::test]
async fn a_base_with_a_query_or_fragment_is_refused_with_a_token() {
    let gw = gateway(json(200, SIGNED_IN)).await;
    for tail in ["/?q=1", "?q=1", "/#f", "#f"] {
        let base = format!("{}{tail}", gw.base);
        for (case, out) in [
            ("dashboard-link", link(&["--url", &base], ok_token()).await),
            ("events", events(&["list", "--url", &base], ok_token()).await),
            (
                "lookup",
                lookup(&["--url", &base], EMAIL.as_bytes(), Some(TOKEN)).await,
            ),
            ("auth status", probe(&base).await),
        ] {
            failed(&out, CliExit::Usage, QUERY_WHAT, QUERY_HOW, &format!("{case} {tail}"));
        }
    }
    check_eq!(gw.requests().len(), 0, "no request for a query or fragment");
    finish();
}

/// A path prefix in the base still works with a token, and each route keeps its own query.
#[tokio::test]
async fn a_path_prefix_still_reaches_each_route_and_query() {
    let gw = gateway(json(200, r#"{"items":[]}"#)).await;
    let base = format!("{}/prefix", gw.base);
    for flags in [
        vec!["list", "--subscription", "s1", "--url", base.as_str()],
        vec!["replay", "dl-1", "--url", base.as_str()],
        vec!["replay", "--all", "--subscription", "s1", "--url", base.as_str()],
    ] {
        let out = events(&flags, ok_token()).await;
        check_eq!(out.exit(), CliExit::Ok, "events {flags:?}: {}", out.stderr());
    }
    let _ = probe(&base).await;
    check_eq!(
        gw.requests()
            .iter()
            .map(|seen| (seen.method.as_str().to_owned(), seen.path.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                "GET".to_owned(),
                "/prefix/ui/api/events/dead-letters?subscription=s1".to_owned()
            ),
            (
                "POST".to_owned(),
                "/prefix/ui/api/events/dead-letters/dl-1/replay".to_owned()
            ),
            (
                "POST".to_owned(),
                "/prefix/ui/api/events/dead-letters/replay?all=1&subscription=s1".to_owned()
            ),
            ("GET".to_owned(), "/prefix/ui/api/status".to_owned()),
        ],
        "the exact paths and queries"
    );
    finish();
}
