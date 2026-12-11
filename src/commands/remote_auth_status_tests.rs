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
            // Read first, then lock: a std guard held across an await makes the task non-Send.
            let request = read_request(&mut socket).await;
            log.lock().expect("lock").push(request);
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
        ("signed in", SIGNED_IN, CliExit::Ok, "accepted", "verdict: accepted\n"),
        (
            "signed in, with a may-have-run marker",
            r#"{"disposition":"may_have_run","auth":{"enabled":true,"signed_in":true}}"#,
            CliExit::Ok,
            "accepted",
            "verdict: accepted\n",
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
        ("cut 202", 202, CliExit::Network, "unchecked", unreachable),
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

/// Design2's document: the credential's source, the key masked (its last 4 characters only when it has at least 16,
/// else `****`), the gateway as resolved, and the verdict; field by field under `--json`.
#[tokio::test]
async fn the_document_names_the_source_and_masks_the_key() {
    use super::super::cli_exit::saved_login::Installed;
    use super::super::cli_exit::saved_login::fixture::{files_profile, private_dir};
    const LONG: &str = "abcdefghijklmnopwxyz";
    const SAVED: &str = "saved-key-10642-c4-tail";
    let gw = gateway(json(200, SIGNED_IN)).await;
    let base = gw.base.clone();
    for (case, key, mask) in [("20 characters", LONG, "****wxyz"), ("8 characters", "short-k8", "****")] {
        let out = status(&["--gateway", &base], Ok(key.to_string())).await;
        check_eq!(
            (out.exit(), printed(&out), out.stderr()),
            (
                CliExit::Ok,
                format!("credential: MCP_GATEWAY_TOKEN\nkey: {mask}\ngateway: {base}\nverdict: accepted\n"),
                ""
            ),
            "{case}"
        );
    }
    let out = status(&["--gateway", &base, "--json"], Ok(LONG.to_string())).await;
    let doc: serde_json::Value = serde_json::from_slice(out.stdout()).unwrap_or_default();
    check_eq!(
        doc,
        serde_json::json!({
            "schema_version": 1,
            "gateway": base,
            "credential": {"source": "env", "masked": "****wxyz"},
            "verdict": "accepted",
            "reason": null,
        }),
        "--json, accepted"
    );
    let refused = gateway(json(401, "{}")).await;
    let out = status(&["--gateway", &refused.base, "--json"], Ok("short-k8".to_string())).await;
    let doc: serde_json::Value = serde_json::from_slice(out.stdout()).unwrap_or_default();
    check_eq!(
        (out.exit(), doc),
        (
            CliExit::AuthRefused,
            serde_json::json!({
                "schema_version": 1,
                "gateway": refused.base,
                "credential": {"source": "env", "masked": "****"},
                "verdict": "rejected",
                "reason": "the gateway refused this key",
            })
        ),
        "--json, rejected"
    );
    let out = probe(&refused.base).await;
    check!(
        printed(&out).ends_with("verdict: rejected (the gateway refused this key)\n"),
        "text, rejected: {:?}",
        printed(&out)
    );
    let prefixed = format!("{base}/gw");
    let out = probe(&prefixed).await;
    check!(
        printed(&out).contains(&format!("gateway: {prefixed}\n")),
        "a path prefix is shown: {:?}",
        printed(&out)
    );
    let dir = private_dir();
    files_profile(dir.path(), &base, SAVED.as_bytes());
    let _saved = Installed::new(dir.path().to_path_buf(), Arc::new(NoKeys));
    let out = status(&["--gateway", &base], Err(TokenError::Missing)).await;
    check_eq!(
        (out.exit(), printed(&out)),
        (
            CliExit::Ok,
            format!("credential: saved login (default)\nkey: ****tail\ngateway: {base}\nverdict: accepted\n")
        ),
        "the saved login"
    );
    let out = status(&["--gateway", &base, "--json"], Err(TokenError::Missing)).await;
    let doc: serde_json::Value = serde_json::from_slice(out.stdout()).unwrap_or_default();
    check_eq!(
        doc["credential"].clone(),
        serde_json::json!({"source": "saved_login", "masked": "****tail"}),
        "the saved login, --json"
    );
    finish();
}

/// The key never reaches stdout or stderr, in text or `--json`, at 200 and 401, from a gateway that echoes the
/// bearer back in every field a command could print.
#[tokio::test]
async fn an_echoing_gateway_never_gets_the_key_printed() {
    use super::super::cli_exit::saved_login::fixture::echoing;
    const KEY: &str = "echo-me-key-10642-abcd";
    for status_code in [200, 401] {
        let (base, seen, _server) = echoing(status_code).await;
        for json_flag in [false, true] {
            let mut flags = vec!["--gateway", base.as_str()];
            if json_flag {
                flags.push("--json");
            }
            let out = status(&flags, Ok(KEY.to_string())).await;
            check!(
                !printed(&out).contains(KEY) && !out.stderr().contains(KEY),
                "{status_code} json={json_flag}: {:?} / {:?}",
                printed(&out),
                out.stderr()
            );
        }
        check_eq!(
            seen.lock().expect("lock").clone(),
            vec![KEY.to_string(); 2],
            "{status_code}: the key was sent as the bearer"
        );
    }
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

/// Review finding 1: a gateway path that percent-encodes the key decodes to it, so the verdict is withheld as if
/// the key were spelled out, in text and `--json`, and the probed exit stands.
#[tokio::test]
async fn a_percent_encoded_key_in_the_gateway_is_withheld() {
    const KEY: &str = "pct-key-10642";
    let encoded: String = KEY.bytes().map(|byte| format!("%{byte:02X}")).collect();
    let gw = gateway(json(200, SIGNED_IN)).await;
    let base = format!("{}/{encoded}", gw.base);
    for flags in [vec!["--gateway", base.as_str()], vec!["--gateway", base.as_str(), "--json"]] {
        let out = status(&flags, Ok(KEY.to_string())).await;
        check_eq!(
            (out.exit(), out.stdout(), out.stderr()),
            (CliExit::Ok, &b""[..], WITHHELD),
            "{flags:?}"
        );
    }
    finish();
}

/// A stdout that fails with an error other than a closed reader.
struct Broken;

impl std::io::Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("disk full"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Review finding 2: the emitter gates its own write-failure report on the key the run sent, the saved login's
/// too. The saved key "output" is a word of that report, so it must come out redacted.
#[tokio::test]
async fn a_write_failure_report_is_gated_on_the_saved_key() {
    use super::super::cli_exit::saved_login::Installed;
    use super::super::cli_exit::saved_login::fixture::{files_profile, private_dir};
    let gw = gateway(json(200, SIGNED_IN)).await;
    let dir = private_dir();
    files_profile(dir.path(), &gw.base, b"output");
    let _saved = Installed::new(dir.path().to_path_buf(), Arc::new(NoKeys));
    let Command::Auth(AuthCommand::Status(args)) = parse(&["auth", "status", "--gateway", &gw.base])
    else {
        panic!("not auth status")
    };
    let mut stderr = Vec::new();
    let exit = super::super::auth_status::print_auth_status(
        args,
        loaded,
        None,
        None,
        Err(TokenError::Missing),
        &mut Broken,
        &mut stderr,
    )
    .await;
    check_eq!(
        (exit, String::from_utf8_lossy(&stderr).into_owned()),
        (
            CliExit::LocalFailure,
            "error: Could not write command [redacted].\nCheck the [redacted] destination before repeating the command.\n"
                .to_string()
        ),
        "the saved key in the write-failure report"
    );
    finish();
}

/// Review finding 4: the gateway line shows the URL as parsed, so a line break or a control character typed into
/// `--gateway` cannot add a line or an escape to the four-line document.
#[tokio::test]
async fn the_gateway_line_shows_the_parsed_url() {
    let gw = gateway(json(200, SIGNED_IN)).await;
    for (case, typed, shown) in [
        ("line break", format!("{}/x\ny", gw.base), format!("{}/xy", gw.base)),
        ("escape", format!("{}/x\u{1b}y", gw.base), format!("{}/x%1By", gw.base)),
    ] {
        let out = probe(&typed).await;
        let text = printed(&out);
        check_eq!(
            (text.lines().count(), text.contains(&format!("gateway: {shown}\n"))),
            (4, true),
            "{case}: {text:?}"
        );
    }
    finish();
}

/// Delta finding 1: the gateway line names the prefix the probe used, read from the request the gateway received,
/// for a trailing slash, a doubled slash, a dot segment and a parent segment in `--gateway`.
#[tokio::test]
async fn the_gateway_line_is_the_prefix_probed() {
    for tail in ["/gw/", "/gw//", "/a/./b", "/a/b/..", "/a/b/../", "/a/%2e/b", "/a//b/.."] {
        let gw = gateway(json(200, SIGNED_IN)).await;
        let out = probe(&format!("{}{tail}", gw.base)).await;
        let received = gw.requests().first().map(|seen| seen.path.clone()).unwrap_or_default();
        let prefix = received.strip_suffix("/ui/api/status").unwrap_or("<not the status route>");
        check!(
            printed(&out).contains(&format!("gateway: {}{prefix}\n", gw.base)),
            "{tail}: probed {received:?}, printed {:?}",
            printed(&out)
        );
    }
    finish();
}

/// A redirect is never followed, even to a destination that would answer: the 307 itself is the answer, unchecked.
#[tokio::test]
async fn a_redirect_is_an_answer_not_a_hop() {
    let target = gateway(json(200, SIGNED_IN)).await;
    let hop = gateway(Reply::Http {
        status: 307,
        headers: vec![("location", format!("{}/ui/api/status", target.base))],
        body: Vec::new(),
    })
    .await;
    judged(
        &probe(&hop.base).await,
        CliExit::Gateway,
        "unchecked",
        "the gateway answered HTTP 307",
        "redirect",
    );
    check_eq!(target.requests().len(), 0, "the redirect was followed");
    finish();
}

/// With a saved login installed for the same gateway, a set `MCP_GATEWAY_TOKEN` is the bearer sent, and a blank
/// one refuses with nothing sent; neither falls back to the saved key.
#[tokio::test]
async fn the_token_overrides_a_saved_login() {
    use super::super::cli_exit::saved_login::Installed;
    use super::super::cli_exit::saved_login::fixture::{echoing, files_profile, private_dir};
    let (base, seen, _server) = echoing(200).await;
    let dir = private_dir();
    files_profile(dir.path(), &base, b"saved-profile-key-10642");
    let _saved = Installed::new(dir.path().to_path_buf(), Arc::new(NoKeys));
    let _ = status(&["--gateway", &base], ok_token()).await;
    let blank = status(&["--gateway", &base], Err(TokenError::Blank)).await;
    check_eq!(blank.exit(), CliExit::Usage, "blank token: {}", blank.stderr());
    check_eq!(
        seen.lock().expect("lock").clone(),
        vec![TOKEN.to_string()],
        "only the set token was sent"
    );
    finish();
}
