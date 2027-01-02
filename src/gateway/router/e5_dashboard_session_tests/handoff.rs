// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! #2130: sign-in by link behind a same-host TLS-terminating proxy. The link
//! is redeemed at the loopback URL, as before; that page shows a one-time code
//! the operator enters in a same-origin form on the public origin, which sets
//! the session cookie there. The code never travels in a URL.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use super::*;

const PUBLIC: &str = "https://gw.example";
const HANDOFF: &str = "/dashboard/handoff";

/// An HTTPS `public_url` in front of this plain-HTTP loopback listener.
async fn behind_https_front() -> (Arc<AppState>, crate::gateway::router::tests::FixtureDir) {
    let (state, dir) = fixture().await;
    reload(&state, |c| c.server.public_url = Some(PUBLIC.to_string()));
    (state, dir)
}

/// A browser request on the public origin as a same-host proxy forwards it:
/// loopback peer, public `Host`, forwarding headers, and the fetch metadata a
/// browser sends for `site`.
fn through_proxy(method: &str, body: &str, site: &str, cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(HANDOFF)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52_345))))
        .header(header::HOST, "gw.example")
        .header("x-forwarded-for", "203.0.113.9")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "gw.example")
        .header("sec-fetch-site", site);
    if method == "POST" {
        let origin = if site == "same-origin" {
            PUBLIC
        } else {
            "https://evil.example"
        };
        builder = builder
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    if let Some(handle) = cookie {
        builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE}={handle}"));
    }
    builder
        .body(Body::from(body.to_string()))
        .expect("request builds")
}

pub(in super::super) fn submit(code: &str, cookie: Option<&str>) -> Request<Body> {
    through_proxy("POST", &format!("code={code}"), "same-origin", cookie)
}

fn header_is(reply: &Reply, name: &str, value: &str) -> bool {
    reply.headers.get(name).is_some_and(|v| v == value)
}

/// Neither caching nor a `Referer` may carry anything from these pages.
fn assert_private(reply: &Reply) {
    assert!(
        header_is(reply, "cache-control", "no-store"),
        "{:?}",
        reply.headers
    );
    assert!(
        header_is(reply, "referrer-policy", "no-referrer"),
        "{:?}",
        reply.headers
    );
}

fn location(reply: &Reply) -> String {
    reply
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// Redeem the startup link at the loopback URL and return the code it shows.
pub(in super::super) async fn code_from_link(state: &Arc<AppState>) -> (Reply, String) {
    let value = state.dashboard_bootstrap.peek().expect("startup value");
    let out = send(state, redeem(&value, None)).await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    let code = out
        .body
        .split_once(r#"<code id="handoff">"#)
        .and_then(|(_, rest)| rest.split_once("</code>"))
        .map_or_else(
            || panic!("a code on the page: {}", out.body),
            |(code, _)| code.to_string(),
        );
    (out, code)
}

fn session_handle(reply: &Reply) -> String {
    reply
        .set_cookie()
        .split(';')
        .next()
        .and_then(|c| c.strip_prefix(&format!("{SESSION_COOKIE}=")))
        .expect("a session cookie")
        .to_string()
}

/// The loopback redemption spends the link, shows a code and where to enter
/// it, and sets no cookie a browser would scope to the loopback host.
#[cfg(tp1)]
#[tokio::test]
async fn a_loopback_redemption_shows_a_code_for_the_public_origin() {
    let (state, _dir) = behind_https_front().await;
    let (out, code) = code_from_link(&state).await;

    assert!(code.len() >= 22, "a 128-bit or longer code: {code}");
    assert!(
        out.body.contains("https://gw.example/dashboard/handoff"),
        "{}",
        out.body
    );
    assert!(out.set_cookie().is_empty(), "{}", out.set_cookie());
    assert_private(&out);
    assert_eq!(state.dashboard_bootstrap.peek(), None, "the link is spent");
}

/// The form on the public origin holds nothing and is served to anyone.
#[cfg(tp1)]
#[tokio::test]
async fn the_code_form_is_served_on_the_public_origin() {
    let (state, _dir) = behind_https_front().await;
    let out = send(&state, through_proxy("GET", "", "none", None)).await;

    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert!(
        out.body.contains(r#"action="/dashboard/handoff""#),
        "{}",
        out.body
    );
    assert!(out.body.contains(r#"name="code""#), "{}", out.body);
    assert!(
        header_is(&out, "cache-control", "no-store"),
        "{:?}",
        out.headers
    );
    // Do not tighten this to `no-referrer`: under that policy a browser posts
    // the form with `Origin: null` (Fetch, "serialize a request origin"),
    // which the origin gate refuses. `same-origin` keeps the form's Origin.
    assert!(
        header_is(&out, "referrer-policy", "same-origin"),
        "{:?}",
        out.headers
    );
}

/// The code, posted through the proxy, sets a Secure session cookie and sends
/// the browser on to the Overview; the session is an admin one, and nothing
/// in the reply repeats the code.
#[cfg(tp1)]
#[tokio::test]
async fn the_code_signs_in_through_the_proxy() {
    let (state, _dir) = behind_https_front().await;
    let (_, code) = code_from_link(&state).await;

    let out = send(&state, submit(&code, None)).await;

    assert_eq!(out.status, StatusCode::SEE_OTHER, "{}", out.body);
    assert_eq!(location(&out), "/ui/overview/status");
    assert_private(&out);
    assert!(out.set_cookie().contains("Secure"), "{}", out.set_cookie());
    let handle = session_handle(&out);
    assert!(is_admin_view(
        &send(&state, get(STATUS, Some(&handle))).await
    ));
    for (name, value) in &out.headers {
        let value = value.to_str().unwrap_or_default();
        assert!(!value.contains(&code), "{name} repeats the code: {value}");
    }
    assert!(!out.body.contains(&code), "{}", out.body);
}

/// A code is single use, and a wrong one neither signs in nor spends the
/// live one.
#[cfg(tp1)]
#[tokio::test]
async fn a_code_is_single_use_and_a_wrong_one_spends_nothing() {
    let (state, _dir) = behind_https_front().await;
    let (_, code) = code_from_link(&state).await;

    let wrong = send(&state, submit(&"A".repeat(code.len()), None)).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{}", wrong.body);
    assert!(wrong.set_cookie().is_empty(), "{}", wrong.set_cookie());
    assert_private(&wrong);

    let first = send(&state, submit(&code, None)).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER, "{}", first.body);

    let again = send(&state, submit(&code, None)).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{}", again.body);
    assert!(again.set_cookie().is_empty(), "{}", again.set_cookie());
}

/// A browser already holding a session cookie, live or dead, still signs in
/// with the code: the exchange runs before the cookie is judged.
#[cfg(tp1)]
#[tokio::test]
async fn a_code_signs_in_past_a_live_or_dead_cookie() {
    for dead in [false, true] {
        let (state, _dir) = behind_https_front().await;
        let held = issue(&state);
        if dead {
            age(&state, &held, IDLE + MIN);
        }
        let (_, code) = code_from_link(&state).await;

        let out = send(&state, submit(&code, Some(&held))).await;

        assert_eq!(
            out.status,
            StatusCode::SEE_OTHER,
            "dead={dead}: {}",
            out.body
        );
        assert_ne!(session_handle(&out), held, "dead={dead}: a fresh session");
    }
}

/// A cross-site post is refused by the origin gate and spends nothing.
#[cfg(tp1)]
#[tokio::test]
async fn a_cross_site_post_of_the_code_is_refused() {
    let (state, _dir) = behind_https_front().await;
    let (_, code) = code_from_link(&state).await;

    let forged = through_proxy("POST", &format!("code={code}"), "cross-site", None);
    let out = send(&state, forged).await;
    assert_eq!(out.status, StatusCode::FORBIDDEN, "{}", out.body);

    let real = send(&state, submit(&code, None)).await;
    assert_eq!(real.status, StatusCode::SEE_OTHER, "{}", real.body);
}

/// A link can be minted in this shape: its redemption now works.
#[cfg(tp1)]
#[tokio::test]
async fn a_link_is_minted_behind_an_https_front() {
    let (state, _dir) = behind_https_front().await;
    let out = send(&state, request("POST", LINK, None, Some(ADMIN_KEY), false)).await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert!(
        out.json()["link"]
            .as_str()
            .is_some_and(|l| l.contains("bootstrap=")),
        "{}",
        out.body
    );
}

/// A code older than a minute is refused.
#[cfg(tp1)]
#[tokio::test]
async fn a_code_expires_after_a_minute() {
    let (state, _dir) = behind_https_front().await;
    let (_, code) = code_from_link(&state).await;
    state
        .dashboard_bootstrap
        .backdate_handoff(Duration::from_secs(61));

    let out = send(&state, submit(&code, None)).await;
    assert_eq!(out.status, StatusCode::UNAUTHORIZED, "{}", out.body);
    assert!(out.set_cookie().is_empty(), "{}", out.set_cookie());
}

/// A code whose minting credential expired between the two steps is refused
/// rather than turned into a session that is already dead.
#[cfg(tp1)]
#[tokio::test]
async fn a_code_past_its_credential_cap_is_refused() {
    let (state, _dir) = behind_https_front().await;
    let past = std::time::SystemTime::now() - Duration::from_secs(1);
    let code = state.dashboard_bootstrap.mint_handoff(
        crate::gateway::auth::Now::read(),
        crate::gateway::auth::Bound::until(Some(past)),
    );

    let out = send(&state, submit(&code, None)).await;
    assert_eq!(out.status, StatusCode::UNAUTHORIZED, "{}", out.body);
    assert!(out.set_cookie().is_empty(), "{}", out.set_cookie());
}

/// A live session cookie does not leave a link unspent: the exchange decides
/// a link, not the cookie beside it.
#[cfg(tp1)]
#[tokio::test]
async fn a_link_redeemed_with_a_live_cookie_is_spent() {
    let (state, _dir) = fixture().await;
    let live = issue(&state);
    let value = state.dashboard_bootstrap.peek().expect("startup value");

    let out = send(&state, redeem(&value, Some(&live))).await;

    assert_eq!(out.status, StatusCode::SEE_OTHER, "{}", out.body);
    assert_eq!(state.dashboard_bootstrap.peek(), None, "the link is spent");
    assert_private(&out);
}

/// Every answer on the handoff path is private, a router 405 included.
#[cfg(tp1)]
#[tokio::test]
async fn a_wrong_method_on_the_code_path_is_private_too() {
    let (state, _dir) = behind_https_front().await;
    let out = send(&state, through_proxy("PUT", "", "same-origin", None)).await;
    assert_eq!(out.status, StatusCode::METHOD_NOT_ALLOWED, "{}", out.body);
    assert_private(&out);
}

/// A code posted on the loopback origin is refused and not spent: a cookie
/// set there would be scoped to the wrong host, and the sign-in would fail.
#[cfg(tp1)]
#[tokio::test]
async fn a_code_posted_on_the_loopback_origin_is_not_spent() {
    let (state, _dir) = behind_https_front().await;
    let (_, code) = code_from_link(&state).await;
    // This listener's own origin, which the origin gate admits: the refusal
    // must come from the handoff, not from the gate.
    let port = state.live_config.running().server.port;
    let local = Request::builder()
        .method("POST")
        .uri(HANDOFF)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52_346))))
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .header(header::ORIGIN, format!("http://127.0.0.1:{port}"))
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("code={code}")))
        .expect("request builds");

    let out = send(&state, local).await;
    assert_eq!(out.status, StatusCode::UNAUTHORIZED, "{}", out.body);
    assert!(out.body.contains("public HTTPS address"), "{}", out.body);
    assert!(out.set_cookie().is_empty(), "{}", out.set_cookie());

    let real = send(&state, submit(&code, None)).await;
    assert_eq!(
        real.status,
        StatusCode::SEE_OTHER,
        "the code is still live: {}",
        real.body
    );
}

/// R11: behind an HTTPS front, a clock before 1970 is decided before any
/// hand-off or compare: the live link and a wrong one get the same clock
/// refusal, and the live link is kept.
#[cfg(tp1)]
#[tokio::test]
async fn r11_a_clock_refusal_behind_an_https_front_is_the_same_for_every_link() {
    let (state, _dir) = behind_https_front().await;
    let value = state.dashboard_bootstrap.peek().expect("startup value");
    let (live, wrong) = {
        let _clock = crate::clock::test_clock::before_epoch();
        let live = send(&state, redeem(&value, None)).await;
        let wrong = send(&state, redeem("not-the-value", None)).await;
        (live, wrong)
    };
    assert_eq!(live.status, wrong.status, "{} / {}", live.body, wrong.body);
    assert_eq!(live.body, wrong.body);
    assert_eq!(live.headers, wrong.headers);
    assert!(live.body.contains("before 1970"), "{}", live.body);
    assert_eq!(
        state.dashboard_bootstrap.peek(),
        Some(value),
        "the live link is kept"
    );
}

/// `submit` as a browser's form POST navigation sends it.
fn submit_navigating(code: &str) -> Request<Body> {
    let mut request = submit(code, None);
    let headers = request.headers_mut();
    headers.insert(
        "sec-fetch-mode",
        axum::http::HeaderValue::from_static("navigate"),
    );
    headers.insert(
        "sec-fetch-dest",
        axum::http::HeaderValue::from_static("document"),
    );
    request
}

/// R5: a wrong, a used and an expired code send a browser to the same shell
/// address, byte for byte; without Fetch Metadata each keeps today's 401.
#[cfg(tp1)]
#[tokio::test]
async fn r5_every_refused_code_sends_a_browser_to_the_same_place() {
    let (wrong_state, _a) = behind_https_front().await;
    let (_, wrong_code) = code_from_link(&wrong_state).await;
    let wrong = send(
        &wrong_state,
        submit_navigating(&"A".repeat(wrong_code.len())),
    )
    .await;

    let (used_state, _b) = behind_https_front().await;
    let (_, used_code) = code_from_link(&used_state).await;
    assert_eq!(
        send(&used_state, submit(&used_code, None)).await.status,
        StatusCode::SEE_OTHER
    );
    let used = send(&used_state, submit_navigating(&used_code)).await;

    let (expired_state, _c) = behind_https_front().await;
    let (_, expired_code) = code_from_link(&expired_state).await;
    expired_state
        .dashboard_bootstrap
        .backdate_handoff(Duration::from_secs(61));
    let expired = send(&expired_state, submit_navigating(&expired_code)).await;

    assert_eq!(wrong.status, StatusCode::SEE_OTHER, "{}", wrong.body);
    assert_eq!(location(&wrong), "/ui/overview/status?signin=link-refused");
    assert_private(&wrong);
    // The link path's refusal is the same answer, so a browser cannot tell
    // which path refused it either.
    let link = Request::builder()
        .method("GET")
        .uri(format!("/dashboard?bootstrap={}", "B".repeat(43)))
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52_349))))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .expect("request builds");
    let by_link = send(&wrong_state, link).await;
    for other in [&used, &expired, &by_link] {
        assert_eq!(
            (other.status, &other.headers, &other.body),
            (wrong.status, &wrong.headers, &wrong.body)
        );
    }

    let (plain_state, _d) = behind_https_front().await;
    let (_, plain_code) = code_from_link(&plain_state).await;
    let plain = send(&plain_state, submit(&"A".repeat(plain_code.len()), None)).await;
    assert_eq!(plain.status, StatusCode::UNAUTHORIZED, "{}", plain.body);
    assert!(
        plain.body.contains("The code is wrong, used or expired."),
        "{}",
        plain.body
    );
    // The wrong code spent nothing: the live one still signs in.
    assert_eq!(
        send(&plain_state, submit(&plain_code, None)).await.status,
        StatusCode::SEE_OTHER
    );
}

/// R7 (F): a code posted on another origin keeps its own 401 for a browser
/// too: it says where to enter the code, and says nothing about the code.
#[cfg(tp1)]
#[tokio::test]
async fn r7_a_code_on_another_origin_is_not_redirected() {
    let (state, _dir) = behind_https_front().await;
    let (_, code) = code_from_link(&state).await;
    let port = state.live_config.running().server.port;
    let local = Request::builder()
        .method("POST")
        .uri(HANDOFF)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52_348))))
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .header(header::ORIGIN, format!("http://127.0.0.1:{port}"))
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("code={code}")))
        .expect("request builds");
    let out = send(&state, local).await;
    assert_eq!(out.status, StatusCode::UNAUTHORIZED, "{}", out.body);
    assert!(out.body.contains("public HTTPS address"), "{}", out.body);
}
