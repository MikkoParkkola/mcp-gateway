// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The sign-in form under the limit on failed logins: it shares one count per
//! address with the `Authorization` header.

use super::*;

/// The peer [`post_signin`] posts from, with `key` as a bearer.
fn bearer(key: &str) -> Request<Body> {
    Request::get("/ui/api/status")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52_345))))
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::empty())
        .expect("request builds")
}

async fn form(state: &Arc<AppState>, key: &str, document: bool) -> Reply {
    let origin = http_origin(state, "127.0.0.1");
    let body = format!("key={key}");
    send(state, post_signin(Some(&origin), &body, None, document)).await
}

#[tokio::test]
async fn header_and_signin_form_count_one_key_once() {
    let (state, _dir) = fixture().await;
    for n in 0..9 {
        let refused = send(&state, bearer(&format!("wrong-{n}"))).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    }
    let by_header = send(&state, bearer("wrong-9")).await;
    assert_eq!(by_header.status, StatusCode::UNAUTHORIZED);
    let limited = form(&state, "wrong-10", false).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);

    let (state, _dir) = fixture().await;
    for n in 0..8 {
        send(&state, bearer(&format!("wrong-{n}"))).await;
    }
    // One key both ways is one failure, so a tenth is still checked.
    assert_bearer_refusal(&form(&state, "wrong-8", false).await);
    let same = send(&state, bearer("wrong-8")).await;
    assert_eq!(same.status, StatusCode::UNAUTHORIZED);
    assert_bearer_refusal(&form(&state, "wrong-9", false).await);
    let eleventh = send(&state, bearer("wrong-10")).await;
    assert_eq!(eleventh.status, StatusCode::TOO_MANY_REQUESTS);
}

/// A browser is sent to the wait text, a program gets 429, and the metric
/// counts neither as a wrong key.
#[cfg(feature = "metrics")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_signin_form_shares_the_count() {
    let (state, _dir) = fixture().await;
    for n in 0..10 {
        send(&state, bearer(&format!("wrong-{n}"))).await;
    }
    recorded!(read, {
        let before = read();
        let browser = form(&state, ADMIN_SECRET, true).await;
        assert_eq!(browser.status, StatusCode::SEE_OTHER, "{}", browser.body);
        assert_eq!(
            browser.header(header::LOCATION).as_deref(),
            Some("/ui/overview/status#signin-wait")
        );
        assert_no_store(&browser);
        assert_no_cookie(&browser);
        let program = form(&state, ADMIN_SECRET, false).await;
        assert_eq!(program.status, StatusCode::TOO_MANY_REQUESTS);
        assert_no_store(&program);
        assert_delta(&before, &read(), "too_many_failures", 2.0);
    });
    let page = include_str!("../ui/shell/index.html");
    assert!(page.contains(r#"<p id="signin-wait">Too many failed sign-ins"#));
}
