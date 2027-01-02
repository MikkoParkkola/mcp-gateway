// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two servers that share one fixed callback port: the second sign-in cannot
//! start while the first waits, and the answer says what to do about it.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;

use super::fixture::{Gw, Reply, Who};
use crate::backend::tests::login_window::{
    Browser, TokenEndpoint, Upstream, approved_start, issuing_server_with, login_backend,
    spawn_call,
};

const FIRST: &str = "first-server";
const SECOND: &str = "second-server";

/// A gateway with both servers on one port, and the browser of its machine.
async fn sharing_a_port() -> (Gw, u16, Arc<Browser>) {
    let gw = Gw::new().await;
    let port = crate::test_ports::reserved_port();
    let browser = Browser::new();
    for name in [FIRST, SECOND] {
        let origin = issuing_server_with(3600, Upstream::Plain, TokenEndpoint::Plain).await;
        let limit = Duration::from_secs(20);
        let server = login_backend(&origin, gw.store.path(), &browser, limit, Some(port));
        let mut server = Arc::into_inner(server).expect("nobody else holds it yet");
        name.clone_into(&mut server.name);
        assert!(gw.state.backends.register(Arc::new(server)));
    }
    (gw, port, browser)
}

/// The sentence of a start refused because of the port; it repeats no address
/// and no system error.
fn busy(reply: &Reply, port: u16) -> String {
    let body = reply.json();
    assert_eq!(reply.status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sign_in_port_busy", "{body}");
    let message = body["message"].as_str().unwrap_or_default().to_owned();
    assert!(message.contains(&format!("Port {port} ")), "{message}");
    for inner in ["127.0.0.1", "in use", "bind", "os error"] {
        assert!(!message.contains(inner), "{message}");
    }
    message
}

fn names_the_first(message: &str, remedy: &str) {
    for part in [FIRST, "still waiting", remedy, " UTC"] {
        assert!(message.contains(part), "lacks {part:?}: {message}");
    }
}

/// `POST .../{name}/{action}` with `body`, from the dashboard.
async fn post(gw: &Gw, who: &Who, name: &str, action: &str, body: &str) -> Reply {
    let path = format!("/ui/api/backends/{name}/{action}");
    gw.send(who, "POST", &path, "application/json", body).await
}

/// The person approves at the provider the link leads to, which names itself
/// in the callback: each of the two servers has its own.
async fn approve(link: &str) {
    let link = url::Url::parse(link).unwrap();
    let asked: std::collections::HashMap<String, String> =
        link.query_pairs().into_owned().collect();
    let issuer = link.origin().ascii_serialization();
    let answer = [
        ("code", "fixture-code"),
        ("state", asked["state"].as_str()),
        ("iss", issuer.as_str()),
    ];
    let callback = url::Url::parse_with_params(&asked["redirect_uri"], &answer).unwrap();
    let browser = reqwest::Client::builder().no_proxy().build().unwrap();
    let page = browser.get(callback).send().await;
    page.expect("the callback answers");
}

#[tokio::test]
async fn a_start_names_the_sign_in_that_holds_the_port() {
    let (gw, port, _browser) = sharing_a_port().await;
    let who = gw.session();
    let (_, attempt) = Gw::link(&gw.start_named(&who, FIRST).await);

    let message = busy(&gw.start_named(&gw.session(), SECOND).await, port);
    names_the_first(&message, "Finish or cancel");

    let cancel = format!(r#"{{"attempt_id":"{attempt}","decision":"cancel"}}"#);
    let cancelled = post(&gw, &who, FIRST, "signin/confirm", &cancel).await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    Gw::link(&gw.start_named(&gw.session(), SECOND).await);
}

/// A sign-in a client's call began has no cancel on the page. A restart of
/// its server ends it, and leaves the next one to the person at the page.
#[tokio::test]
async fn a_restart_frees_the_port_of_a_sign_in_a_call_began() {
    let (gw, port, browser) = sharing_a_port().await;
    let first = gw.state.backends.get(FIRST).unwrap();
    let call = spawn_call(&first);
    browser.opened(1, "the call opening the browser").await;
    let message = busy(&gw.start_named(&gw.session(), SECOND).await, port);
    names_the_first(&message, "Restart first-server");
    assert!(
        !message.contains("ancel"),
        "no cancel reaches it: {message}"
    );

    let who = gw.session();
    let restarted = post(&gw, &who, FIRST, "revive", "");
    let restarted = tokio::time::timeout(Duration::from_secs(10), restarted)
        .await
        .expect("the restart waits for nobody at a browser");
    let body = restarted.json();
    assert_eq!(body["transport_rebuilt"], false, "{body}");
    assert_eq!(body["reason"], "needs_sign_in", "{body}");

    Gw::link(&gw.start_named(&gw.session(), SECOND).await);
    assert_eq!(browser.opens(), 1, "the restart opened no browser");
    call.abort();
}

/// Nobody's sign-in is waiting: the first server shares the port, and is not
/// named for what something else holds.
#[tokio::test]
async fn a_port_no_sign_in_holds_names_no_server() {
    let (gw, port, _browser) = sharing_a_port().await;
    let _other = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();

    let message = busy(&gw.start_named(&gw.session(), SECOND).await, port);

    assert!(!message.contains(FIRST), "{message}");
    assert!(message.contains("another program"), "{message}");
}

/// While the first sign-in still registers its client it holds the port but
/// waits for nobody yet, so the answer gives no end time.
#[tokio::test]
async fn a_sign_in_that_has_no_link_yet_is_named_without_an_end() {
    let (gw, port, _browser) = sharing_a_port().await;
    let gw = Arc::new(gw);
    let first = gw.state.backends.get(FIRST).unwrap();
    let client = first.sign_in_client().await.expect("the provider answers");
    *first.sign_in.installed_client.lock() = Some(Arc::clone(&client));
    let (reached, release) = client.registration_pause.arm();
    let start = tokio::spawn({
        let gw = Arc::clone(&gw);
        async move { gw.start_named(&gw.session(), FIRST).await }
    });
    crate::test_pause::within("the login reaches its registration", reached.notified()).await;

    let message = busy(&gw.start_named(&gw.session(), SECOND).await, port);

    assert!(message.contains(FIRST), "{message}");
    assert!(!message.contains(" UTC"), "{message}");
    release.notify_one();
    Gw::link(&start.await.expect("the first start answers"));
}

/// The saved sign-in is gone while the running server still holds its own: a
/// restart that could not start anew without a person leaves that one serving.
#[tokio::test]
async fn a_restart_that_needs_a_sign_in_keeps_a_working_server() {
    let gw = Gw::new().await;
    let limit = Duration::from_secs(5);
    let (server, browser, saved) = approved_start(Upstream::Plain, limit).await;
    assert!(gw.state.backends.register(Arc::clone(&server)));
    for file in std::fs::read_dir(saved.path()).unwrap() {
        let file = file.unwrap().path();
        if file.is_file() {
            std::fs::remove_file(file).unwrap();
        }
    }

    let answer = post(&gw, &gw.session(), &server.name, "revive", "").await;

    let body = answer.json();
    assert_eq!(body["transport_rebuilt"], false, "{body}");
    assert_eq!(body["reason"], "needs_sign_in", "{body}");
    let call = spawn_call(&server).await.expect("the call task");
    assert!(call.is_ok(), "the server still answers: {call:?}");
    assert_eq!(browser.opens(), 1, "no second browser");
}

/// The first server's sign-in holds the gate but has closed its listener, and
/// another program took the port: the first server is not named for it.
#[tokio::test]
async fn a_sign_in_past_its_callback_is_not_named_for_the_port() {
    let (gw, port, _browser) = sharing_a_port().await;
    let (url, _) = Gw::link(&gw.start_named(&gw.session(), FIRST).await);
    approve(&url).await;
    let other = async {
        loop {
            if let Ok(held) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                return held;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let _other = tokio::time::timeout(Duration::from_secs(10), other)
        .await
        .expect("the landed callback frees the port");

    let message = busy(&gw.start_named(&gw.session(), SECOND).await, port);

    let first = gw.state.backends.get(FIRST).unwrap();
    assert!(first.login_gate.in_flight(), "the first is still open");
    assert!(!message.contains(FIRST), "{message}");
    assert!(message.contains("another program"), "{message}");
}

/// A restart whose server is signed in rebuilds it, also when another start
/// holds the start lock for a moment.
#[tokio::test]
async fn a_restart_waits_out_a_busy_start() {
    let (gw, _port, browser) = sharing_a_port().await;
    let who = gw.session();
    let (url, attempt) = Gw::link(&gw.start_named(&who, FIRST).await);
    approve(&url).await;
    let confirm = format!(r#"{{"attempt_id":"{attempt}","decision":"confirm"}}"#);
    let confirmed = async {
        while post(&gw, &who, FIRST, "signin/confirm", &confirm)
            .await
            .status
            != StatusCode::OK
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), confirmed)
        .await
        .expect("the sign-in is confirmed");

    let entry = gw
        .state
        .backends
        .get(FIRST)
        .unwrap()
        .shared_entry_for_test();
    let busy_start = entry.start_lock.lock().await;
    let release = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(busy_start);
    };
    let (restarted, ()) = tokio::join!(post(&gw, &who, FIRST, "revive", ""), release);

    let body = restarted.json();
    assert_eq!(body["transport_rebuilt"], true, "{body}");
    assert!(body["reason"].is_null(), "{body}");
    assert_eq!(browser.opens(), 0, "no browser");
}

/// A port let go between the failed start and the look-up is nobody's: the
/// answer then asks to try again.
#[tokio::test]
async fn a_port_is_another_programs_only_while_it_holds_it() {
    use crate::oauth::{PortHolder, holder_of};
    let port = crate::test_ports::reserved_port();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let other = std::net::TcpListener::bind(addr).unwrap();
    assert_eq!(holder_of(addr).await, PortHolder::OtherProgram);
    drop(other);
    assert_eq!(holder_of(addr).await, PortHolder::Nobody);

    let message = super::port_busy(port, &PortHolder::Nobody);
    assert!(message.contains("was taken a moment ago"), "{message}");
    assert!(message.contains("ry again"), "{message}");
}

#[tokio::test]
async fn a_caller_without_admin_rights_learns_no_server_that_waits() {
    let (gw, _port, _browser) = sharing_a_port().await;
    Gw::link(&gw.start_named(&gw.session(), FIRST).await);

    let Reply { status, body, .. } = gw.start_named(&Who::Standard, SECOND).await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.contains(FIRST), "{body}");
}
