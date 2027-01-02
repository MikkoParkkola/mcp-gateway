// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two servers that share one fixed callback port: the second sign-in cannot
//! start while the first waits, and the answer says what to do about it.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;

use super::fixture::{Gw, Reply, Who};
use crate::backend::tests::login_window::{
    Browser, TokenEndpoint, Upstream, issuing_server_with, login_backend, spawn_call,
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

fn names_the_first(message: &str) {
    for part in [FIRST, "still waiting", "Finish or cancel", " UTC"] {
        assert!(message.contains(part), "lacks {part:?}: {message}");
    }
}

/// `POST .../{name}/{action}` with `body`, from the dashboard.
async fn post(gw: &Gw, name: &str, action: &str, body: &str) -> Reply {
    let path = format!("/ui/api/backends/{name}/{action}");
    let json = "application/json";
    gw.send(&gw.session(), "POST", &path, json, body).await
}

#[tokio::test]
async fn a_start_names_the_sign_in_that_holds_the_port() {
    let (gw, port, _browser) = sharing_a_port().await;
    let (_, attempt) = Gw::link(&gw.start_named(&gw.session(), FIRST).await);

    names_the_first(&busy(&gw.start_named(&gw.session(), SECOND).await, port));

    let cancel = format!(r#"{{"attempt_id":"{attempt}","decision":"cancel"}}"#);
    let cancelled = post(&gw, FIRST, "signin/confirm", &cancel).await;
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
    names_the_first(&busy(&gw.start_named(&gw.session(), SECOND).await, port));

    let restarted = post(&gw, FIRST, "revive", "");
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
