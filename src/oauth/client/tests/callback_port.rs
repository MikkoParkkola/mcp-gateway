// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A fixed `localhost` callback port that something else holds on one of the
//! two loopback addresses.

use crate::oauth::callback::{SuccessPage, start_callback_server_with};

/// Something else on `[::1]` would get the callbacks of a browser that opens
/// `localhost` there, so the port counts as taken.
#[tokio::test]
async fn a_fixed_localhost_port_taken_on_ipv6_is_refused() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        crate::test_wait::skip_or_fail("an IPv6 loopback address on this host");
        return;
    }
    let port = crate::test_ports::reserved_port();
    let _other = std::net::TcpListener::bind(("::1", port)).unwrap();
    let started = start_callback_server_with(
        SuccessPage::Close,
        "a-server",
        "state".into(),
        Some("localhost"),
        Some(port),
        Some("/cb"),
    )
    .await;
    let refused = started.err().expect("the callback server started");
    let ipv6 = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    assert_eq!(refused.taken, Some(ipv6));
}
