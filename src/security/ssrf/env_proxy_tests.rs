// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use reqwest::dns::Resolve;

use super::EnvProxies;
use crate::security::ssrf::{DestinationPolicy, PinningResolver, SystemResolver};

fn proxies(values: &[&str]) -> EnvProxies {
    EnvProxies::from_values(values.iter().map(ToString::to_string))
}

#[test]
fn only_a_connection_to_a_proxy_is_taken_for_one() {
    let proxies = proxies(&[
        "http://10.0.0.1:3128",
        "relay.example:8080",
        "socks5h://[::1]",
        "",
    ]);
    for (peer, may_be) in [
        ("10.0.0.1:3128", true),
        ("10.0.0.1:443", false),
        ("10.0.0.2:3128", false),
        ("192.0.2.7:8080", true),
        ("[::1]:1080", true),
        ("[::1]:443", false),
    ] {
        assert_eq!(proxies.may_be(peer.parse().unwrap()), may_be, "{peer}");
    }
    assert_eq!(proxies.names(), ["relay.example"]);
    assert!(proxies.names_host("RELAY.example"));
    assert!(!proxies.names_host("[::1]"));
    assert!(!proxies.names_host("10.0.0.1"));
    assert!(!proxies.names_host("auth.example"));
}

/// A proxy on this machine is reached under `Public`; no other name that
/// leads here is.
#[tokio::test]
async fn a_proxy_is_reached_by_name_wherever_it_is() {
    for (proxy, reached) in [("LOCALHOST", true), ("relay.example", false)] {
        let resolver = PinningResolver::new(SystemResolver)
            .with_policy(DestinationPolicy::Public)
            .with_proxies(vec![proxy.to_string()]);
        let found = resolver.resolve("localhost".parse().unwrap()).await;
        assert_eq!(found.is_ok(), reached, "{proxy}");
    }
}
