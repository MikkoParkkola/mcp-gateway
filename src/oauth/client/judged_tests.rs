// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::Uri;
use axum::response::{IntoResponse, Redirect};
use reqwest::dns::Resolve;

use super::{JudgedResolver, is_refusal};
use crate::Result;
use crate::oauth::client::binding_tests::metadata_hosts;
use crate::oauth::{OAuthClient, OAuthClientConfig, TokenStorage};
use crate::security::ssrf::Reach::{self, Configured, Inside, Public};
use crate::security::ssrf::env_proxy::EnvProxies;
use crate::security::ssrf::{HostResolver, SystemResolver};

const LABELS: (&str, &str) = ("sign-in server", "fetch failed");

fn client(dir: &tempfile::TempDir, resource_url: &str) -> OAuthClient {
    OAuthClient::new(
        reqwest::Client::new(),
        "shop".to_string(),
        resource_url.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    )
}

/// A server on this machine that counts requests: `/loop` redirects to itself,
/// `/hop` to `/end`, and anything else answers.
async fn serve() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let app = axum::Router::new().fallback(move |uri: Uri| {
        count.fetch_add(1, Ordering::SeqCst);
        async move {
            match uri.path() {
                "/loop" => Redirect::temporary("/loop").into_response(),
                "/hop" => Redirect::temporary("/end").into_response(),
                _ => "{}".into_response(),
            }
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, asked)
}

#[test]
fn a_named_address_is_judged_by_level_and_scheme() {
    let dir = tempfile::tempdir().unwrap();
    let client = client(&dir, "https://shop.example/mcp");
    for (reach, url, allowed) in [
        (Public, "https://auth.example/x", true),
        (Public, "https://8.8.8.8/x", true),
        (Public, "http://auth.example/x", false),
        (Public, "https://127.0.0.1/x", false),
        (Public, "https://10.0.0.5/x", false),
        (Inside, "http://10.0.0.5/x", true),
        (Inside, "http://8.8.8.8/x", false),
        (Inside, "https://169.254.169.254/x", false),
        (Configured, "http://8.8.8.8/x", false),
        (Configured, "https://[64:ff9b::10.0.0.5]/x", false),
        (Configured, "ftp://10.0.0.5/x", false),
    ] {
        let judged = client.check_named(reach, url, "token endpoint");
        assert_eq!(judged.is_ok(), allowed, "{url} at {reach:?}");
    }
    // The values are pinned in `ssrf/destination_tests.rs`.
    for host in metadata_hosts() {
        let judged = client.check_named(Inside, &format!("http://{host}/x"), "token endpoint");
        assert!(judged.is_err(), "{host}");
    }
}

#[tokio::test]
async fn a_public_source_reaches_nothing_on_this_machine() {
    let dir = tempfile::tempdir().unwrap();
    let (base, asked) = serve().await;
    let client = client(&dir, "https://shop.example/mcp");
    for url in [base.clone(), base.replace("http:", "https:")] {
        let refused = client.fetch_document(Public, &url, LABELS).await;
        assert!(refused.is_err_and(|e| is_refusal(&e)), "{url}");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// The first request may go anywhere by https; what comes back may name only
/// what its own source can reach. Redirects are followed, but not for ever.
#[tokio::test]
async fn an_answer_narrows_what_the_next_request_may_reach() {
    let dir = tempfile::tempdir().unwrap();
    let (base, asked) = serve().await;
    let client = client(&dir, &base);
    let found = client
        .fetch_document(Configured, &format!("{base}/hop"), LABELS)
        .await;
    let (response, reach) = found.unwrap();
    assert_eq!(response.url().path(), "/end");
    assert_eq!(reach, Inside);

    asked.store(0, Ordering::SeqCst);
    let looped = client
        .fetch_document(Configured, &format!("{base}/loop"), LABELS)
        .await;
    assert!(looped.is_err_and(|e| !is_refusal(&e)));
    assert_eq!(asked.load(Ordering::SeqCst), super::MAX_HOPS + 1);
}

/// A name is judged by what it resolves to; only a proxy's name, and only by
/// https, passes unjudged.
#[tokio::test]
async fn a_name_is_judged_when_it_is_resolved() {
    for (reach, https, proxy, allowed) in [
        (Inside, false, "", true),
        (Inside, true, "", true),
        (Public, true, "", false),
        (Public, true, "localhost:3128", true),
        (Public, false, "localhost:3128", false),
    ] {
        let resolver = JudgedResolver {
            reach,
            https,
            proxies: EnvProxies::from_values(std::iter::once(proxy.to_string())),
        };
        let found = resolver.resolve("localhost".parse().unwrap()).await;
        assert_eq!(found.is_ok(), allowed, "{reach:?} {https} {proxy}");
    }
}

#[tokio::test]
async fn a_plain_http_sign_in_page_must_be_inside() {
    let dir = tempfile::tempdir().unwrap();
    let mut client = client(&dir, "https://shop.example/mcp");
    for (reach, url, allowed) in [
        (Public, "https://auth.example/login", true),
        (Public, "http://localhost/login", false),
        (Inside, "http://localhost/login", true),
        (Inside, "http://10.0.0.5/login", true),
    ] {
        client.reach = reach;
        let judged = client.check_sign_in_page(url, &SystemResolver).await;
        assert_eq!(judged.is_ok(), allowed, "{url} at {reach:?}");
    }
}

/// Answers every name with the same addresses.
struct Answers(Vec<IpAddr>);

impl HostResolver for Answers {
    fn lookup(&self, _: &str) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + '_>> {
        let found = self.0.clone();
        Box::pin(async move { Ok(found) })
    }
}

/// A plain-http page is judged by where its name leads.
#[tokio::test]
async fn the_name_of_a_plain_http_sign_in_page_must_lead_inside() {
    let dir = tempfile::tempdir().unwrap();
    let mut client = client(&dir, "https://shop.example/mcp");
    client.reach = Inside;
    for (found, allowed) in [("10.0.0.5", true), ("8.8.8.8", false)] {
        let names = Answers(vec![found.parse().unwrap()]);
        let judged = client.check_sign_in_page("http://auth.example/login", &names);
        assert_eq!(judged.await.is_ok(), allowed, "{found}");
    }
}

/// Each refusal names the backend and what to do about it.
#[tokio::test]
async fn a_refusal_says_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let (base, _) = serve().await;
    let mut client = client(&dir, "http://8.8.8.8/mcp");
    let cleartext = client.initialize().await.unwrap_err().to_string();
    let internal = client.check_named(Public, "https://10.0.0.5/x", "token endpoint");
    client.reach = Reach::Inside;
    let request = client.judged_post(&format!("{base}/loop"), "token endpoint");
    let redirected = client
        .send_judged(request.unwrap(), ("token endpoint", "Token refresh failed"))
        .await;
    for (text, advice) in [
        (cleartext, "Use the https address"),
        (internal.unwrap_err().to_string(), "by its internal address"),
        (redirected.unwrap_err().to_string(), "final address"),
    ] {
        assert!(text.contains("'shop'") && text.contains(advice), "{advice}");
    }
}

/// Set only in a process that `run_alone` started.
const ALONE: &str = "MCP_GATEWAY_TEST_JUDGED_ALONE";

/// Run the test `scenario` of this file in a process of its own with `settings`
/// and no other proxy: the client reads the proxies from its environment.
async fn run_alone(scenario: &str, settings: &[(&str, &str)]) {
    let mut nested = tokio::process::Command::new(std::env::current_exe().unwrap());
    nested
        .args([
            "--exact",
            &format!("oauth::client::judged::tests::{scenario}"),
        ])
        .env(ALONE, "1")
        .kill_on_drop(true);
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
        nested.env_remove(name).env_remove(name.to_lowercase());
    }
    nested.envs(settings.iter().copied());
    let limit = std::time::Duration::from_secs(60);
    let output = tokio::time::timeout(limit, nested.output()).await;
    let output = output.expect("it finished in time").unwrap();
    let passed = String::from_utf8_lossy(&output.stdout).contains("1 passed");
    assert!(output.status.success() && passed, "{scenario} {settings:?}");
}

/// The resolver lets the proxy's own name pass wherever it leads, so no
/// document may name it.
#[tokio::test]
async fn no_document_names_the_proxy() {
    let proxy = ("HTTPS_PROXY", "http://relay.example:3128");
    run_alone("proxy_name_scenario", &[proxy]).await;
}

#[test]
fn proxy_name_scenario() {
    if std::env::var_os(ALONE).is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let client = client(&dir, "https://shop.example/mcp");
    for (reach, url, allowed) in [
        (Public, "https://auth.example/x", true),
        (Public, "https://relay.example/x", false),
        (Inside, "https://RELAY.example/x", false),
        (Configured, "https://relay.example/x", true),
    ] {
        let judged = client.check_named(reach, url, "token endpoint");
        assert_eq!(judged.is_ok(), allowed, "{url} at {reach:?}");
    }
}

/// An answer that came through a proxy on this machine was not served on this
/// machine. Without the proxy the same answer counts as inside. Only Linux
/// takes the certificate to trust from the environment.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_answer_through_a_proxy_counts_as_public() {
    let app = axum::Router::new().fallback(|| async { "{}" });
    let (server, trusted) = crate::test_tls::https_server(app).await;
    let dir = tempfile::tempdir().unwrap();
    let trusted_file = dir.path().join("ca.pem");
    std::fs::write(&trusted_file, trusted).unwrap();
    let (proxy, tunnels) = connect_proxy().await;

    let to = (SERVER, server.as_str());
    let trust = ("SSL_CERT_FILE", trusted_file.to_str().unwrap());
    run_alone("answer_scenario", &[to, trust, (SOURCE, "Inside")]).await;
    assert_eq!(tunnels.load(Ordering::SeqCst), 0);
    let through = [to, trust, ("HTTPS_PROXY", &proxy), (SOURCE, "Public")];
    run_alone("answer_scenario", &through).await;
    assert_eq!(tunnels.load(Ordering::SeqCst), 1);
}

#[cfg(target_os = "linux")]
const SERVER: &str = "MCP_GATEWAY_TEST_JUDGED_SERVER";
#[cfg(target_os = "linux")]
const SOURCE: &str = "MCP_GATEWAY_TEST_JUDGED_SOURCE";

#[cfg(target_os = "linux")]
#[tokio::test]
async fn answer_scenario() {
    let Ok(server) = std::env::var(SERVER) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let client = client(&dir, "https://shop.example/mcp");
    let fetched = client.fetch_document(Configured, &server, LABELS).await;
    let source = fetched.map(|(_, reach)| format!("{reach:?}"));
    let expected = std::env::var(SOURCE).unwrap();
    assert!(source.is_ok_and(|source| source == expected), "{expected}");
}

/// A proxy on this machine that opens tunnels and counts them.
#[cfg(target_os = "linux")]
async fn connect_proxy() -> (String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let tunnels = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&tunnels);
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") {
                    asked.push(near.read_u8().await.unwrap());
                }
                let asked = String::from_utf8(asked).unwrap();
                let target = asked.split(' ').nth(1).unwrap();
                let mut far = tokio::net::TcpStream::connect(target).await.unwrap();
                near.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
            });
        }
    });
    (address, tunnels)
}

#[test]
fn a_folder_that_takes_no_record_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    let path = dir.path().join("gone").join("x_issuer.json");
    let text = storage.save_first(&path, "https://auth.example");
    let text = text.unwrap_err().to_string();
    assert!(text.contains(&path.display().to_string()));
    assert!(text.contains("Make the folder writable"));
}
