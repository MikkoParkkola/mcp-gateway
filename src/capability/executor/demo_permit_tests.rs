// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which address a demo call's rate limit is taken for.

use std::sync::Arc;

use super::CapabilityExecutor;
use crate::capability::CapabilityBackend;
use crate::demo::check::Demo;
use crate::demo::small_pack::{manifest_of, parsed, tool};

/// The request itself is checked, and spends nothing when it is refused. The
/// limit is the checked request's own: neither a host without one, nor a
/// second address beside the request, lets it through or holds it up.
#[tokio::test]
async fn a_demo_call_is_paced_by_the_address_that_was_checked() {
    let host = "checked.demo.test";
    let text = tool(host);
    let item = parsed(&text);
    let (demo, _) = Demo::open(manifest_of(host, &text), &[]).expect("an empty pack loads");
    let mut executor = CapabilityExecutor::new();
    executor.demo = Some(Arc::new(demo));
    let given = serde_json::json!({ "id": "a", "q": "x" });
    let address = format!("https://{host}/items/a?q=x&format=json");
    let mut request =
        reqwest::Request::new(reqwest::Method::GET, address.parse().expect("an address"));
    request.headers_mut().insert(
        "digitraffic-user",
        reqwest::header::HeaderValue::from_static("mcp-gateway-demo"),
    );
    let config = &item.primary_provider().expect("a provider").config;

    let refused = executor
        .permit(&item, &given, &request, &address, config)
        .expect_err("no limit covers the host yet")
        .to_string();
    assert!(refused.contains("its host has no rate limit"), "{refused}");

    // Registering the tool brings its host's limit.
    CapabilityBackend::new("demo", Arc::new(CapabilityExecutor::new()))
        .register_capability(item.clone())
        .expect("registered");

    // The reviewed tool with a request that is not its own: refused, and the
    // one permit is still there for the good request below.
    let mut stray = request.try_clone().expect("a request without a body");
    stray.url_mut().set_path("/orders/a");
    let refused = executor
        .permit(&item, &given, &stray, &address, config)
        .expect_err("another path")
        .to_string();
    assert!(
        refused.contains("the request has another path"),
        "{refused}"
    );

    let elsewhere = "https://nowhere.demo.test/items/a";
    let (paced, _) = executor
        .permit(&item, &given, &request, elsewhere, config)
        .expect("the checked host has a limit");
    assert!(paced);
}
