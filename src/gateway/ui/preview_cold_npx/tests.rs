// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! ROUTE.2: a cold `npx` preview through the route's handler. The start is
//! this system's real sandbox fetching a package from the fake registry (the
//! route's scripted-start seam carries it), so the route then runs its
//! handshake and listing over the fetched server's own pipes, offline. A host
//! that cannot run the sandbox, npx or the gateway binary skips, except where
//! `PREVIEW_SANDBOX_REQUIRED` is set, where it fails instead.

use serde_json::{Value, json};

use super::seam::{self, Scripted};
use crate::preview_sandbox::cold_npx;

/// The same server for a Mac, where a bin runs in node. A connection the
/// sandbox forbids fails with `EPERM`; one that is only not answered does not.
/// The start puts the port of a registry that is listening for `LIVE_PORT`.
#[cfg(target_os = "macos")]
const SERVER: &[u8] = br#"#!/usr/bin/env node
const answer = seen => require('readline').createInterface({ input: process.stdin }).on('line', line => {
  const { id, method } = JSON.parse(line);
  if (id === undefined) return;
  const results = {
    'initialize': { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'cold', version: '0' } },
    'tools/list': { tools: [{ name: 'cold', description: 'fetched ' + seen, inputSchema: { type: 'object' } }] },
  };
  const said = results[method] ? { result: results[method] } : { error: { code: -32601, message: 'Method not found' } };
  console.log(JSON.stringify({ jsonrpc: '2.0', id, ...said }));
});
const tried = port => new Promise(done => require('net').connect(port, '127.0.0.1')
  .on('connect', () => done('online'))
  .on('error', e => done(e.code === 'EPERM' ? 'offline' : e.code)));
Promise.all([443, LIVE_PORT].map(tried)).then(([seen, live]) => answer(seen + ', live port ' + live));
"#;

/// What [`SERVER`]'s one tool says of itself when the run is offline.
#[cfg(target_os = "macos")]
const OFFLINE: &str = "fetched offline, live port offline";
#[cfg(target_os = "linux")]
const OFFLINE: &str = "fetched offline";

/// The fetched package's bin: an MCP stdio server whose one tool says whether
/// the run phase still saw the fetch's proxy socket.
#[cfg(target_os = "linux")]
const SERVER: &[u8] = br#"#!/bin/sh
PATH=/usr/bin:/bin
seen=offline
test -e /tmp/proxy.sock && seen=proxy-socket-present
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\("[^"]*"\|[0-9][0-9]*\).*/\1/p')
  [ -z "$id" ] && continue
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"cold","version":"0"}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"cold","description":"fetched %s","inputSchema":{"type":"object"}}]}}\n' "$id" "$seen" ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id" ;;
  esac
done
"#;

/// An admin as the route's guard sees one.
fn admin() -> crate::gateway::auth::AuthenticatedClient {
    crate::gateway::auth::AuthenticatedClient {
        name: "preview-admin".into(),
        admin: true,
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
        principal: crate::gateway::auth::principal_of("preview-admin-key"),
        ..crate::gateway::auth::anonymous_client()
    }
}

/// One `POST /ui/api/previews` with `body`, straight into the handler.
async fn posted(
    state: &std::sync::Arc<crate::gateway::router::AppState>,
    body: &Value,
) -> (u16, Value) {
    use axum::extract::{Extension, Json, State};
    let request = serde_json::from_value(body.clone()).expect("preview body");
    let guard = crate::gateway::ui::guard::Guard::for_route(
        crate::gateway::ui::routes::UI_PREVIEWS,
        &axum::http::Method::POST,
        Some(admin()),
    );
    let response = crate::gateway::ui::preview::preview_backend(
        State(std::sync::Arc::clone(state)),
        Extension(state.live_config.generation()),
        guard,
        Json(request),
    )
    .await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Describe, then confirm `npx mcp-cold` through the handler, the confirmed
/// run's start being the real cold fetch of [`SERVER`]: the describe's body and
/// the run's answer, or `None` where this host skips.
async fn cold_preview() -> Option<(Value, u16, Value)> {
    let (state, _store) = crate::gateway::router::tests::audience_state(
        &crate::config::AuthConfig::default(),
        (None, None),
        |meta| meta,
    )
    .await;
    let body = json!({"name": "cold", "command": "npx mcp-cold"});
    seam::script(Scripted::host(vec![Ok(())]));
    let (status, described) = posted(&state, &body).await;
    assert_eq!(status, 202, "describe: {described}");
    let (_registry, started) = cold_npx::start(SERVER).await?;
    seam::script(Scripted::started(started));
    let mut confirmed = body;
    confirmed["confirm"] = described["confirm"].clone();
    let (status, answer) = posted(&state, &confirmed).await;
    assert_eq!(seam::started_with(), vec![(cold_npx::target(), Vec::new())]);
    Some((described, status, answer))
}

/// R3 (ROUTE.2): the confirmed preview of a package not yet on the host
/// answers 200 listing the fetched server's tool. The tool exists only in the
/// package the sandbox fetched from the fake registry, and its description
/// shows the run phase had no proxy socket left: the listing is offline.
#[cfg(tp5)]
#[tokio::test(flavor = "current_thread")]
async fn r3_a_cold_npx_preview_through_the_route_lists_the_fetched_servers_tools() {
    let Some((_, status, listed)) = cold_preview().await else {
        return;
    };
    assert_eq!(status, 200, "run: {listed}");
    let tools: Vec<(&str, &str)> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap_or_default(),
                t["description"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(tools, [("cold", OFFLINE)], "{listed}");
}

/// R15 (ROUTE.2): the same preview's isolation record names the fetch
/// network as the proxy's allowlist, and the run's as none.
#[cfg(tp5)]
#[tokio::test(flavor = "current_thread")]
async fn r15_the_route_shows_the_fetch_network_from_the_proxys_allowlist() {
    let Some((described, status, listed)) = cold_preview().await else {
        return;
    };
    assert_eq!(status, 200, "run: {listed}");
    // Drift pin: the describe's planned run network is the one applied.
    assert_eq!(
        described["preview"]["sandbox_plan"]["network"]["run"],
        listed["preview"]["isolation"]["network"]["run"],
        "{described} vs {listed}"
    );
    // The 200 keeps its shape: the plan is the describe answer's alone.
    assert!(listed["preview"].get("sandbox_plan").is_none(), "{listed}");
    assert_eq!(
        listed["preview"]["isolation"]["network"],
        json!({
            "fetch": "registry.npmjs.org:443, pypi.org:443, files.pythonhosted.org:443",
            "run": "none",
        }),
        "{listed}"
    );
}
