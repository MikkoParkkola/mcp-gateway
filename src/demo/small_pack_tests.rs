// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A hand-made tool, its reviewed entry, and a backend that runs it against a
//! local https server. Each row brings its own host: the rate limits are one
//! map for the whole process.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::json;

use super::check::{Demo, Refusal};
use super::manifest::{Entry, Manifest};
use crate::capability::{CapabilityBackend, CapabilityDefinition, CapabilityExecutor};

pub(crate) const TOOL: &str = "demo_item";

/// The good tool on `host`: one path value, one free and one fixed query part,
/// one fixed header, a credit and the place in the answer it needs.
pub(crate) fn tool(host: &str) -> String {
    r#"fulcrum: "1.0"
name: demo_item
description: Reads one item of the example catalogue.
attribution: "Source: Example Catalogue, CC BY 4.0"
schema:
  input:
    type: object
    properties:
      id:
        type: string
      q:
        type: string
  output:
    type: object
    properties:
      attribution:
        type: string
metadata:
  read_only: true
providers:
  primary:
    service: rest
    timeout: 15
    rate_limit:
      interval_ms: 60000
    config:
      base_url: https://HOST
      path: /items/{id}
      method: GET
      headers:
        Digitraffic-User: mcp-gateway-demo
      params:
        q: "{q}"
        format: json
"#
    .replace("HOST", host)
}

/// [`tool`] with `from` replaced by `to`, which must be there.
pub(super) fn changed(host: &str, from: &str, to: &str) -> String {
    let good = tool(host);
    assert!(good.contains(from), "the good tool holds {from:?}");
    good.replacen(from, to, 1)
}

pub(crate) fn parsed(text: &str) -> CapabilityDefinition {
    crate::capability::parse_capability(text).expect("the tool parses")
}

/// The reviewed list that holds only [`tool`] on `host`.
pub(super) fn manifest(host: &str) -> Manifest {
    manifest_of(host, &tool(host))
}

/// [`manifest`] with `text`, a form of [`tool`] that sends the same, as the
/// reviewed definition.
pub(crate) fn manifest_of(host: &str, text: &str) -> Manifest {
    let definition = serde_json::to_value(parsed(text)).expect("a tool is JSON");
    let entry = Entry {
        origin: format!("https://{host}"),
        method: "GET".to_owned(),
        path: "/items/{id}".to_owned(),
        query: vec!["q".to_owned()],
        fixed_query: vec![("format".to_owned(), "json".to_owned())],
        headers: vec![("digitraffic-user".to_owned(), "mcp-gateway-demo".to_owned())],
        definition: crate::hashing::canonical_json_sha256(&definition),
        shorten: super::answer::Shorten::Allowed,
    };
    Manifest {
        entries: HashMap::from([(TOOL.to_owned(), entry)]),
    }
}

/// Sends each known name to its local server, port included; the address in
/// the request, which is what the check reads, stays the public one.
#[derive(Clone)]
struct AddressMap(HashMap<String, SocketAddr>);

impl reqwest::dns::Resolve for AddressMap {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let found = self.0.get(name.as_str()).copied();
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let addr = found.ok_or_else(|| std::io::Error::other(format!("no address: {name}")))?;
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(addr));
            Ok(addrs)
        })
    }
}

/// `tools` under `manifest`, past the load check, on the production clients.
/// `servers` names each reachable host with its port; `ca` is every server's
/// CA in one PEM text.
pub(crate) fn running(
    manifest: Manifest,
    tools: &[&str],
    servers: &[(&str, u16)],
    ca: &str,
) -> (CapabilityBackend, Arc<Demo>) {
    let (demo, _) = Demo::open(manifest, &[]).expect("an empty pack loads");
    let demo = Arc::new(demo);
    (backend(Some(Arc::clone(&demo)), tools, servers, ca), demo)
}

/// `tools` on the production clients, as [`running`]; without `demo` they are
/// ordinary tools.
pub(crate) fn backend(
    demo: Option<Arc<Demo>>,
    tools: &[&str],
    servers: &[(&str, u16)],
    ca: &str,
) -> CapabilityBackend {
    let mut executor = executor(servers, ca);
    executor.demo = demo;
    let backend = CapabilityBackend::new("demo", Arc::new(executor));
    for text in tools {
        backend
            .register_capability(parsed(text))
            .expect("registered");
    }
    backend
}

/// The production clients, sent to `servers` and trusting `ca`.
pub(crate) fn executor(servers: &[(&str, u16)], ca: &str) -> CapabilityExecutor {
    let map = AddressMap(
        servers
            .iter()
            .map(|(name, port)| {
                (
                    (*name).to_owned(),
                    SocketAddr::from(([127, 0, 0, 1], *port)),
                )
            })
            .collect(),
    );
    let ca = ca.to_owned();
    CapabilityExecutor::with_test_route(move || {
        crate::outgoing_tls::client_builder(crate::outgoing_tls::OutgoingTls::system_plus_pem(&ca))
            .expect("TLS")
            .no_proxy()
            .dns_resolver(Arc::new(map.clone()))
    })
}

/// One call of `name` with `id`.
pub(super) async fn call(
    backend: &CapabilityBackend,
    name: &str,
    id: &str,
) -> crate::Result<serde_json::Value> {
    let answer = backend
        .call_tool(name, json!({ "id": id, "q": "x" }))
        .await?;
    Ok(serde_json::to_value(answer).expect("an answer is JSON"))
}

/// Load `text` as the only tool of the pack `reviewed` describes.
pub(super) fn load(reviewed: &Manifest, text: &str) -> Result<usize, Refusal> {
    Demo::open(reviewed.clone(), &[(TOOL.to_owned(), text.to_owned())])
        .map(|(_, tools)| tools.len())
}
