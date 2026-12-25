// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The fetch with a real node and npm, against the fake registry: a cold
//! fetch and an offline run (FETCH.5), and what a package may not do or bring
//! along while it is fetched (FETCH.3).
//!
//! `PREVIEW_ROWS_NPX` lists the `npx` files to use, `:` between them, one for
//! each supported layout this Mac has. The first serves every row, and the
//! cold fetch runs with each. On CI an empty list fails the rows.

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};

use super::super::super::fetch_registry::{
    GIT_SOURCE, Package, Registry, depending_on, lifecycle_scripts, script_package,
};
use super::super::super::node;
use super::*;

/// An MCP server of one file. Its answer to `initialize` says whether it
/// could connect to the port in its first argument, whether an install script
/// left the marker, and which of the files in its other arguments it can read.
const SERVER: &str = "
const fs = require('fs'), net = require('net'), rl = require('readline');
const [port, ...files] = process.argv.slice(2);
const readable = f => { try { fs.readFileSync(f); return true } catch { return false } };
rl.createInterface({ input: process.stdin }).once('line', line => {
  const { id } = JSON.parse(line);
  const answer = network => {
    const serverInfo = { name: 'fake', version: '1', network,
      marker: fs.existsSync(process.env.HOME + '/script-marker'), read: files.filter(readable) };
    console.log(JSON.stringify({ jsonrpc: '2.0', id,
      result: { protocolVersion: '2025-06-18', capabilities: {}, serverInfo } }));
  };
  net.connect(Number(port), '127.0.0.1')
    .on('connect', () => answer('open')).on('error', e => answer(e.code));
});
";

/// The `npx` files this Mac offers; none where the rows may be skipped.
fn npxs() -> Vec<PathBuf> {
    let listed = std::env::var_os("PREVIEW_ROWS_NPX").unwrap_or_default();
    let named: Vec<PathBuf> = std::env::split_paths(&listed)
        .filter(|npx| !npx.as_os_str().is_empty())
        .collect();
    for npx in &named {
        assert!(npx.exists(), "PREVIEW_ROWS_NPX: no {}", npx.display());
    }
    if named.is_empty() {
        // Says it was skipped, or fails where the rows are required.
        let _ = given("PREVIEW_ROWS_NPX");
    }
    named
}

/// `name`, whose bin is node running `code`; `more` adds manifest fields.
fn package(name: &'static str, code: &str, more: &serde_json::Value) -> Package {
    let mut package = script_package(name, format!("#!/usr/bin/env node\n{code}").as_bytes());
    for (field, value) in more.as_object().expect("manifest fields") {
        package.manifest[field] = value.clone();
    }
    package
}

/// `npx args` with `fake` in the registry, whose CA is the bundle. Whatever
/// the answer, npm did ask this registry, and no connection to it is left.
async fn fetched(rig: &Rig, npx: &Path, args: &[&str], fake: Package) -> Result<Started, Refusal> {
    let registry = Registry::start(vec![fake], "macOS fetch rows CA").await;
    let folder = tempfile::tempdir().expect("a folder");
    let bundle = folder.path().join("bundle.pem");
    std::fs::write(&bundle, &registry.ca_pem).expect("the bundle");
    let bundle = Some(bundle.into_os_string());
    let started = rig.start(npx, args, registry.port, bundle, host_scan).await;
    let asked = tokio::time::timeout(SOON, registry.first_request()).await;
    assert!(asked.is_ok(), "npm never asked the registry: {started:?}");
    until("closed registry connections", || {
        (registry.open_connections() == 0).then_some(())
    })
    .await;
    started
}

/// What the run's server says about itself when it is initialized.
async fn server_info(started: &mut Started) -> serde_json::Value {
    let ask = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "row", "version": "1"},
    }});
    let sent = started.stdin.write_all(format!("{ask}\n").as_bytes()).await;
    sent.expect("ask");
    let mut lines = BufReader::new(&mut started.stdout).lines();
    let line = tokio::time::timeout(SOON, lines.next_line()).await;
    let Some(line) = line.expect("an answer in time").expect("read it") else {
        let mut said = String::new();
        let _ = started.stderr.read_to_string(&mut said).await;
        panic!("the server gave no answer: {said}");
    };
    let answer: serde_json::Value = serde_json::from_str(&line).expect("JSON");
    answer["result"]["serverInfo"].clone()
}

/// FETCH.5, FETCH.3 and npm's configuration, with every node layout given.
/// Kills "the run keeps a way out" (it cannot connect even to the proxy's own
/// open port), "install scripts run", and "denying npm's `npmrc` breaks one of
/// its steps". `PREVIEW_ROWS_NPMRC` adds files, `:` between them, that hold a
/// canary: the `npmrc` of other installed npms.
#[test]
fn a_cold_fetch_then_an_offline_run_answers_with_each_node() {
    let others = std::env::var_os("PREVIEW_ROWS_NPMRC").unwrap_or_default();
    for npx in npxs() {
        let mut files: Vec<PathBuf> = std::env::split_paths(&others)
            .filter(|file| !file.as_os_str().is_empty())
            .collect();
        on_rig(|rig| async move {
            let node = node::beside(&npx, &rig.user).expect("its node");
            files.push(node.npm_package().join("npmrc"));
            // The control: this one the server can read.
            files.push(node.npm_package().join("package.json"));
            let files: Vec<&str> = files.iter().filter_map(|f| f.to_str()).collect();
            let port = rig.front.port().to_string();
            let mut args = vec!["-y", "mcp-fake", &port];
            args.extend(&files);
            let scripts = lifecycle_scripts("touch $HOME/script-marker");
            let started = fetched(&rig, &npx, &args, package("mcp-fake", SERVER, &scripts)).await;
            let mut started = started.unwrap_or_else(|e| panic!("{}: {e}", npx.display()));
            let network = &started.isolation.network;
            assert!(
                network
                    .fetch
                    .as_deref()
                    .is_some_and(|to| to.contains("registry.npmjs.org:443"))
            );
            assert_eq!(network.run, "none");
            let server = server_info(&mut started).await;
            assert_eq!(server["network"], "EPERM", "{server}");
            assert_eq!(server["marker"], false, "{server}");
            let control = files.last().copied().unwrap_or_default();
            assert_eq!(server["read"], serde_json::json!([control]), "{server}");
            assert!(started.preview.end().await, "the end was clean");
        });
    }
}

/// The whole of FETCH.5 with nothing of the test's in it: the system's own
/// resolver, dialer, CA bundle and front fetch a published MCP server from
/// the public registry, and it answers offline.
#[test]
#[ignore = "reaches the public npm registry; run by dispatch"]
fn a_published_server_is_fetched_and_answers_offline() {
    let Some(npx) = npxs().into_iter().next() else {
        return;
    };
    on_rig(|rig| async move {
        let target = Target {
            program: npx,
            args: vec!["@modelcontextprotocol/server-everything".into()],
        };
        let order = Order::new(Instant::now() + DEADLINE, None);
        let started = start(rig.gateway.clone(), target, Vec::new(), order).await;
        let mut started = started.unwrap_or_else(|failed| panic!("{}", failed.refusal));
        let server = server_info(&mut started).await;
        assert!(server["name"].is_string(), "{server}");
        assert!(started.preview.end().await, "the end was clean");
    });
}

/// FETCH.3. Kills "a dependency from outside the registry is fetched": a git
/// one, and a `file:` one naming a folder outside the home. Each refuses the
/// fetch, at npm's first step or at the lock check, and the refusal holds no
/// word of what is in that folder.
#[test]
fn a_dependency_from_outside_the_registry_refuses_the_fetch() {
    let Some(npx) = npxs().into_iter().next() else {
        return;
    };
    let outside = tempfile::tempdir().expect("a folder outside the home");
    let manifest = r#"{"name":"from-elsewhere","version":"1.0.0","description":"canary-91c2"}"#;
    std::fs::write(outside.path().join("package.json"), manifest).expect("the canary");
    let folder = format!("file:{}", outside.path().display());
    on_rig(|rig| async move {
        for source in [GIT_SOURCE, &folder] {
            let fake = package("mcp-needs", SERVER, &depending_on(source));
            let refusal = fetched(&rig, &npx, &["mcp-needs"], fake).await;
            let said = refusal.expect_err(source).to_string();
            let at = |step: &str| said.contains(step);
            assert!(
                at("the fetch's npm install (") || at("the fetch's lock check ("),
                "{said}"
            );
            assert!(!at("canary-91c2"), "{said}");
        }
    });
}

/// FETCH.3. Kills "a `file:` dependency on a folder inside the home is let
/// through": npm may read that folder and locks it as a link, without a word,
/// so the lock check alone refuses it. The trust folder stands in for any
/// folder there, named from where npm would put the package.
#[test]
fn a_dependency_on_a_folder_in_the_home_is_refused_at_the_lock_check() {
    let Some(npx) = npxs().into_iter().next() else {
        return;
    };
    on_rig(|rig| async move {
        let source = format!("file:../../../{TRUST}");
        let fake = package("mcp-needs", SERVER, &depending_on(&source));
        let refusal = fetched(&rig, &npx, &["mcp-needs"], fake).await;
        let said = refusal.expect_err("refused").to_string();
        assert!(said.contains("the fetch's lock check ("), "{said}");
        assert_eq!(rig.previews(), Vec::<PathBuf>::new(), "the home is gone");
    });
}

/// FETCH.3. Kills "a package that needs a build gets one": its install script
/// would write the file its bin loads. The fetch leaves it unbuilt, and the
/// preview fails where that shows: the run ends naming the missing file.
#[test]
fn a_package_that_needs_a_build_fails_at_its_run_unbuilt() {
    let Some(npx) = npxs().into_iter().next() else {
        return;
    };
    on_rig(|rig| async move {
        let builds = lifecycle_scripts("echo > bin/built.js");
        let fake = package("mcp-unbuilt", "require('./built.js');", &builds);
        let started = fetched(&rig, &npx, &["mcp-unbuilt"], fake).await;
        let mut started = started.expect("the fetch itself succeeds");
        let mut said = String::new();
        let read = started.stderr.read_to_string(&mut said);
        let read = tokio::time::timeout(SOON, read).await;
        read.expect("the run ended").expect("read it");
        assert!(said.contains("Cannot find module './built.js'"), "{said}");
        let status = started.preview.wait().await.expect("its status");
        assert_eq!(status.code(), Some(1), "{said}");
        assert!(started.preview.end().await, "the end was clean");
    });
}
