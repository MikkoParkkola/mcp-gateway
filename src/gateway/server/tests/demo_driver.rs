// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A demo, or an ordinary gateway with the same tools, served over in-memory
//! pipes against local https servers.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::LiveEnv;
use crate::demo::answer::Shorten;
use crate::demo::check::Demo;
use crate::demo::manifest::Manifest;
use crate::demo::run::{BACKEND, Loaded, preset};
use crate::demo::small_pack::{TOOL, backend, executor, manifest_of};
use crate::gateway::Gateway;
use crate::gateway::meta_mcp::MetaMcp;
use crate::test_wait::HANG_BOUND;

/// What every refusal of the demo's gate says.
pub(super) const REFUSED: &str = "not part of this demo";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Demo,
    Ordinary,
    /// An ordinary gateway that also keeps costs, which are off by default.
    KeepingCosts,
}

/// The protocol a client speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Era {
    Handshake,
    Modern,
}

/// One tool: its name, its host, and its file.
pub(super) type Item<'a> = (&'a str, &'a str, String);

pub(super) struct Session {
    stdin: DuplexStream,
    stdout: Lines<BufReader<DuplexStream>>,
    task: JoinHandle<crate::Result<()>>,
    pub(super) meta: Arc<MetaMcp>,
    era: Era,
    next: u64,
    _dir: Arc<tempfile::TempDir>,
}

/// The reviewed list that holds `items`.
fn reviewed(items: &[Item<'_>], shorten: Shorten) -> Manifest {
    let entries = items.iter().map(|(name, host, text)| {
        let mut entry = manifest_of(host, text).entries[TOOL].clone();
        entry.shorten = shorten;
        ((*name).to_owned(), entry)
    });
    Manifest {
        entries: entries.collect(),
    }
}

/// A served gateway of `kind` with `items`, past its start.
pub(super) async fn start(
    kind: Kind,
    era: Era,
    items: &[Item<'_>],
    servers: &[(&str, u16)],
    ca: &str,
) -> Session {
    started((kind, Shorten::Allowed), era, items, servers, ca).await
}

/// A served demo whose tools' text may not be shortened.
pub(super) async fn start_marked(
    era: Era,
    items: &[Item<'_>],
    servers: &[(&str, u16)],
    ca: &str,
) -> Session {
    started((Kind::Demo, Shorten::Forbidden), era, items, servers, ca).await
}

async fn started(
    (kind, shorten): (Kind, Shorten),
    era: Era,
    items: &[Item<'_>],
    servers: &[(&str, u16)],
    ca: &str,
) -> Session {
    let dir = crate::test_dir_keep::kept_tempdir();
    let state = dir.path().join("data");
    let config = preset(&state);
    #[cfg(feature = "cost-governance")]
    let config = {
        let mut config = config;
        if kind == Kind::KeepingCosts {
            config.cost_governance.enabled = Some(true);
        }
        config
    };
    let mut gateway = {
        let _here = super::super::test_seams::data_dir_for_constructions(state.clone());
        Gateway::new_with_env(config, Arc::new(LiveEnv::default()), None)
            .await
            .expect("the gateway is built")
            .with_data_dir(state)
    };
    if kind == Kind::Demo {
        let files: Vec<(String, String)> = items
            .iter()
            .map(|(name, _, text)| ((*name).to_owned(), text.clone()))
            .collect();
        let (list, tools) = Demo::open(reviewed(items, shorten), &files).expect("the pack loads");
        gateway = gateway.with_demo(Loaded {
            list: Arc::new(list),
            tools,
            executor: parking_lot::Mutex::new(Some(executor(servers, ca))),
        });
    }
    let reported = gateway.meta_mcp_for_test();
    let (stdin, input) = tokio::io::duplex(1 << 20);
    let (output, stdout) = tokio::io::duplex(8 << 20);
    let task = tokio::spawn(async move { gateway.run_stdio_on(input, output, None).await });
    let mut session = Session {
        stdin,
        stdout: BufReader::new(stdout).lines(),
        task,
        meta: timeout(HANG_BOUND, reported)
            .await
            .expect("the start reports")
            .expect("the start goes on"),
        era,
        next: 0,
        _dir: dir,
    };
    if era == Era::Handshake {
        let hello = json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "row", "version": "0" },
        });
        let answer = session.ask("initialize", hello).await;
        assert!(answer["result"].is_object(), "premise: {answer}");
        session
            .send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .await;
    } else {
        let answer = session.ask("server/discover", json!({})).await;
        assert!(answer["result"].is_object(), "premise: {answer}");
    }
    // The start has installed its own catalogue by now; the ordinary gateway
    // then gets the same tools, without the reviewed list.
    if kind != Kind::Demo {
        let texts: Vec<&str> = items.iter().map(|(_, _, text)| text.as_str()).collect();
        let tools = backend(None, &texts, servers, ca);
        session.meta.set_capabilities(Arc::new(tools));
    }
    session
}

impl Session {
    pub(super) async fn send(&mut self, message: &Value) {
        self.send_text(&message.to_string()).await;
    }

    pub(super) async fn send_text(&mut self, line: &str) {
        let line = format!("{line}\n");
        self.stdin
            .write_all(line.as_bytes())
            .await
            .expect("stdin accepts the line");
    }

    /// The next line on stdout, as written.
    pub(super) async fn line(&mut self) -> String {
        timeout(HANG_BOUND, self.stdout.next_line())
            .await
            .expect("a line arrives")
            .expect("stdout reads")
            .expect("stdout is open")
    }

    /// A request with the next id, in this session's protocol.
    pub(super) fn request(&mut self, method: &str, mut params: Value) -> Value {
        self.next += 1;
        if self.era == Era::Modern {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "row", "version": "0" },
            });
        }
        json!({ "jsonrpc": "2.0", "id": self.next, "method": method, "params": params })
    }

    /// `method`'s answer, as the line that carried it.
    pub(super) async fn ask_line(&mut self, method: &str, params: Value) -> String {
        let request = self.request(method, params);
        self.send(&request).await;
        loop {
            let line = self.line().await;
            let answer: Value = serde_json::from_str(&line).expect("a line is JSON");
            if answer["id"] == request["id"] {
                return line;
            }
        }
    }

    pub(super) async fn ask(&mut self, method: &str, params: Value) -> Value {
        serde_json::from_str(&self.ask_line(method, params).await).expect("a line is JSON")
    }

    /// The answer to a call of the gateway's tool `name`.
    pub(super) async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.ask(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
        .await
    }

    /// Close stdin and collect every message left, up to the session's end.
    pub(super) async fn finish(self) -> Vec<Value> {
        let Self {
            stdin,
            mut stdout,
            task,
            ..
        } = self;
        drop(stdin);
        let mut left = Vec::new();
        while let Some(line) = timeout(HANG_BOUND, stdout.next_line())
            .await
            .expect("stdout ends")
            .expect("stdout reads")
        {
            left.extend(messages(&line));
        }
        timeout(HANG_BOUND, task)
            .await
            .expect("the session ends")
            .expect("the session did not panic")
            .expect("the session ended well");
        left
    }
}

/// The messages of one line: a batch's, or the one it is.
pub(super) fn messages(line: &str) -> Vec<Value> {
    match serde_json::from_str(line).expect("a line is JSON") {
        Value::Array(many) => many,
        one => vec![one],
    }
}

/// The arguments of a call of the pack tool `name` with `id`.
pub(super) fn step(name: &str, id: &str) -> Value {
    json!({ "tool": format!("{BACKEND}:{name}"), "arguments": { "id": id, "q": "x" } })
}

/// Whether the demo's gate refused.
pub(super) fn is_refused(answer: &Value) -> bool {
    let failed = answer["error"].is_object() || answer["result"]["isError"] == true;
    failed && answer.to_string().contains(REFUSED)
}

/// Wait until `done`.
pub(super) async fn until(what: &str, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            tokio::task::yield_now().await;
        }
    };
    timeout(HANG_BOUND, wait)
        .await
        .unwrap_or_else(|_| panic!("never happened: {what}"));
}
