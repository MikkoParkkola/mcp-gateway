// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Programs, kits and compact results through the built binary: every call a
//! program makes meets the checks a single call meets, and nothing new is
//! there until it is turned on.
//!
//! Local only: one stdio peer that answers and writes down each call it got.

#![cfg(unix)]

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};

const BOUND: Duration = Duration::from_secs(60);
const KEY: &str = "local-test-key-for-programs-0001";
const KEY_SHA256: &str = "sha256:2143fad099785ca6d9a798417de077fcd4f13e54c35506e52f2e72d3ff00e533";
const SLOW_KEY: &str = "local-test-key-for-programs-0002";
const SLOW_KEY_SHA256: &str =
    "sha256:0f25d918834d04c3293d4e36b488c7b8a2e9fa74ea0826e4bb8c793e26a52e95";

/// `tide_table` echoes the harbour in indented JSON; `tide_secret` is denied
/// by the gateway's policy. Each `tools/call` is appended to `calls.log`.
const PEER: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  [ -z "$id" ] && continue
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"tidebook","version":"0"}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"tide_table","description":"Look up the tide table for a harbour.","inputSchema":{"type":"object","properties":{"harbour":{"type":"string"}}}},{"name":"tide_secret","description":"Read the harbour master secret log.","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*)
      printf '%s\n' "$line" >> calls.log
      harbour=$(printf '%s' "$line" | sed -n 's/.*"harbour":"\([^"]*\)".*/\1/p')
      if [ "$harbour" = Nowhere ]; then
        printf '{"jsonrpc":"2.0","id":%s,"result":{"isError":true,"content":[{"type":"text","text":"no such harbour"}]}}\n' "$id"
      else
        printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"{\\n  \\"harbour\\": \\"%s\\",\\n  \\"metres\\": 2.50\\n}"}],"structuredContent":{"harbour":"%s","metres":2.50}}}\n' "$id" "$harbour" "$harbour"
      fi ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id" ;;
  esac
done
"#;

const KIT: &str = r#"
name: tide-sum
description: Add up the tides of two harbours
jobs: ['add up the tides of (?P<one>\w+) and (?P<two>\w+)']
input_schema: {type: object, properties: {one: {type: string}, two: {type: string}}}
tools: [{tool: "tidebook:tide_table"}]
notes: The answer is in metres.
program: |
  found = call_all([("tidebook:tide_table", {"harbour": h}) for h in (args["one"], args["two"])])
  return sum(t["metres"] for t in found)
"#;

struct Gateway {
    _process: gateway_bin::Reaped,
    root: PathBuf,
    url: String,
}

impl Gateway {
    async fn start(more: &str) -> Self {
        Self::start_secured(more, "").await
    }

    /// `security` is more of the `security:` section, indented by two.
    async fn start_secured(more: &str, security: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("temp root");
        let root = tmp.path().to_path_buf();
        std::fs::write(root.join("tidebook.sh"), PEER).expect("peer");
        let kits = root.join("kits");
        std::fs::create_dir(&kits).expect("kits");
        std::fs::write(kits.join("tide-sum.yaml"), KIT).expect("kit");
        let secret = KIT
            .replace("name: tide-sum", "name: secret-tides")
            .replace("add up the tides", "add up the secret tides")
            .replace(
                "tools: [{tool: \"tidebook:tide_table\"}]",
                "tools: [{tool: \"tidebook:tide_secret\"}]",
            );
        std::fs::write(kits.join("secret-tides.yaml"), secret).expect("kit");
        let config = root.join("gateway.yaml");
        std::fs::write(
            &config,
            format!(
                "server:\n  host: 127.0.0.1\nsecurity:\n  tool_policy:\n    deny: [tide_secret]\n{security}\
                 {more}\nbackends:\n  tidebook:\n    command: /bin/sh {}\n    cwd: {}\n",
                root.join("tidebook.sh").display(),
                root.display()
            ),
        )
        .expect("config");
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let log = root.join("serve.log");
        let out = std::fs::File::create(&log).expect("serve log");
        let err = out.try_clone().expect("log handle");
        let mut command = tokio::process::Command::from(gateway_bin::command(
            &root,
            gateway_bin::Inherit::Environment,
        ));
        let child = command
            .current_dir(&root)
            .env("MCP_GATEWAY_CONFIG_DIR", root.join("gateway-state"))
            .args(["-c", "gateway.yaml", "-p", "0", "serve"])
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .kill_on_drop(true)
            .spawn()
            .expect("serve spawns");
        let mut process =
            gateway_bin::Reaped::new(child).with_teardown(gateway_bin::Teardown::DrainThenRemove);
        process.owning(tmp);
        let deadline = tokio::time::Instant::now() + BOUND;
        let url = loop {
            if let Some(port) = gateway_bin::logged_port(&log) {
                break format!("http://127.0.0.1:{port}");
            }
            let logs = || std::fs::read_to_string(&log).unwrap_or_default();
            if let Some(status) = process.child_mut().try_wait().expect("child status") {
                panic!("serve exited before ready ({status})\n{}", logs());
            }
            assert!(tokio::time::Instant::now() < deadline, "{}", logs());
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        Self {
            _process: process,
            root,
            url,
        }
    }

    /// The calls that reached the peer.
    fn reached(&self) -> Vec<String> {
        let calls = std::fs::read_to_string(self.root.join("calls.log")).unwrap_or_default();
        calls.lines().map(str::to_owned).collect()
    }

    async fn session(&self, key: Option<&str>) -> Session {
        let http = reqwest::Client::builder()
            .timeout(BOUND)
            .no_proxy()
            .build()
            .expect("an HTTP client");
        let mut session = Session {
            http,
            url: format!("{}/mcp", self.url),
            key: key.map(str::to_owned),
            id: None,
            next: 1,
        };
        let hello = json!({
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": { "name": "programs", "version": "1" }
        });
        session.request("initialize", hello).await;
        let deadline = tokio::time::Instant::now() + BOUND;
        loop {
            let found = session
                .call("gateway_search", json!({ "query": "tide_table" }))
                .await;
            if found.to_string().contains("tidebook:tide_table") {
                return session;
            }
            assert!(tokio::time::Instant::now() < deadline, "{found}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

struct Session {
    http: reqwest::Client,
    url: String,
    key: Option<String>,
    id: Option<String>,
    next: i64,
}

impl Session {
    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let mut request = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .json(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        if let Some(key) = &self.key {
            request = request.bearer_auth(key);
        }
        if let Some(id) = &self.id {
            request = request.header("mcp-session-id", id);
        }
        let response = request.send().await.expect("the gateway answers");
        if let Some(id) = response.headers().get("mcp-session-id") {
            self.id = Some(id.to_str().expect("ASCII session id").to_owned());
        }
        let text = response.text().await.expect("a body");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{method}: not JSON ({e}): {text}"))
    }

    async fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let params = json!({ "name": tool, "arguments": arguments });
        self.request("tools/call", params).await
    }

    async fn program(&mut self, program: &str) -> Value {
        self.call("gateway_execute", json!({ "program": program }))
            .await
    }
}

fn text(answer: &Value) -> &str {
    answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text: {answer}"))
}

fn result(answer: &Value) -> Value {
    let parsed: Value = serde_json::from_str(text(answer))
        .unwrap_or_else(|e| panic!("not a program's result ({e}): {answer}"));
    parsed["result"].clone()
}

const ON: &str = "code_mode:\n  enabled: true\n  programs: true\n  program_max_calls: 12\n  \
                  program_timeout: 20s\n  kits_dir: kits\nmeta_mcp:\n  compact_results: true\n";

#[tokio::test]
async fn a_program_calls_tools_under_every_check_a_single_call_meets() {
    let gateway = Gateway::start(ON).await;
    let mut mcp = gateway.session(None).await;

    // Still two tools; the second now says it takes a program.
    let list = mcp.request("tools/list", json!({})).await;
    let tools = list["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 2, "{list}");
    assert!(tools[1]["inputSchema"]["properties"]["program"].is_object());

    let two = "found = call_all([('tidebook:tide_table', {'harbour': h}) for h in ['Oslo', 'Bergen']])\n\
               return {t['harbour']: t['metres'] for t in found}";
    let answer = mcp.program(two).await;
    assert_eq!(result(&answer), json!({ "Bergen": 2.5, "Oslo": 2.5 }));
    assert_eq!(gateway.reached().len(), 2);

    // A denied tool is as absent for a program as for a single call: the same
    // words, and the tool is never reached.
    let alone = json!({ "tool": "tidebook:tide_secret", "arguments": {} });
    let alone = mcp.call("gateway_execute", alone).await;
    let why = alone["error"]["message"]
        .as_str()
        .unwrap_or_else(|| text(&alone));
    let denied =
        "try:\n    call('tidebook:tide_secret')\nexcept ToolError as e:\n    return str(e)";
    let answer = mcp.program(denied).await;
    let told = result(&answer);
    assert!(
        told.as_str().is_some_and(|told| told.contains(why)),
        "alone: {why}\nin a program: {told}"
    );
    assert_eq!(gateway.reached().len(), 2);

    // A tool's own failure, uncaught, ends the program as a tool error that
    // says what was done.
    let fails = "call('tidebook:tide_table', harbour='Oslo')\ncall('tidebook:tide_table', harbour='Nowhere')";
    let answer = mcp.program(fails).await;
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    for part in [
        "no such harbour",
        "line 2",
        "not undone: tidebook:tide_table",
    ] {
        assert!(text(&answer).contains(part), "{part}: {answer}");
    }

    // Limits: calls, endless loops, and a program inside a program.
    let before = gateway.reached().len();
    let many = "while True:\n    call('tidebook:tide_table', harbour='Oslo')";
    let answer = mcp.program(many).await;
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    assert_eq!(gateway.reached().len() - before, 12);
    let answer = mcp.program("while True:\n    pass").await;
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let nested = "return call('gateway:gateway_execute', program='return 1')";
    let answer = mcp.program(nested).await;
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let files = mcp.program("return open('gateway.yaml').read()").await;
    assert_eq!(files["result"]["isError"], true, "{files}");

    // A single call's answer: the tool's own block, once, without its spaces.
    let one = json!({ "tool": "tidebook:tide_table", "arguments": { "harbour": "Oslo" } });
    let answer = mcp.call("gateway_execute", one.clone()).await;
    assert_eq!(text(&answer), r#"{"harbour":"Oslo","metres":2.50}"#);
    assert_eq!(
        answer["result"]["content"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(answer["result"].get("structuredContent").is_none());

    // Only one thing at a time.
    let mut both = one;
    both["program"] = "return 1".into();
    let answer = mcp.call("gateway_execute", both).await;
    assert!(
        answer["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("only one of")),
        "{answer}"
    );
}

#[tokio::test]
async fn a_kit_runs_by_name_or_by_the_whole_job_for_a_caller_who_sees_its_tools() {
    let gateway = Gateway::start(ON).await;
    let mut mcp = gateway.session(None).await;
    let job = "Add up the tides of Oslo and Bergen";

    let found = mcp.call("gateway_search", json!({ "query": job })).await;
    let found: Value = serde_json::from_str(text(&found)).expect("a search answer");
    assert_eq!(found["kits"][0]["kit"], "tide-sum", "{found}");
    assert_eq!(
        found["kits"][0]["arguments"],
        json!({ "one": "Oslo", "two": "Bergen" })
    );

    let by_name = json!({ "kit": "tide-sum", "arguments": { "one": "Oslo", "two": "Bergen" } });
    let answer = mcp.call("gateway_execute", by_name).await;
    assert_eq!(result(&answer), json!(5.0), "{answer}");
    let answer = mcp.call("gateway_execute", json!({ "job": job })).await;
    assert_eq!(result(&answer), json!(5.0), "{answer}");
    let reached = gateway.reached().len();

    // More than the kit does, and a kit whose tool this caller cannot see.
    for refused in [
        json!({ "job": format!("{job}, then warn the crews") }),
        json!({ "job": "Add up the secret tides of Oslo and Bergen" }),
        json!({ "kit": "secret-tides", "arguments": { "one": "Oslo", "two": "Bergen" } }),
    ] {
        let answer = mcp.call("gateway_execute", refused.clone()).await;
        assert!(answer.get("error").is_some(), "{refused}: {answer}");
    }
    let found = mcp
        .call("gateway_search", json!({ "query": "secret tides" }))
        .await;
    assert!(!text(&found).contains("secret-tides"), "{found}");
    assert_eq!(gateway.reached().len(), reached);
}

/// The per-key rate limit and tool rules bind a program's calls, and each is
/// written to the audit log as the caller's own.
#[tokio::test]
async fn a_programs_calls_are_the_keys_own() {
    let auth = format!(
        "{ON}auth:\n  enabled: true\n  api_keys:\n    - name: ann\n      key_sha256: {key}\n      \
         backends: [tidebook]\n    - name: bob\n      key_sha256: {slow}\n      \
         backends: [tidebook]\n      rate_limit: 30\n",
        key = KEY_SHA256,
        slow = SLOW_KEY_SHA256,
    );
    let log = "  transparency_log:\n    enabled: true\n    path: audit/transparency.jsonl\n";
    let gateway = Gateway::start_secured(&auth, log).await;
    let mut ann = gateway.session(Some(KEY)).await;
    let ten = "return len(call_all([('tidebook:tide_table', {'harbour': 'H' + str(n)}) for n in range(10)]))";
    assert_eq!(result(&ann.program(ten).await), json!(10));
    // Ten records of ten calls: what one program did is not one line.
    let records = std::fs::read_to_string(gateway.root.join("audit/transparency.jsonl"))
        .expect("the transparency log");
    let mine = records.lines().filter(|r| r.contains("tide_table"));
    assert_eq!(mine.count(), 10, "{records}");

    let mut bob = gateway.session(Some(SLOW_KEY)).await;
    let mut limited = None;
    for _ in 0..6 {
        let answer = bob.program(ten).await;
        if answer["result"]["isError"] == true || answer.get("error").is_some() {
            limited = Some(answer);
            break;
        }
    }
    let limited = limited.expect("sixty calls in a minute pass a limit of thirty");
    assert!(
        limited.to_string().to_lowercase().contains("rate limit"),
        "{limited}"
    );
}

#[tokio::test]
async fn nothing_changes_until_it_is_turned_on() {
    let gateway = Gateway::start("code_mode:\n  enabled: true\n  kits_dir: kits\n").await;
    let mut mcp = gateway.session(None).await;
    let list = mcp.request("tools/list", json!({})).await;
    assert!(!list.to_string().contains("program"), "{list}");
    let answer = mcp.program("return 1").await;
    let said = answer["error"]["message"].as_str().unwrap_or_default();
    assert!(said.contains("code_mode.programs"), "{answer}");
    let found = mcp
        .call("gateway_search", json!({ "query": "add up the tides" }))
        .await;
    assert!(!text(&found).contains("tide-sum"), "{found}");
    // The answer stays the printed wrapper.
    let one = json!({ "tool": "tidebook:tide_table", "arguments": { "harbour": "Oslo" } });
    let answer = mcp.call("gateway_execute", one).await;
    assert!(text(&answer).starts_with("{\n  \"_trace_id\""), "{answer}");
}
