// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the tool list a client loads through the gateway takes up, as the
//! catalogue behind it grows: the shipped binary, a local stand-in server
//! with 100, 1,000 and 10,000 tools, and the real `tools/list` answer. This
//! is the measured half of the first table in `docs/BENCHMARKS.md`.

#![cfg(unix)]

#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "common/journey.rs"]
#[allow(dead_code, reason = "shared harness; each journey uses a subset")]
mod journey;

use std::time::Duration;

use journey::{Gateway, MARKER, SEARCH_BOUND, Session, TOOL, Workspace, payload};
use serde_json::{Value, json};

const BACKEND: &str = "archive";
/// The administrator's token: that caller is served the most tools, so the
/// size measured here is the largest of the default HTTP setup.
const TOKEN: &str = "context-space-test-token-0123456789";
/// All the list may grow by between two catalogue sizes: two descriptions
/// say how many tools there are, so a longer number adds a few digits.
const DIGITS: usize = 16;

/// A stdio MCP server that lists what `tools.json` beside it holds. A call
/// answers the marker only for the one named tool.
const PEER: &str = r#"
dir=$(dirname "$0")
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  [ -z "$id" ] && continue
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"archive","version":"0"}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":' "$id"
      cat "$dir/tools.json"
      printf '}}\n' ;;
    *'"method":"tools/call"'*)
      case "$line" in
        *'"name":"tide_table"'*) text=tidebook-answered ;;
        *) text=another-tool ;;
      esac
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"%s"}]}}\n' "$id" "$text" ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id" ;;
  esac
done
"#;

/// `count` tools of about the size the published model assumes, the one the
/// test looks for last.
fn catalogue(count: usize) -> Vec<Value> {
    let mut tools: Vec<Value> = (1..count)
        .map(|n| {
            json!({
                "name": format!("read_record_group_{n:05}"),
                "description": format!(
                    "Read record group {n} from the archive. Returns the stored fields as text, \
                     with the time each one was written and who wrote it. A group that was closed \
                     is read from the yearly copy instead."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "record": { "type": "string", "description": "The record's own name" },
                        "fields": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Which fields to return; all of them when left out"
                        },
                        "limit": { "type": "integer", "description": "The most rows to return" }
                    },
                    "required": ["record"]
                }
            })
        })
        .collect();
    tools.push(json!({
        "name": TOOL,
        "description": "Look up the tide table for a harbour.",
        "inputSchema": { "type": "object", "properties": { "harbour": { "type": "string" } } }
    }));
    tools
}

fn write_config(ws: &Workspace, tools: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let peer = ws.root.join("peer.sh");
    std::fs::write(&peer, PEER).expect("write the peer");
    std::fs::write(ws.root.join("tools.json"), tools).expect("write the catalogue");
    let config = ws.root.join("gateway.yaml");
    std::fs::write(
        &config,
        format!(
            "server:\n  host: 127.0.0.1\nauth:\n  enabled: true\n  bearer_token: \"{TOKEN}\"\n\
             backends:\n  {BACKEND}:\n    command: \"/bin/sh {}\"\n",
            peer.display()
        ),
    )
    .expect("write the config");
    // The gateway refuses a config other users can read.
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
}

/// Search for the one named tool until the catalogue is loaded and it comes
/// first (bounded).
async fn find_the_named_tool(session: &mut Session, gateway: &Gateway, count: usize) {
    let deadline = tokio::time::Instant::now() + SEARCH_BOUND;
    loop {
        let answer = session
            .call("gateway_search_tools", json!({ "query": TOOL }))
            .await;
        let first = &answer["result"]["structuredContent"]["matches"][0];
        if first["server"] == BACKEND && first["tool"] == TOOL {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{count} tools: {TOOL} not found first within {SEARCH_BOUND:?}: {answer}\n{}",
            gateway.logs()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Bytes of the tool definitions a client loads through the gateway with
/// `count` tools behind it, once a search finds the named tool among them
/// and a call reaches it.
async fn served_bytes(count: usize, tools: &str) -> usize {
    let ws = Workspace::new();
    write_config(&ws, tools);
    let gateway = Gateway::start(&ws).await;
    let mut session = Session::open(&format!("{}/mcp", gateway.url), Some(TOKEN.to_string())).await;
    find_the_named_tool(&mut session, &gateway, count).await;
    // Before the call: a build with the `spec-preview` feature adds a called tool to the list.
    let list = session.request("tools/list", json!({})).await;

    let answer = session
        .call(
            "gateway_invoke",
            json!({ "server": BACKEND, "tool": TOOL, "arguments": { "harbour": "Oslo" } }),
        )
        .await;
    assert_eq!(
        payload(&answer)["content"][0]["text"],
        MARKER,
        "{count} tools: the named tool did not answer: {answer}\n{}",
        gateway.logs()
    );

    assert!(list["result"]["nextCursor"].is_null(), "one page: {list}");
    let tools = &list["result"]["tools"];
    let listed = tools.as_array().map(Vec::len);
    assert_eq!(listed, Some(11), "the tools the pages count: {list}");
    let served = tools.to_string();
    // The list says how many tools it stands for: all of them, no fewer.
    assert!(
        served.contains(&format!("Search {count} tools across")),
        "the whole catalogue is loaded: {served}"
    );
    served.len()
}

#[tokio::test]
async fn the_tool_list_stays_the_same_size_while_the_catalogue_grows() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("benchmarks/public_claims.json");
    let claims: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("public_claims.json"))
            .expect("valid JSON");
    let space = &claims["context_space"];
    let number = |value: &Value| {
        usize::try_from(value.as_u64().expect("a whole number")).expect("fits this machine")
    };
    let per_token = number(&space["bytes_per_token"]);
    let modeled = number(&claims["readme_token_savings"]["direct_tokens_per_tool"]);

    let mut sizes = Vec::new();
    let claimed = space["measured"].as_array().expect("measured sizes");
    for claim in claimed {
        let count = number(&claim["connected_tools"]);
        let tools = Value::Array(catalogue(count)).to_string();
        // The stand-in is no smaller or larger than the tools the model is
        // about, or the comparison would flatter one side.
        let each = tools.len() / per_token / count;
        assert!(
            each.abs_diff(modeled) <= modeled / 5,
            "{each} tokens a tool, modeled {modeled}"
        );
        let served = served_bytes(count, &tools).await;
        println!(
            "{count} tools: {} bytes (~{} tokens) listed directly, {served} bytes (~{} tokens) through the gateway",
            tools.len(),
            tools.len() / per_token,
            served / per_token
        );
        sizes.push(served);
    }

    let (least, most) = (
        *sizes.iter().min().expect("a size"),
        *sizes.iter().max().expect("a size"),
    );
    assert!(
        most - least <= DIGITS,
        "the list grew with the catalogue: {sizes:?}"
    );
    let published: Vec<usize> = claimed.iter().map(|c| number(&c["bytes"])).collect();
    // Never below what is measured, and at most a twentieth above it.
    let holds = |(bytes, claim): (&usize, &usize)| (*bytes..=bytes + bytes / 20).contains(claim);
    assert!(
        sizes.iter().zip(&published).all(holds),
        "measured {sizes:?} bytes, published {published:?}: \
         update context_space.measured and docs/BENCHMARKS.md"
    );
}
