// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A second run, a file with comments, and what was there before.

mod common;
use common::{Setup, move_it, parse, try_move};
use gateway_migrate::model::Product::{LiteLlm, MetaMcp};
use gateway_migrate::yaml_edit::edit;

const OLD: &str = "general_settings: {master_key: sk-master-key-long-enough-01}\nmcp_servers:\n  web:\n    url: https://web.example.com/mcp\n    transport: http\n    auth_type: bearer_token\n    auth_value: os.environ/WEB_TOKEN\n  wiki:\n    url: https://wiki.example.com/mcp\n    transport: http\n    allowed_tools: [ask]\n";
const NEW: &str = "# my gateway\nserver:\n  port: 39400 # keep\n\nbackends:\n  # the first one\n  web:\n    command: \"web-mcp\"\n\n# the end\n";

fn write(existing: &str, env: &[(&str, &str)]) -> (String, common::Move) {
    let setup = Setup {
        env,
        existing,
        ..Setup::default()
    };
    let m = try_move(LiteLlm, &[("config.yaml", OLD)], &setup).unwrap();
    assert_eq!(m.plan.gained, Vec::<String>::new());
    (edit(existing, &m.plan.delta, &parse).unwrap(), m)
}

#[test]
fn a_second_run_changes_nothing_and_comments_survive() {
    let (first, m) = write(NEW, &[("WEB_TOKEN", "t")]);
    assert_eq!(parse(&first).unwrap(), m.plan.after);
    for line in NEW.lines() {
        assert!(first.contains(line), "{line:?} is gone from\n{first}");
    }
    assert!(
        first.contains("web-2:"),
        "a name that is taken gets a number\n{first}"
    );
    let (second, m) = write(&first, &[("WEB_TOKEN", "t")]);
    assert!(m.plan.is_empty(), "{:#}", m.plan.delta);
    assert_eq!(second, first);
}

#[test]
fn a_server_that_waited_for_a_variable_is_switched_on_when_it_comes() {
    let (first, _) = write("", &[]);
    assert_eq!(parse(&first).unwrap()["backends"]["web"]["enabled"], false);
    let (again, m) = write(&first, &[]);
    assert!(m.plan.is_empty() && again == first);
    let (second, _) = write(&first, &[("WEB_TOKEN", "t")]);
    assert_eq!(parse(&second).unwrap()["backends"]["web"]["enabled"], true);
    let (third, m) = write(&second, &[("WEB_TOKEN", "t")]);
    assert!(m.plan.is_empty() && third == second);
    // A hand that changed the entry is left alone.
    let mine = first.replace("web.example.com", "web2.example.com");
    let (_, m) = write(&mine, &[("WEB_TOKEN", "t")]);
    assert_ne!(m.plan.after["backends"]["web"]["enabled"], true);
}

#[test]
fn keys_that_reach_every_server_would_reach_the_moved_ones() {
    let existing = format!(
        "auth:\n  enabled: true\n  api_keys:\n  - name: wide\n    key_sha256: \"{}\"\n    backends: [\"*\"]\n",
        common::digest("a-wide-key-that-was-here")
    );
    let setup = Setup {
        existing: &existing,
        ..Setup::default()
    };
    let m = try_move(LiteLlm, &[("config.yaml", OLD)], &setup).unwrap();
    assert!(
        !m.plan.gained.is_empty(),
        "the key called wide would gain two servers"
    );
    let setup = Setup {
        existing: &existing,
        reach_all: true,
        ..Setup::default()
    };
    let m = try_move(LiteLlm, &[("config.yaml", OLD)], &setup).unwrap();
    assert_eq!(m.plan.gained, Vec::<String>::new());
}

#[test]
fn an_open_gateway_with_people_moving_in_is_shut() {
    let m = move_it(LiteLlm, &[("config.yaml", OLD)], &[]);
    assert_eq!(m.plan.after["auth"]["enabled"], true);
}

#[test]
fn a_credential_over_plain_http_is_written_off() {
    let export = r#"{"mcpServers": {"a": {"type": "SSE", "url": "http://10.0.0.5:3000/sse", "bearerToken": "${T}"}, "b": {"type": "SSE", "url": "http://localhost:3000/sse", "bearerToken": "${T}"}}}"#;
    let m = move_it(MetaMcp, &[("export.json", export)], &[("T", "x")]);
    assert!(m.off("a") && !m.off("b"));
    assert!(m.noted("allow_cleartext_credentials"));
}

#[test]
fn files_that_are_not_what_they_should_be_stop() {
    for (text, word) in [
        ("a: [1, 2", "x.yaml"),
        ("just text", "mapping"),
        ("mcp_servers: 7", "mcp_servers"),
        ("{}", "LiteLLM"),
        ("mcp_servers: !ref x", "starts with !"),
    ] {
        let e = try_move(LiteLlm, &[("x.yaml", text)], &Setup::default()).err();
        let e = e.unwrap_or_else(|| panic!("{text:?} was taken"));
        assert!(e.contains(word), "{text:?}: {e}");
    }
}

/// What `mcp-gateway init` writes: a token, and tools open to all the same.
const FRESH: &str = "auth:\n  enabled: true\n  bearer_token: \"env:TOKEN\"\n  single_user: true\n  public_paths:\n    - \"/health\" # probes\n    - \"/mcp\"\n\nsecurity:\n  transparency_log:\n    enabled: true\n";

#[test]
fn a_public_door_is_shut_when_people_move_in() {
    let (text, m) = write(FRESH, &[("WEB_TOKEN", "t")]);
    assert_eq!(
        m.plan.after["auth"]["public_paths"],
        serde_json::json!(["/health"])
    );
    assert!(text.contains("- \"/health\" # probes\n") && !text.contains("- \"/mcp\""));
    assert!(m.noted("auth.bearer_token"));
    let flow = "auth: \n  enabled: true\n  public_paths: [\"/health\", \"/\"]\n";
    let (text, _) = write(flow, &[]);
    assert!(text.contains("public_paths: [\"/health\"]"), "{text}");
    let off = "auth:\n  enabled: false\nsecurity:\n  transparency_log:\n    enabled: false\n";
    let (text, m) = write(off, &[]);
    assert_eq!(
        m.plan.after["security"]["transparency_log"]["enabled"], true,
        "{text}"
    );
}

#[test]
fn a_public_door_stays_when_the_old_gateway_knew_nobody() {
    let old = "mcp:\n  port: 3000\n  targets:\n  - name: a\n    stdio: {cmd: a}\n";
    let setup = Setup {
        existing: FRESH,
        ..Setup::default()
    };
    let m = try_move(
        gateway_migrate::model::Product::AgentGateway,
        &[("config.yaml", old)],
        &setup,
    )
    .unwrap();
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert_eq!(m.plan.after["auth"]["public_paths"][1], "/mcp");
}
