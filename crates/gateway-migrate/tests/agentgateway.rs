// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! agentgateway's rules, case by case.

mod common;
use common::{Setup, move_it, try_move};
use gateway_migrate::model::Product::AgentGateway;

const ALICE: &str = "alice-long-enough-key-0001";
const BOB: &str = "bobby-long-enough-key-0002";

fn config(rules: &str) -> String {
    format!(
        r#"
mcp:
  port: 3000
  policies:
    apiKey:
      mode: strict
      keys:
      - key: {ALICE}
        metadata: {{user: alice, role: admin}}
      - key: {BOB}
        metadata: {{user: bob, role: reader}}
    mcpAuthorization:
      rules:
{rules}
  targets:
  - name: files
    stdio: {{cmd: npx, args: ["-y", "files-mcp"]}}
  - name: web
    mcp: {{host: "https://web.example.com/mcp"}}
"#
    )
}

#[test]
fn an_allow_rule_shuts_everything_else() {
    let m = move_it(
        AgentGateway,
        &[(
            "config.yaml",
            &config(
                r#"      - 'mcp.tool.name == "read"'
      - 'apiKey.role == "admin" && mcp.tool.name.startsWith("write_")'"#,
            ),
        )],
        &[],
    );
    m.check(
        "alice",
        &[
            ("files", "read", true),
            ("files", "write_a", true),
            ("files", "other", false),
            ("web", "read", true),
        ],
    );
    m.check(
        "bob",
        &[
            ("files", "read", true),
            ("files", "write_a", false),
            ("web", "later", false),
        ],
    );
}

#[test]
fn a_denial_wins_and_alone_leaves_the_rest_open() {
    let m = move_it(
        AgentGateway,
        &[(
            "config.yaml",
            &config(
                r#"      - deny: 'mcp.tool.name.startsWith("drop") && apiKey.role != "admin"'"#,
            ),
        )],
        &[],
    );
    m.check(
        "alice",
        &[("files", "drop_all", true), ("files", "later", true)],
    );
    m.check(
        "bob",
        &[
            ("files", "drop_all", false),
            ("web", "drop", false),
            ("files", "later", true),
        ],
    );
}

#[test]
fn a_rule_about_one_target_stays_there() {
    let m = move_it(
        AgentGateway,
        &[(
            "config.yaml",
            &config(
                r#"      - allow: 'mcp.tool.target == "web"'
      - require: 'has(apiKey.role)'"#,
            ),
        )],
        &[],
    );
    m.check("bob", &[("files", "read", false), ("web", "read", true)]);
}

#[test]
fn what_cannot_be_worked_out_opens_nothing() {
    for rule in [
        r#"      - 'source.address == "10.0.0.1"'"#,
        r"      - 'mcp.tool.name.size() > 3'",
        r#"      - 'jwt.sub == "x"'"#,
        r#"      - deny: 'request.headers["x"] == "y"'"#,
        r"      - perhaps: 'true'",
    ] {
        let m = move_it(AgentGateway, &[("config.yaml", &config(rule))], &[]);
        assert_eq!(m.plan.gained, Vec::<String>::new());
        for key in m.plan.after["auth"]["api_keys"]
            .as_array()
            .into_iter()
            .flatten()
        {
            assert!(!m.may(key, "files", "read"), "{rule}");
        }
    }
}

#[test]
fn a_pattern_that_only_ends_alike_becomes_exact_names_or_nothing() {
    let m = move_it(
        AgentGateway,
        &[(
            "config.yaml",
            &config(r#"      - 'mcp.tool.name.endsWith("_get")'"#),
        )],
        &[],
    );
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert!(m.noted("names ending \"_get\""), "{}", m.everything());
}

#[test]
fn a_key_that_is_optional_leaves_the_door_open_and_the_report_says_so() {
    let text =
        config(r#"      - 'mcp.tool.name == "read"'"#).replace("mode: strict", "mode: optional");
    let m = move_it(AgentGateway, &[("config.yaml", &text)], &[]);
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert!(m.noted("no key"), "{:#?}", m.plan.notes);
}

#[test]
fn models_stay_behind_by_design() {
    let text = format!(
        "{}\nllm:\n  models:\n  - name: any\n",
        config("      - 'true'")
    );
    let m = move_it(AgentGateway, &[("config.yaml", &text)], &[]);
    assert!(m.noted("model routing"));
}

#[test]
fn people_by_token_need_their_provider() {
    for admins in [
        r#""admins" in jwt.groups"#,
        r#"jwt.groups.exists(g, g == "admins" || g == "owners")"#,
        r#"jwt.groups.exists(g, g in ["admins"])"#,
    ] {
        by_token(admins);
    }
}

fn by_token(admins: &str) {
    let text = r#"
binds:
- port: 3000
  listeners:
  - routes:
    - policies:
        mcpAuthentication:
          mode: strict
          issuer: https://id.example.com
          audiences: [mcp]
        mcpAuthorization:
          rules:
          - 'mcp.tool.name == "echo"'
          - '"admins" in jwt.groups && mcp.tool.name == "wipe"'
      backends:
      - mcp:
          targets:
          - name: files
            stdio: {cmd: files-mcp}
"#
    .replace(r#""admins" in jwt.groups"#, admins);
    let text = text.as_str();
    let m = move_it(AgentGateway, &[("config.yaml", text)], &[]);
    assert_eq!(m.plan.gained, Vec::<String>::new());
    let setup = Setup {
        provider: Some(("https://id.example.com", "mcp")),
        ..Setup::default()
    };
    let m = try_move(AgentGateway, &[("config.yaml", text)], &setup).unwrap();
    assert_eq!(m.plan.gained, Vec::<String>::new());
    let rules = m.plan.after["key_server"]["policies"].as_array().unwrap();
    assert_eq!(rules[0]["match"]["group"], "admins", "{rules:#?}");
    let tools = rules[0]["scopes"]["tools"].to_string();
    assert!(tools.contains("wipe") && tools.contains("echo"), "{tools}");
    assert!(
        !rules.last().unwrap()["scopes"]["tools"]
            .to_string()
            .contains("wipe")
    );
}
