// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `LiteLLM`'s files, case by case.

mod common;
use common::{Setup, dump, move_it, try_move};
use gateway_migrate::model::Product::LiteLlm;
use gateway_migrate::values::Secret;

const CONFIG: &str = r#"
model_list:
- model_name: m
  litellm_params: {model: any}
general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
mcp_servers:
  deepwiki:
    url: https://mcp.deepwiki.com/mcp
    transport: http
    allowed_tools: [ask, read, secret_one]
    disallowed_tools: [secret_one]
  zapier:
    url: https://actions.zapier.com/mcp/sk-ak-2Zx81Hq9PzLm3Rt7Vb5Nc4/sse
    auth_type: bearer_token
    auth_value: zap-very-secret-value-0001
  empty_list:
    transport: stdio
    command: npx
    args: ["-y", "x-mcp", "--api-key", "arg-very-secret-0002"]
    allowed_tools: []
"#;

#[test]
fn a_config_alone_carries_servers_and_tool_lists() {
    let m = move_it(
        LiteLlm,
        &[("config.yaml", CONFIG)],
        &[("LITELLM_MASTER_KEY", "sk-1234567890-master-key")],
    );
    assert_eq!(m.plan.gained, Vec::<String>::new());
    // An address is written as it is, so one with a secret in it is not.
    assert_eq!(m.plan.names.len(), 2, "{}", m.everything());
    assert!(m.noted("its address holds a secret"));
    let key = m
        .key(&common::digest("sk-1234567890-master-key"))
        .unwrap_or_else(|| panic!("{}", m.everything()));
    assert!(m.may(key, "deepwiki", "ask"));
    assert!(
        !m.may(key, "deepwiki", "secret_one"),
        "a denied tool stays denied"
    );
    assert!(
        !m.may(key, "deepwiki", "later"),
        "a tool nobody allowed stays shut"
    );
    assert!(
        m.may(key, "empty_list", "later"),
        "an empty list restricts nothing"
    );
    let all = m.everything();
    for secret in [
        "zap-very-secret-value-0001",
        "arg-very-secret-0002",
        "sk-1234567890-master-key",
        "2Zx81Hq9PzLm3Rt7Vb5Nc4",
    ] {
        assert!(!all.contains(secret), "{secret} is written in clear");
    }
    assert!(m.noted("model"));
}

#[test]
fn keys_and_teams_narrow_each_other() {
    let ada = Secret::new("sk-ada-long-enough-key").digest();
    let di = Secret::new("sk-di-long-enough-key-").digest();
    let bo = Secret::new("sk-bo-long-enough-key-").digest();
    let cy = Secret::new("sk-cy-long-enough-key-").digest();
    let sql = dump(&[
        (
            "\"LiteLLM_ObjectPermissionTable\"",
            &[
                "object_permission_id",
                "mcp_servers",
                "mcp_access_groups",
                "mcp_tool_permissions",
            ],
            &[
                &[
                    "p-key",
                    "{deepwiki,zapier}",
                    "{}",
                    "{\"deepwiki\": [\"ask\"]}",
                ],
                &["p-team", "{deepwiki}", "{}", "{}"],
                &["p-none", "{no-mcp-servers}", "{}", "{}"],
            ],
        ),
        (
            "\"LiteLLM_TeamTable\"",
            &[
                "team_id",
                "team_alias",
                "object_permission_id",
                "blocked",
                "rpm_limit",
            ],
            &[&["t1", "core", "p-team", "f", "50"]],
        ),
        (
            "\"LiteLLM_VerificationToken\"",
            &[
                "token",
                "key_alias",
                "team_id",
                "object_permission_id",
                "rpm_limit",
                "expires",
                "blocked",
            ],
            &[
                &[&ada, "ada", "t1", "p-key", "30", "~", "~"],
                &[&di, "di", "t1", "p-key", "30", "~", "~"],
                &[&bo, "bo", "~", "p-none", "~", "~", "~"],
                &[&cy, "cy", "~", "p-key", "~", "2020-01-01 00:00:00", "~"],
            ],
        ),
    ]);
    let m = move_it(LiteLlm, &[("config.yaml", CONFIG), ("db.sql", &sql)], &[]);
    m.check(
        "ada",
        &[
            ("deepwiki", "ask", true),
            ("deepwiki", "read", false),
            ("zapier", "x", false),
            ("empty_list", "x", false),
        ],
    );
    assert_eq!(m.key_named("ada")["key_sha256"], format!("sha256:{ada}"));
    // Two keys share the 50 calls a minute of their team.
    assert_eq!(m.key_named("ada")["rate_limit"], 25);
    for gone in [&bo, &cy] {
        if let Some(key) = m.key(&format!("sha256:{gone}")) {
            assert!(!m.may(key, "deepwiki", "ask"));
        }
    }
}

#[test]
fn a_cut_off_dump_stops_the_move() {
    let sql = dump(&[("\"LiteLLM_VerificationToken\"", &["token"], &[&["abc"]])]);
    let cut = &sql[..sql.find("\\.").unwrap()];
    let e = try_move(
        LiteLlm,
        &[("config.yaml", CONFIG), ("db.sql", cut)],
        &Setup::default(),
    )
    .err()
    .unwrap();
    assert!(e.contains("db.sql"), "{e}");
}

#[test]
fn a_team_with_more_keys_than_calls_gets_none() {
    let digests: Vec<String> = (0..3)
        .map(|i| Secret::new(format!("sk-number-{i}-long-enough")).digest())
        .collect();
    let keys: Vec<Vec<&str>> = digests
        .iter()
        .zip(["a", "b", "c"])
        .map(|(d, n)| vec![d.as_str(), n, "t1", "p"])
        .collect();
    let keys: Vec<&[&str]> = keys.iter().map(Vec::as_slice).collect();
    let sql = dump(&[
        (
            "\"LiteLLM_ObjectPermissionTable\"",
            &["object_permission_id", "mcp_servers"],
            &[&["p", "{deepwiki}"]],
        ),
        (
            "\"LiteLLM_TeamTable\"",
            &["team_id", "object_permission_id", "rpm_limit"],
            &[&["t1", "p", "2"]],
        ),
        (
            "\"LiteLLM_VerificationToken\"",
            &["token", "key_alias", "team_id", "object_permission_id"],
            &keys,
        ),
    ]);
    let m = move_it(LiteLlm, &[("config.yaml", CONFIG), ("db.sql", &sql)], &[]);
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert!(m.noted("below one call a minute"));
    for d in &digests {
        if let Some(key) = m.key(&format!("sha256:{d}")) {
            assert!(!m.may(key, "deepwiki", "ask"));
        }
    }
}
