// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `MetaMCP`'s database and export, case by case.

mod common;
use common::{dump, move_it};
use gateway_migrate::model::Product::MetaMcp;

const PUBLIC_KEY: &str = "sk_mt_public_key_long_enough_01";
const OWN_KEY: &str = "sk_mt_ownkey_long_enough_000002";

#[allow(clippy::too_many_lines, reason = "one table of rows")]
fn database(auth: &str) -> String {
    dump(&[
        (
            "mcp_servers",
            &[
                "uuid",
                "name",
                "type",
                "command",
                "args",
                "env",
                "url",
                "bearer_token",
                "user_id",
                "headers",
            ],
            &[
                &[
                    "s1",
                    "files",
                    "STDIO",
                    "uvx",
                    "{files-mcp,/data}",
                    "{\"API_TOKEN\": \"clear-secret-value-77\"}",
                    "~",
                    "~",
                    "~",
                    "{}",
                ],
                &[
                    "s2",
                    "web",
                    "STREAMABLE_HTTP",
                    "~",
                    "{}",
                    "{}",
                    "https://web.example.com/mcp",
                    "bearer-secret-value-88",
                    "~",
                    "{}",
                ],
                &[
                    "s3",
                    "off",
                    "SSE",
                    "~",
                    "{}",
                    "{}",
                    "https://off.example.com/sse",
                    "~",
                    "~",
                    "{}",
                ],
            ],
        ),
        (
            "tools",
            &["uuid", "name", "mcp_server_uuid"],
            &[
                &["t1", "read", "s1"],
                &["t2", "wipe", "s1"],
                &["t3", "get", "s2"],
            ],
        ),
        (
            "namespaces",
            &["uuid", "name", "user_id"],
            &[&["n1", "main", "~"], &["n2", "private", "u1"]],
        ),
        (
            "endpoints",
            &[
                "uuid",
                "name",
                "namespace_uuid",
                "enable_api_key_auth",
                "enable_oauth",
                "user_id",
            ],
            &[
                &["e1", "main", "n1", auth, "f", "~"],
                &["e2", "private", "n2", "t", "f", "u1"],
            ],
        ),
        (
            "namespace_server_mappings",
            &["uuid", "namespace_uuid", "mcp_server_uuid", "status"],
            &[
                &["m1", "n1", "s1", "ACTIVE"],
                &["m2", "n1", "s3", "INACTIVE"],
                &["m3", "n2", "s2", "ACTIVE"],
            ],
        ),
        (
            "namespace_tool_mappings",
            &[
                "uuid",
                "namespace_uuid",
                "tool_uuid",
                "mcp_server_uuid",
                "status",
            ],
            &[
                &["x1", "n1", "t1", "s1", "ACTIVE"],
                &["x2", "n1", "t2", "s1", "INACTIVE"],
            ],
        ),
        (
            "api_keys",
            &["uuid", "name", "key", "user_id", "is_active"],
            &[
                &["k1", "shared", PUBLIC_KEY, "~", "t"],
                &["k2", "own", OWN_KEY, "u1", "t"],
                &["k3", "old", "sk_mt_dead_key_long_enough_03", "~", "f"],
            ],
        ),
    ])
}

#[test]
fn namespaces_and_endpoints_become_what_each_key_may_call() {
    let m = move_it(MetaMcp, &[("metamcp.sql", &database("t"))], &[]);
    m.check(
        "shared",
        &[
            ("files", "read", true),
            ("files", "wipe", false),
            ("files", "later", true),
            ("off", "x", false),
            ("web", "get", false),
        ],
    );
    m.check(
        "own",
        &[
            ("files", "wipe", false),
            ("files", "read", true),
            ("web", "get", true),
        ],
    );
    assert!(
        m.key(&common::digest("sk_mt_dead_key_long_enough_03"))
            .is_none()
    );
    assert_eq!(m.key_named("own")["key_sha256"], common::digest(OWN_KEY));
    let all = m.everything();
    for secret in [
        PUBLIC_KEY,
        OWN_KEY,
        "clear-secret-value-77",
        "bearer-secret-value-88",
    ] {
        assert!(!all.contains(secret), "{secret} is written in clear");
    }
}

#[test]
fn an_open_endpoint_opens_nothing_here_beyond_what_it_opened() {
    let m = move_it(MetaMcp, &[("metamcp.sql", &database("f"))], &[]);
    assert_eq!(m.plan.gained, Vec::<String>::new());
}

#[test]
fn a_server_export_needs_a_new_key() {
    let m = move_it(
        MetaMcp,
        &[(
            "export.json",
            r#"{"mcpServers": {"time": {"type": "stdio", "command": "uvx", "args": ["mcp-server-time"]}, "x y": {"type": "streamable_http", "url": "https://x.example.com/mcp", "bearerToken": "${X_TOKEN}"}}}"#,
        )],
        &[],
    );
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert_eq!(m.plan.names.len(), 2);
    assert!(m.plan.to_set.contains_key("X_TOKEN"), "{:?}", m.plan.to_set);
    assert!(m.off("x y"), "a server whose variable is not set waits");
}
