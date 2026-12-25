// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `ContextForge`'s export and database, case by case.

mod common;
use common::{Setup, dump, move_it, try_move};
use gateway_migrate::model::Product::ContextForge;
use gateway_migrate::values::Secret;

const EXPORT: &str = r#"{
  "version": "2025-03-26", "contextforge_version": "1.1.4", "exported_at": "2026-12-01T00:00:00Z", "exported_by": "admin",
  "entities": {
    "gateways": [
      {"id": "g1", "name": "docs", "url": "https://docs.example.com/mcp", "transport": "STREAMABLEHTTP", "auth_type": "none", "is_active": true},
      {"id": "g2", "name": "crm", "url": "https://crm.example.com/sse", "transport": "SSE", "auth_type": "bearer", "is_active": true}
    ],
    "tools": [{"name": "weather", "url": "https://api.example.com/w", "integration_type": "REST", "is_active": true}],
    "servers": [{"name": "support", "is_active": true, "tool_refs_complete": true,
      "tool_refs": [{"id": "t1", "original_name": "search", "gateway_id": "g1", "gateway_name": "docs"}]}]
  },
  "metadata": {}
}"#;

#[test]
fn a_virtual_server_becomes_a_key_with_its_tools() {
    let m = move_it(
        ContextForge,
        &[("export.json", EXPORT)],
        &[(
            "MCP_KEY_SERVER_SUPPORT",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )],
    );
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert_eq!(m.plan.names.len(), 2);
    let key = m.key_named("server-support");
    assert!(
        m.may(key, "docs", "search")
            && !m.may(key, "docs", "other")
            && !m.may(key, "crm", "search")
    );
    assert!(m.off("crm"), "its token is not in the export, so it waits");
    assert!(m.noted("weather"));
}

#[test]
fn a_damaged_export_stops_with_the_missing_field() {
    let e = try_move(
        ContextForge,
        &[("export.json", &EXPORT.replace("exported_by", "x"))],
        &Setup::default(),
    )
    .err()
    .unwrap();
    assert!(e.contains("exported_by"), "{e}");
    let e = try_move(
        ContextForge,
        &[("export.json", &EXPORT.replace("1.1.4", "3.0.0"))],
        &Setup::default(),
    )
    .err()
    .unwrap();
    assert!(e.contains("3.0.0"), "{e}");
    let e = try_move(
        ContextForge,
        &[("export.json", &EXPORT[..400])],
        &Setup::default(),
    )
    .err()
    .unwrap();
    assert!(e.contains("export.json"), "{e}");
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table of rows")]
fn teams_roles_and_limits_decide_what_a_token_reaches() {
    let hash = |k: &str| Secret::new(k).digest();
    let (ann, ben, cat, dan, gus, fay, kim) = (
        hash("ann-token"),
        hash("ben-token"),
        hash("cat-token"),
        hash("dan-token"),
        hash("gus-token"),
        hash("fay-token"),
        hash("kim-token"),
    );
    let sql = dump(&[
        (
            "gateways",
            &[
                "id",
                "name",
                "url",
                "transport",
                "auth_type",
                "enabled",
                "visibility",
                "team_id",
                "owner_email",
            ],
            &[
                &[
                    "g1",
                    "docs",
                    "https://docs.example.com/mcp",
                    "STREAMABLEHTTP",
                    "~",
                    "t",
                    "public",
                    "~",
                    "x@example.com",
                ],
                &[
                    "g2",
                    "crm",
                    "https://crm.example.com/mcp",
                    "STREAMABLEHTTP",
                    "~",
                    "t",
                    "team",
                    "team-a",
                    "x@example.com",
                ],
            ],
        ),
        (
            "tools",
            &[
                "id",
                "original_name",
                "gateway_id",
                "enabled",
                "visibility",
                "team_id",
                "owner_email",
                "integration_type",
            ],
            &[
                &[
                    "t1",
                    "search",
                    "g1",
                    "t",
                    "public",
                    "~",
                    "x@example.com",
                    "MCP",
                ],
                &[
                    "t2",
                    "secret",
                    "g1",
                    "t",
                    "private",
                    "team-a",
                    "x@example.com",
                    "MCP",
                ],
                &[
                    "t3",
                    "lookup",
                    "g2",
                    "t",
                    "team",
                    "team-a",
                    "x@example.com",
                    "MCP",
                ],
                &[
                    "t4",
                    "paused",
                    "g1",
                    "f",
                    "public",
                    "~",
                    "x@example.com",
                    "MCP",
                ],
            ],
        ),
        (
            "servers",
            &["id", "name", "enabled", "visibility", "team_id"],
            &[&["v1", "only-lookup", "t", "team", "team-a"]],
        ),
        (
            "email_teams",
            &["id", "is_personal"],
            &[&["team-a", "f"], &["team-fay", "t"]],
        ),
        (
            "server_tool_association",
            &["server_id", "tool_id"],
            &[&["v1", "t3"]],
        ),
        (
            "email_api_tokens",
            &[
                "id",
                "user_email",
                "team_id",
                "name",
                "token_hash",
                "server_id",
                "resource_scopes",
                "ip_restrictions",
                "time_restrictions",
                "usage_limits",
                "expires_at",
                "is_active",
            ],
            &[
                &[
                    "1",
                    "ann@example.com",
                    "team-a",
                    "main",
                    &ann,
                    "~",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
                &[
                    "2",
                    "ben@example.com",
                    "~",
                    "main",
                    &ben,
                    "~",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "2030-01-01 00:00:00+00",
                    "t",
                ],
                &[
                    "3",
                    "ann@example.com",
                    "team-a",
                    "server",
                    &cat,
                    "v1",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
                &[
                    "4",
                    "ann@example.com",
                    "team-a",
                    "office",
                    &dan,
                    "~",
                    "[]",
                    "[\"10.0.0.0/8\"]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
                &[
                    "5",
                    "eve@example.com",
                    "team-a",
                    "viewer",
                    "~",
                    "~",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
                &[
                    "6",
                    "gus@example.com",
                    "team-a",
                    "main",
                    &gus,
                    "~",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
                &[
                    "7",
                    "fay@example.com",
                    "team-fay",
                    "main",
                    &fay,
                    "~",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
                &[
                    "8",
                    "kim@example.com",
                    "~",
                    "main",
                    &kim,
                    "~",
                    "[]",
                    "[]",
                    "{}",
                    "{}",
                    "~",
                    "t",
                ],
            ],
        ),
        (
            "email_users",
            &["email", "is_admin"],
            &[&["kim@example.com", "t"]],
        ),
        (
            "roles",
            &["id", "name", "permissions", "is_active"],
            &[
                &[
                    "r1",
                    "developer",
                    "[\"tools.read\", \"tools.execute\"]",
                    "t",
                ],
                &["r2", "viewer", "[\"tools.read\"]", "t"],
            ],
        ),
        (
            "user_roles",
            &["user_email", "role_id", "scope", "scope_id", "is_active"],
            &[
                &["ann@example.com", "r1", "global", "~", "t"],
                &["ben@example.com", "r1", "global", "~", "t"],
                &["eve@example.com", "r2", "global", "~", "t"],
                &["gus@example.com", "r1", "team", "team-a", "t"],
                &["fay@example.com", "r1", "team", "team-fay", "t"],
            ],
        ),
    ]);
    let m = move_it(ContextForge, &[("db.sql", &sql)], &[]);
    m.check(
        "ann-main",
        &[
            ("docs", "search", true),
            ("docs", "secret", false),
            ("docs", "paused", false),
            ("docs", "later", true),
            ("crm", "lookup", true),
        ],
    );
    m.check(
        "ben-main",
        &[
            ("docs", "search", true),
            ("docs", "secret", false),
            ("crm", "lookup", false),
            ("crm", "later", false),
        ],
    );
    m.check(
        "ann-server",
        &[
            ("crm", "lookup", true),
            ("crm", "later", false),
            ("docs", "search", false),
        ],
    );
    assert_eq!(
        m.key_named("ben-main")["expires_at"],
        "2030-01-01T00:00:00Z"
    );
    assert!(m.key(&format!("sha256:{dan}")).is_none() && m.noted("ip_restrictions"));
    assert!(m.noted("eve-viewer"));
    // A role held in a team counts at the address of a virtual server only.
    m.check(
        "gus-main",
        &[
            ("crm", "lookup", true),
            ("crm", "later", false),
            ("docs", "search", false),
        ],
    );
    // One held in the team everybody has for themselves counts nowhere.
    assert!(m.key(&format!("sha256:{fay}")).is_none() && m.noted("fay-main"));
    // Kim may have become an administrator after the token was made.
    assert!(m.key(&format!("sha256:{kim}")).is_none() && m.noted("kim-main"));
}
