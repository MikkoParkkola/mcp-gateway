// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1's table: shared flags, exceptions, defaults.

use super::*;

#[path = "guidelines_naming_cap_remote.rs"]
mod cap_remote;
#[path = "guidelines_naming_rows.rs"]
mod rows;

/// The ruled table (N1). Each entry: the flag, its one meaning sentence, its signature; exceptions per leaf with
/// the ticket that ends them; and each leaf's literal default.
// N1's table (lead ruling 2026-11-19): visible commands only; one ruled meaning and signature per shared flag;
// per-leaf exceptions where a flag really means something else there, each with its own meaning line.
const RULED: &[Ruled] = &[
    Ruled {
        long: "--ca-cert",
        meaning: "PEM CA the gateway's server certificate must chain to; replaces the built-in roots. Without it, a config-derived URL on an mTLS listener trusts only `mtls.ca_cert`",
        signature: sig_ca_cert,
    },
    Ruled {
        long: "--ca-key",
        meaning: "Path to the CA private key file",
        signature: sig_ca_key,
    },
    Ruled {
        long: "--capabilities",
        meaning: "Root directory containing capability definitions to index",
        signature: sig_capabilities,
    },
    Ruled {
        long: "--client-cert",
        meaning: "PEM client certificate for a listener that requires one (`mtls.require_client_cert`); pair with `--client-key`",
        signature: sig_client_cert,
    },
    Ruled {
        long: "--client-key",
        meaning: "Path to the PEM private key for `--client-cert`",
        signature: sig_client_key,
    },
    Ruled {
        long: "--cn",
        meaning: "Common Name of the certificate",
        signature: sig_cn,
    },
    Ruled {
        long: "--command",
        meaning: "Shell command as a single string (alternative to trailing `-- cmd args...`)",
        signature: sig_command,
    },
    Ruled {
        long: "--config",
        meaning: "Path to the gateway configuration file (YAML)",
        signature: sig_config,
    },
    Ruled {
        long: "--context-integrity-profile",
        meaning: "Context-integrity profile attached to generated draft policy defaults",
        signature: sig_context_integrity_profile,
    },
    Ruled {
        long: "--description",
        meaning: "Human-readable description (defaults to registry description when available)",
        signature: sig_description,
    },
    Ruled {
        long: "--dry-run",
        meaning: "Show what would change without writing anything",
        signature: sig_dry_run,
    },
    Ruled {
        long: "--file",
        meaning: "Local JSON or YAML grant file",
        signature: sig_file,
    },
    Ruled {
        long: "--fix",
        meaning: "Fix the issues found, where possible",
        signature: sig_fix,
    },
    Ruled {
        long: "--force",
        meaning: "Overwrite what is already there; a full rewrite loses comments and layout",
        signature: sig_force,
    },
    Ruled {
        long: "--format",
        meaning: "Output format",
        signature: sig_format,
    },
    Ruled {
        long: "--gateway",
        meaning: "The gateway to send to, as a base URL",
        signature: sig_gateway,
    },
    Ruled {
        long: "--grant-id",
        meaning: "The grant id",
        signature: sig_grant_id,
    },
    Ruled {
        long: "--json",
        meaning: "Print one JSON document on stdout",
        signature: sig_json,
    },
    Ruled {
        long: "--kind",
        meaning: "Source format to import",
        signature: sig_kind,
    },
    Ruled {
        long: "--output",
        meaning: "Directory to write the generated files into",
        signature: sig_output,
    },
    Ruled {
        long: "--path",
        meaning: "Path to the log (default: ~/.mcp-gateway/transparency/transparency.jsonl)",
        signature: sig_path,
    },
    Ruled {
        long: "--prefix",
        meaning: "String prepended to every generated capability name (e.g. \"stripe\")",
        signature: sig_prefix,
    },
    Ruled {
        long: "--registry",
        meaning: "Registry file path (defaults to ~/.mcp-gateway/skills.json)",
        signature: sig_registry,
    },
    Ruled {
        long: "--source",
        meaning: "Where the finds come from",
        signature: sig_source,
    },
    Ruled {
        long: "--url",
        meaning: "HTTP URL for the server (streamable HTTP / SSE transport)",
        signature: sig_url,
    },
    Ruled {
        long: "--validity-days",
        meaning: "Validity period in days",
        signature: sig_validity_days,
    },
    Ruled {
        long: "--yes",
        meaning: "Remove without asking; needed when stdin is not a terminal",
        signature: sig_yes,
    },
];
const EXCEPTIONS: &[Exception] = &[
    Exception {
        long: "--command",
        leaf: "backends update",
        meaning: "Replace the backend's stdio command",
        ticket: "ruled 2026-12-07: update replaces a field; add's text describes how a new backend gets its defaults",
    },
    Exception {
        long: "--description",
        leaf: "backends update",
        meaning: "Replace the backend's description",
        ticket: "ruled 2026-12-07: update replaces a field; add's text describes how a new backend gets its defaults",
    },
    Exception {
        long: "--command",
        leaf: "backends preview",
        meaning: "Stdio command to start (run only inside the gateway's preview sandbox)",
        ticket: "ruled 2026-12-13: preview starts the command once in the gateway's sandbox, so the text says where it runs",
    },
    Exception {
        long: "--description",
        leaf: "backends preview",
        meaning: "Description of the backend",
        ticket: "ruled 2026-12-13: preview sends the description as given; there is no registry default to name",
    },
    Exception {
        long: "--url",
        leaf: "backends preview",
        meaning: "HTTP URL of the server",
        ticket: "ruled 2026-12-13: preview names no transport; the gateway picks it",
    },
    Exception {
        long: "--yes",
        leaf: "backends preview",
        meaning: "Run the preview without asking, after the gateway describes it",
        ticket: "ruled 2026-12-13: skips the consent question for the shown digest, removes nothing",
    },
    Exception {
        long: "--file",
        leaf: "cap import",
        meaning: "Gateway only: send this spec file (`-` reads standard input) instead of a URL",
        ticket: "ruled 2026-12-13: a spec sent to the gateway, not a grant file",
    },
    Exception {
        long: "--force",
        leaf: "import apply",
        meaning: "Overwrite what is already there",
        ticket: "ruled 2026-12-04: replaces draft files, never rewrites the config, so no layout warning",
    },
    Exception {
        long: "--yes",
        leaf: "remove",
        meaning: "Remove without asking; needed when stdin is not a terminal (`--force` counts too)",
        ticket: "ruled 2026-12-01: same meaning, help adds the --force note, kept",
    },
    Exception {
        long: "--yes",
        leaf: "setup wizard",
        meaning: "Skip all interactive prompts and import every discovered server",
        ticket: "ruled 2026-12-01: different meaning, kept",
    },
    Exception {
        long: "--ca-cert",
        leaf: "tls issue-server",
        meaning: "Path to the CA certificate file",
        ticket: "register 2775, ruled 2026-12-02: the issuing CA, a different meaning (design reopen)",
    },
    Exception {
        long: "--ca-cert",
        leaf: "tls issue-client",
        meaning: "Path to the CA certificate file",
        ticket: "register 2775, ruled 2026-12-02: the issuing CA, a different meaning (design reopen)",
    },
    Exception {
        long: "--cn",
        leaf: "tls init-ca",
        meaning: "Common Name of the certificate",
        ticket: "register 2775, ruled 2026-12-02: same meaning, optional with a default here",
    },
    Exception {
        long: "--config",
        leaf: "setup export",
        meaning: "Path to the gateway configuration file (YAML)",
        ticket: "register 2775, ruled 2026-12-02: same meaning, a local flag with its own default",
    },
    Exception {
        long: "--config",
        leaf: "doctor",
        meaning: "Path to the gateway configuration file (YAML)",
        ticket: "register 2775, ruled 2026-12-02: same meaning, a local optional flag (auto-detected)",
    },
    Exception {
        long: "--format",
        leaf: "cap discover",
        meaning: "Output format",
        ticket: "register 2775, ruled 2026-12-02: same meaning, a free-text value set",
    },
    Exception {
        long: "--format",
        leaf: "validate",
        meaning: "Output format",
        ticket: "register 2775, ruled 2026-12-02: same meaning, its own value set",
    },
    Exception {
        long: "--json",
        leaf: "api",
        meaning: "Emit errors as one structured JSON object on stderr. Successful responses retain the gateway's native JSON or raw bytes",
        ticket: "ruled 2026-11-19: different meaning, kept; MIK-9822.FLAG.1",
    },
    Exception {
        long: "--json",
        leaf: "list",
        meaning: "Output as JSON (codex-compatible)",
        ticket: "ruled 2026-11-19: different meaning, kept; MIK-9822.FLAG.1",
    },
    Exception {
        long: "--output",
        leaf: "init",
        meaning: "File path to write the generated configuration to",
        ticket: "register 2775, ruled 2026-12-02: a file, not a directory (design reopen)",
    },
    Exception {
        long: "--output",
        leaf: "setup wizard",
        meaning: "Path to write (or update) the gateway configuration file",
        ticket: "register 2775, ruled 2026-12-02: a file, not a directory (design reopen)",
    },
    Exception {
        long: "--shadow",
        leaf: "cap discover",
        meaning: "Emit a passive `ShadowRadar` report for servers that are NOT registered in the gateway config",
        ticket: "ruled 2026-11-19: different meaning, kept; MIK-9822.FLAG.1",
    },
    Exception {
        long: "--shadow",
        leaf: "doctor",
        meaning: "Emit operator-facing DLP/firewall regex rules for network-layer MCP detection instead of running the normal health checks",
        ticket: "ruled 2026-11-19: different meaning, kept; MIK-9822.FLAG.1",
    },
];
const DEFAULTS: &[(&str, &str, Option<&str>)] = &[
    ("--ca-cert", "dashboard-link", None),
    ("--ca-cert", "auth status", None),
    ("--ca-cert", "events dead-letters", None),
    ("--ca-cert", "api", None),
    ("--ca-cert", "audit lookup-email", None),
    ("--ca-cert", "add", None),
    ("--ca-cert", "remove", None),
    ("--ca-cert", "list", None),
    ("--ca-cert", "get", None),
    ("--ca-cert", "backends update", None),
    ("--ca-cert", "backends revive", None),
    ("--ca-cert", "registry search", None),
    ("--ca-cert", "discovery list", None),
    ("--ca-cert", "discovery adopt", None),
    ("--ca-cert", "config show", None),
    ("--ca-cert", "config reload", None),
    (
        "--ca-key",
        "tls issue-server",
        Some("/etc/mcp-gateway/tls/ca.key"),
    ),
    (
        "--ca-key",
        "tls issue-client",
        Some("/etc/mcp-gateway/tls/ca.key"),
    ),
    ("--capabilities", "cap search", Some("capabilities")),
    ("--capabilities", "cap registry-list", Some("capabilities")),
    ("--client-cert", "dashboard-link", None),
    ("--client-cert", "auth status", None),
    ("--client-cert", "events dead-letters", None),
    ("--client-cert", "api", None),
    ("--client-cert", "audit lookup-email", None),
    ("--client-cert", "add", None),
    ("--client-cert", "remove", None),
    ("--client-cert", "list", None),
    ("--client-cert", "get", None),
    ("--client-cert", "backends update", None),
    ("--client-cert", "backends revive", None),
    ("--client-cert", "registry search", None),
    ("--client-cert", "discovery list", None),
    ("--client-cert", "discovery adopt", None),
    ("--client-cert", "config show", None),
    ("--client-cert", "config reload", None),
    ("--client-key", "dashboard-link", None),
    ("--client-key", "auth status", None),
    ("--client-key", "events dead-letters", None),
    ("--client-key", "api", None),
    ("--client-key", "audit lookup-email", None),
    ("--client-key", "add", None),
    ("--client-key", "remove", None),
    ("--client-key", "list", None),
    ("--client-key", "get", None),
    ("--client-key", "backends update", None),
    ("--client-key", "backends revive", None),
    ("--client-key", "registry search", None),
    ("--client-key", "discovery list", None),
    ("--client-key", "discovery adopt", None),
    ("--client-key", "config show", None),
    ("--client-key", "config reload", None),
    ("--cn", "tls issue-server", None),
    ("--cn", "tls issue-client", None),
    ("--config", "", None),
    (
        "--context-integrity-profile",
        "import preview",
        Some("imported_tool_baseline"),
    ),
    (
        "--context-integrity-profile",
        "import apply",
        Some("imported_tool_baseline"),
    ),
    ("--dry-run", "add", Some("false")),
    ("--dry-run", "cap discover", Some("false")),
    ("--dry-run", "cap import-url", Some("false")),
    ("--dry-run", "remove", Some("false")),
    ("--dry-run", "setup wizard", Some("false")),
    ("--dry-run", "skills generate", Some("false")),
    ("--dry-run", "setup export", Some("false")),
    ("--dry-run", "upgrade", Some("false")),
    (
        "--file",
        "identity grants list",
        Some("~/.mcp-gateway/identity-grants.yaml"),
    ),
    (
        "--file",
        "identity grants grant",
        Some("~/.mcp-gateway/identity-grants.yaml"),
    ),
    (
        "--file",
        "identity grants revoke",
        Some("~/.mcp-gateway/identity-grants.yaml"),
    ),
    ("--fix", "validate", Some("false")),
    ("--fix", "doctor", Some("false")),
    ("--force", "cap discover", Some("false")),
    ("--force", "import apply", Some("false")),
    ("--force", "setup wizard", Some("false")),
    ("--force", "add", Some("false")),
    ("--force", "remove", Some("false")),
    ("--yes", "skills remove", Some("false")),
    ("--yes", "setup wizard", Some("false")),
    ("--yes", "remove", Some("false")),
    ("--format", "import preview", Some("table")),
    ("--format", "import apply", Some("table")),
    ("--format", "identity grants list", Some("table")),
    ("--format", "identity grants grant", Some("table")),
    ("--format", "identity grants revoke", Some("table")),
    ("--format", "tool invoke", Some("json")),
    ("--format", "tool list", Some("table")),
    ("--format", "tool inspect", Some("table")),
    ("--format", "doctor", Some("table")),
    ("--gateway", "stats", None),
    ("--gateway", "dashboard-link", None),
    ("--gateway", "auth status", None),
    ("--gateway", "events dead-letters", None),
    ("--gateway", "api", None),
    ("--gateway", "audit lookup-email", None),
    ("--gateway", "add", None),
    ("--gateway", "remove", None),
    ("--gateway", "list", None),
    ("--gateway", "get", None),
    ("--gateway", "backends update", None),
    ("--gateway", "backends revive", None),
    ("--gateway", "registry search", None),
    ("--gateway", "discovery list", None),
    ("--gateway", "discovery adopt", None),
    ("--gateway", "config show", None),
    ("--gateway", "config reload", None),
    ("--grant-id", "identity grants grant", None),
    ("--grant-id", "identity grants revoke", None),
    ("--json", "cap validate", Some("false")),
    ("--json", "cap list", Some("false")),
    ("--json", "cap test", Some("false")),
    ("--json", "cap search", Some("false")),
    ("--json", "cap registry-list", Some("false")),
    ("--json", "provenance verify", Some("false")),
    ("--json", "hash-key", Some("false")),
    ("--json", "stats", Some("false")),
    ("--json", "dashboard-link", Some("false")),
    ("--json", "auth status", Some("false")),
    ("--json", "skills list", Some("false")),
    ("--json", "skills search", Some("false")),
    ("--json", "skills show", Some("false")),
    ("--json", "get", Some("false")),
    ("--json", "audit verify", Some("false")),
    ("--kind", "import preview", None),
    ("--kind", "import apply", None),
    ("--path", "audit verify", None),
    ("--path", "audit show", None),
    ("--prefix", "cap import", None),
    ("--prefix", "cap import-url", None),
    ("--registry", "skills import", None),
    ("--registry", "skills list", None),
    ("--registry", "skills search", None),
    ("--registry", "skills show", None),
    ("--registry", "skills remove", None),
    ("--validity-days", "tls init-ca", Some("3650")),
    ("--validity-days", "tls issue-server", Some("365")),
    ("--validity-days", "tls issue-client", Some("1")),
    ("--output", "cap import", Some("capabilities")),
    ("--output", "cap install", Some("capabilities")),
    ("--output", "cap import-url", Some("capabilities")),
    ("--output", "import apply", Some("capability-drafts")),
    ("--output", "tls init-ca", Some("/etc/mcp-gateway/tls")),
    ("--output", "tls issue-server", Some("/etc/mcp-gateway/tls")),
    ("--output", "tls issue-client", Some(".")),
    ("--command", "add", None),
    ("--description", "add", None),
    ("--url", "add", None),
    ("--url", "backends update", None),
    ("--source", "discovery list", None),
    ("--source", "discovery adopt", None),
    // Exception leaves: N1 compares each one's default too (only the help line and signature are excepted).
    ("--command", "backends update", None),
    ("--description", "backends update", None),
    ("--command", "backends preview", None),
    ("--description", "backends preview", None),
    ("--url", "backends preview", None),
    ("--yes", "backends preview", Some("false")),
    ("--file", "cap import", None),
    ("--ca-cert", "backends preview", None),
    ("--client-cert", "backends preview", None),
    ("--client-key", "backends preview", None),
    ("--gateway", "backends preview", None),
    ("--ca-cert", "cap import", None),
    ("--client-cert", "cap import", None),
    ("--client-key", "cap import", None),
    ("--gateway", "cap import", None),
    ("--output", "init", Some("gateway.yaml")),
    ("--output", "setup wizard", Some("gateway.yaml")),
    (
        "--ca-cert",
        "tls issue-server",
        Some("/etc/mcp-gateway/tls/ca.crt"),
    ),
    (
        "--ca-cert",
        "tls issue-client",
        Some("/etc/mcp-gateway/tls/ca.crt"),
    ),
    ("--cn", "tls init-ca", Some("MCP Gateway Root CA")),
    ("--config", "setup export", Some("gateway.yaml")),
    ("--config", "doctor", None),
    ("--format", "cap discover", Some("table")),
    ("--format", "validate", Some("text")),
    ("--json", "api", Some("false")),
    ("--json", "list", Some("false")),
    ("--shadow", "cap discover", Some("false")),
    ("--shadow", "doctor", Some("false")),
];

fn sig_ca_cert() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("CA_CERT".into()),
        repeated: false,
        required: false,
        env: Some("MCP_GATEWAY_CA_CERT".into()),
        possible: vec![],
    }
}

fn sig_ca_key() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("CA_KEY".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_capabilities() -> Signature {
    Signature {
        short: Some('C'),
        takes_value: true,
        value_name: Some("CAPABILITIES".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_client_cert() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("CLIENT_CERT".into()),
        repeated: false,
        required: false,
        env: Some("MCP_GATEWAY_CLIENT_CERT".into()),
        possible: vec![],
    }
}

fn sig_client_key() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("CLIENT_KEY".into()),
        repeated: false,
        required: false,
        env: Some("MCP_GATEWAY_CLIENT_KEY".into()),
        possible: vec![],
    }
}

fn sig_output() -> Signature {
    Signature {
        short: Some('o'),
        takes_value: true,
        value_name: Some("OUTPUT".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_cn() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("CN".into()),
        repeated: false,
        required: true,
        env: None,
        possible: vec![],
    }
}

fn sig_config() -> Signature {
    Signature {
        short: Some('c'),
        takes_value: true,
        value_name: Some("CONFIG".into()),
        repeated: false,
        required: false,
        env: Some("MCP_GATEWAY_CONFIG".into()),
        possible: vec![],
    }
}

fn sig_context_integrity_profile() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("CONTEXT_INTEGRITY_PROFILE".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_dry_run() -> Signature {
    Signature {
        short: None,
        takes_value: false,
        value_name: Some("DRY_RUN".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_file() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("FILE".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_fix() -> Signature {
    Signature {
        short: None,
        takes_value: false,
        value_name: Some("FIX".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_force() -> Signature {
    Signature {
        short: None,
        takes_value: false,
        value_name: Some("FORCE".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_yes() -> Signature {
    Signature {
        short: None,
        takes_value: false,
        value_name: Some("YES".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_format() -> Signature {
    Signature {
        short: Some('f'),
        takes_value: true,
        value_name: Some("FORMAT".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec!["json".into(), "table".into(), "plain".into()],
    }
}

fn sig_gateway() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("URL".into()),
        repeated: false,
        required: false,
        env: Some("MCP_GATEWAY_URL".into()),
        possible: vec![],
    }
}

fn sig_command() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("COMMAND".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_description() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("DESCRIPTION".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_source() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("SOURCE".into()),
        repeated: false,
        required: true,
        env: None,
        possible: vec!["gateway".into()],
    }
}

fn sig_url() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("URL".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_grant_id() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("GRANT_ID".into()),
        repeated: false,
        required: true,
        env: None,
        possible: vec![],
    }
}

fn sig_json() -> Signature {
    Signature {
        short: None,
        takes_value: false,
        value_name: Some("JSON".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_kind() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("KIND".into()),
        repeated: false,
        required: true,
        env: None,
        possible: vec![
            "openapi".into(),
            "graphql".into(),
            "postman".into(),
            "oci-mcp-package".into(),
        ],
    }
}

fn sig_path() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("PATH".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_prefix() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("PREFIX".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

fn sig_registry() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("REGISTRY".into()),
        repeated: false,
        required: false,
        env: Some("MCP_GATEWAY_SKILLS_REGISTRY".into()),
        possible: vec![],
    }
}

fn sig_validity_days() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("VALIDITY_DAYS".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}
