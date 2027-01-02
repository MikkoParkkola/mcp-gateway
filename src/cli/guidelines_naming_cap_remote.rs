// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1's table, continued: the rows of the `cap remote` leaves and of
//! `--access`, read with the main table (kept apart for the 800-line ceiling).

use super::*;

/// The leaves `cap remote` adds.
const LEAVES: [&str; 6] = [
    "cap remote create",
    "cap remote list",
    "cap remote remove",
    "cap remote show",
    "cap remote update",
    "cap remote validate",
];

pub(super) const RULED: &[Ruled] = &[
    Ruled {
        long: "--access",
        meaning: "Whether the tools that can change data are on",
        signature: sig_access,
    },
    Ruled {
        long: "--if-match",
        meaning: "The revision `cap remote show` printed, unchanged",
        signature: sig_if_match,
    },
];

/// The same `--file` meaning on each leaf that sends YAML.
const fn yaml_file(leaf: &'static str) -> Exception {
    Exception {
        long: "--file",
        leaf,
        meaning: "Capability YAML to send; `-` reads standard input",
        ticket: "ruled 2026-12-09: different meaning (capability YAML sent to the gateway, no default), kept",
    }
}

/// `--yes` on a leaf that asks before it sends a change to the saved login's gateway.
const fn saved_login_yes(leaf: &'static str, meaning: &'static str) -> Exception {
    Exception {
        long: "--yes",
        leaf,
        meaning,
        ticket: "ruled 2026-12-18: the operator's decision that a change to the saved login's gateway asks first; --yes answers the question and removes nothing",
    }
}

/// The leaves that take `--yes` for that question, apart from `backends preview` and `cap import`.
const ASKING_LEAVES: [&str; 7] = [
    "backends revive",
    "backends update",
    "cap remote create",
    "cap remote remove",
    "cap remote update",
    "config reload",
    "discovery adopt",
];

pub(super) const EXCEPTIONS: &[Exception] = &[
    yaml_file("cap remote create"),
    yaml_file("cap remote update"),
    yaml_file("cap remote validate"),
    saved_login_yes(
        "backends revive",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "backends update",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "cap remote create",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "cap remote remove",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "cap remote update",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "config reload",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "discovery adopt",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "discovery list",
        "Send to the saved login's gateway without asking",
    ),
    saved_login_yes(
        "cap import",
        "Gateway only: send to the saved login's gateway without asking",
    ),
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
];

/// The other gateway leaves of this slice: the same four destination flags, none with a default.
const GATEWAY_LEAVES: [&str; 2] = ["backends preview", "cap import"];

/// Each leaf's literal defaults.
pub(super) fn defaults() -> Vec<(&'static str, &'static str, Option<&'static str>)> {
    let mut rows = Vec::new();
    for leaf in LEAVES.into_iter().chain(GATEWAY_LEAVES) {
        for flag in ["--gateway", "--ca-cert", "--client-cert", "--client-key"] {
            rows.push((flag, leaf, None));
        }
    }
    for (flag, leaf, default) in [
        ("--command", "backends preview", None),
        ("--description", "backends preview", None),
        ("--url", "backends preview", None),
        ("--yes", "backends preview", Some("false")),
        ("--file", "cap import", None),
    ] {
        rows.push((flag, leaf, default));
    }
    for leaf in ASKING_LEAVES
        .into_iter()
        .chain(["cap import", "discovery list"])
    {
        rows.push(("--yes", leaf, Some("false")));
    }
    for leaf in [
        "cap remote create",
        "cap remote update",
        "cap remote validate",
    ] {
        rows.push(("--file", leaf, None));
    }
    for leaf in ["cap remote update", "cap remote remove"] {
        rows.push(("--if-match", leaf, None));
    }
    for leaf in ["cap import", "cap import-url", "import apply"] {
        rows.push(("--access", leaf, Some("read-only")));
    }
    rows
}

fn sig_access() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("ACCESS".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec!["read-only".into(), "read-write".into()],
    }
}

fn sig_if_match() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("REVISION".into()),
        repeated: false,
        required: true,
        env: None,
        possible: vec![],
    }
}
