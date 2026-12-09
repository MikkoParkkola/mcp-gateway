// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1's table, continued: the `cap remote` leaves' rows, read with the
//! main table (kept apart for the 800-line ceiling).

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

pub(super) const RULED: &[Ruled] = &[Ruled {
    long: "--if-match",
    meaning: "The revision `cap remote show` printed, unchanged",
    signature: sig_if_match,
}];

/// The same `--file` meaning on each leaf that sends YAML.
const fn yaml_file(leaf: &'static str) -> Exception {
    Exception {
        long: "--file",
        leaf,
        meaning: "Capability YAML to send; `-` reads standard input",
        ticket: "ruled 2026-12-09: different meaning (capability YAML sent to the gateway, no default), kept",
    }
}

pub(super) const EXCEPTIONS: &[Exception] = &[
    yaml_file("cap remote create"),
    yaml_file("cap remote update"),
    yaml_file("cap remote validate"),
];

/// Each leaf's literal defaults: none of its flags has one.
pub(super) fn defaults() -> Vec<(&'static str, &'static str, Option<&'static str>)> {
    let mut rows = Vec::new();
    for leaf in LEAVES {
        for flag in ["--gateway", "--ca-cert", "--client-cert", "--client-key"] {
            rows.push((flag, leaf, None));
        }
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
    rows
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
