// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1's rows for `mcp-gateway migrate`.

use super::Exception;

pub(super) const EXCEPTIONS: &[Exception] = &[Exception {
    long: "--yes",
    leaf: "migrate",
    meaning: "Write without asking; needed when stdin is not a terminal",
    ticket: "ADR-035, proposed: a move writes and removes nothing",
}];

pub(super) const DEFAULTS: &[(&str, &str, Option<&str>)] = &[
    ("--dry-run", "migrate", Some("false")),
    ("--format", "migrate", Some("table")),
    ("--yes", "migrate", Some("false")),
];
