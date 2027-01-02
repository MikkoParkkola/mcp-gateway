// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1's table, continued: the `provenance` leaves' `--trust`, read with the
//! main table (kept apart for the 800-line ceiling).

use super::*;

pub(super) const RULED: &[Ruled] = &[Ruled {
    long: "--trust",
    meaning: "JSON file holding the trusted public keys (one JWK or a JWKS)",
    signature: sig_trust,
}];

pub(super) const EXCEPTIONS: &[Exception] = &[Exception {
    long: "--trust",
    leaf: "provenance public-key",
    meaning: "Print the fingerprints of the keys in this trust file (one JWK or a JWKS) instead of the gateway's own key; needs no seed",
    ticket: "ruled 2026-12-26: same trust file; optional here; prints the fingerprints of its keys",
}];

pub(super) const DEFAULTS: &[(&str, &str, Option<&str>)] = &[
    ("--access", "cap import", Some("read-only")),
    ("--access", "cap import-url", Some("read-only")),
    ("--access", "import apply", Some("read-only")),
    ("--trust", "provenance public-key", None),
    ("--trust", "provenance verify", None),
];

fn sig_trust() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("TRUST".into()),
        repeated: false,
        required: true,
        env: None,
        possible: vec![],
    }
}
