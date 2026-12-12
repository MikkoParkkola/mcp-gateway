// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An identity read back from the event store names its caller but carries
//! no email trust: no verifier judged the stored address. The stored type is
//! named by path, never imported (the records pin forbids an import).

use crate::key_server::email_trust_tests::{email_rule_selects, verified};

#[test]
fn a_stored_identity_carries_no_email_trust() {
    let live = verified("bob@corp.example");
    assert!(
        email_rule_selects(&live, "bob@corp.example"),
        "the live identity is trusted"
    );
    let stored = super::records::StoredIdentity::from(&live)
        .verified()
        .expect("the stored identity names someone");
    assert!(!email_rule_selects(&stored, "bob@corp.example"));
}
