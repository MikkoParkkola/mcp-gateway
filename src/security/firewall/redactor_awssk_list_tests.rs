// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! AWS secret-key rule, one alias list (MIK-11418.AWSSK.2): the test's own
//! frozen list equals the implementation's as a set, and the text rule and the
//! member classifier agree on every alias.

use std::collections::BTreeSet;

use serde_json::json;

use super::awssk::{ALIASES, name_matches};
use super::awssk_fixtures::{ALIASES as FROZEN, fired, scan, value};

#[test]
fn the_frozen_list_equals_the_implementations_as_a_set() {
    let frozen: BTreeSet<&str> = FROZEN.into_iter().collect();
    let live: BTreeSet<&str> = ALIASES.into_iter().collect();
    assert_eq!(frozen, live);
    assert_eq!(FROZEN.len(), 9);
}

#[test]
fn the_text_rule_and_the_member_classifier_agree_on_every_alias() {
    let secret = value(1);
    for alias in FROZEN {
        for name in [alias.to_owned(), alias.to_ascii_uppercase()] {
            assert!(name_matches(&name), "{name}");
            let (text, _) = scan(&json!(format!("{name}={secret}")));
            let (member, _) = scan(&json!({ name: secret.clone() }));
            assert!(fired(&text) && fired(&member), "{text:?} {member:?}");
        }
    }
}

#[test]
fn the_name_check_folds_ascii_only_and_wants_a_boundary() {
    assert!(name_matches("prod_aws_secret_key"));
    assert!(name_matches("app.SecretAccessKey"));
    assert!(!name_matches("xsecretaccesskey"));
    assert!(!name_matches("secret_key"));
    assert!(!name_matches("\u{17f}ecret_access_key"));
    assert!(!name_matches("secretaccesskey2"));
}
