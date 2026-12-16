// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! AWS secret-key rule, JSON members (MIK-11418.AWSSK.1 to .4). Members are
//! matched by NAME on decoded names and decoded values, so quoted keys, JSON
//! carried as text, over-cap leaves and escapes in names and values are exact
//! with no pattern over serialized bytes. A member whose value is not exactly
//! 40 characters of the class falls through to the existing generic member
//! rule, unchanged.

use serde_json::{Value, json};

use super::REDACTED;
use super::awssk_fixtures::{ALIASES, fired, scan, value};

/// The three carriers of `{name: v}`: a parsed value, JSON carried as text, and
/// the same text as an over-cap leaf.
fn carriers(name: &str, v: Value) -> Vec<(&'static str, Value)> {
    let doc = json!({ name: v.clone() });
    let big = json!({ name: v, "pad": "x".repeat((1 << 20) + 1024) });
    vec![
        ("parsed", doc.clone()),
        ("json_text", json!(doc.to_string())),
        ("over_cap", json!(big.to_string())),
    ]
}

fn assert_member_blocks(name: &str, secret: &str) {
    for (form, leaf) in carriers(name, json!(secret)) {
        let (found, out) = scan(&leaf);
        assert!(fired(&found), "{name} {form}: {found:?}");
        let shown = out.to_string();
        assert!(!shown.contains(secret), "{name} {form}: value kept");
        assert!(shown.contains(REDACTED), "{name} {form}: no marker");
    }
}

#[test]
fn every_alias_as_a_member_blocks_in_every_carrier() {
    for alias in ALIASES {
        for name in [alias.to_owned(), alias.to_ascii_uppercase()] {
            assert_member_blocks(&name, &value(1));
        }
    }
    for camel in [
        "SecretAccessKey",
        "secretAccessKey",
        "AwsSecretKey",
        "awsSecretAccessKey",
    ] {
        assert_member_blocks(camel, &value(2));
    }
}

/// Under the cap, a glued lower-case alias has no family in the generic name
/// list; the shared alias check must still let the member classifier see it.
#[test]
fn a_glued_lower_case_alias_as_a_member_under_the_cap_blocks() {
    assert_member_blocks("secretaccesskey", &value(3));
    assert_member_blocks("awssecretkey", &value(4));
}

#[test]
fn a_member_name_ending_in_an_alias_after_a_separator_blocks() {
    for prefix in ["PROD_", "TF_VAR_", "my-", "app."] {
        assert_member_blocks(&format!("{prefix}aws_secret_access_key"), &value(5));
        assert_member_blocks(&format!("{prefix}secret-access-key"), &value(6));
    }
}

#[test]
fn a_member_name_glued_in_front_or_continued_after_does_not_block() {
    for name in [
        "xsecretaccesskey",
        "9awssecretkey",
        "secretaccesskeys",
        "secretaccesskey2",
    ] {
        for (form, leaf) in carriers(name, json!(value(7))) {
            let (found, out) = scan(&leaf);
            assert!(!fired(&found), "{name} {form}: {found:?}");
            assert_eq!(out, leaf, "{name} {form}: changed");
        }
    }
}

/// A member whose NAME holds an escaped character and whose VALUE holds an
/// escaped slash: members are decoded, so this must block in the parsed
/// document, in JSON carried as text and in an over-cap leaf.
#[test]
fn an_escaped_name_and_an_escaped_slash_value_block_as_members() {
    let secret = format!("{}/{}", &value(8)[..20], &value(8)[21..]);
    let raw = |extra: &str| {
        format!(
            "{{\"aws\\u005fsecret_access_key\":\"{}\"{extra}}}",
            secret.replace('/', "\\/")
        )
    };
    let parsed: Value = serde_json::from_str(&raw("")).expect("valid json");
    let big = raw(&format!(",\"pad\":\"{}\"", "x".repeat((1 << 20) + 1024)));
    for (form, leaf) in [
        ("parsed", parsed),
        ("json_text", json!(raw(""))),
        ("over_cap", json!(big)),
    ] {
        let (found, out) = scan(&leaf);
        assert!(fired(&found), "{form}: {found:?}");
        assert!(!out.to_string().contains(&secret), "{form}: value kept");
    }
}
