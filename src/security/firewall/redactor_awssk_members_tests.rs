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
use super::awssk_fixtures::{ALIASES, carriers, fired, scan, value};

fn assert_member_blocks(name: &str, secret: &str) {
    for (form, leaf) in carriers(name, &json!(secret)) {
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
        for (form, leaf) in carriers(name, &json!(value(7))) {
            let (found, out) = scan(&leaf);
            assert!(!fired(&found), "{name} {form}: {found:?}");
            assert_eq!(out, leaf, "{name} {form}: changed");
        }
    }
}

/// An alias member nested inside an object and inside an array blocks in a
/// parsed value, in JSON carried as text and in an over-cap leaf.
#[test]
fn an_alias_member_nested_in_an_object_or_an_array_blocks() {
    let secret = value(9);
    let pad = "x".repeat(super::B2_MAX_LEAF_BYTES + 1024);
    for name in ["aws_secret_access_key", "awsSecretKey", "secretaccesskey"] {
        let inner = json!({ name: &secret });
        let shapes = [
            (
                json!({ "cfg": { "deep": inner.clone() } }),
                json!({ "cfg": { "deep": inner.clone() }, "pad": &pad }),
            ),
            (json!([1, inner.clone()]), json!([1, inner.clone(), &pad])),
        ];
        for (small, big) in shapes {
            assert!(big.to_string().len() > super::B2_MAX_LEAF_BYTES);
            for (form, leaf) in [
                ("parsed", small.clone()),
                ("json_text", json!(small.to_string())),
                ("over_cap", json!(big.to_string())),
            ] {
                let (found, out) = scan(&leaf);
                assert!(fired(&found), "{name} {form}: {found:?}");
                let shown = out.to_string();
                assert!(!shown.contains(&secret), "{name} {form}: value kept");
                assert!(shown.contains(REDACTED), "{name} {form}: no marker");
            }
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
    let pad = "x".repeat(super::B2_MAX_LEAF_BYTES + 1024);
    let big = raw(&format!(",\"pad\":\"{pad}\""));
    assert!(
        big.len() > super::B2_MAX_LEAF_BYTES,
        "the leaf is under the cap"
    );
    let escaped = secret.replace('/', "\\/");
    for (form, leaf) in [
        ("parsed", parsed),
        ("json_text", json!(raw(""))),
        ("over_cap", json!(big)),
    ] {
        let (found, out) = scan(&leaf);
        assert!(fired(&found), "{form}: {found:?}");
        // Neither the decoded nor the serialized spelling survives, and the
        // member itself, read back decoded, is the marker.
        let shown = out.to_string();
        assert!(!shown.contains(&secret), "{form}: value kept");
        assert!(!shown.contains(&escaped), "{form}: escaped value kept");
        let doc: Value = match out.as_str() {
            Some(text) => serde_json::from_str(text).expect("still valid json"),
            None => out.clone(),
        };
        assert_eq!(doc["aws_secret_access_key"], REDACTED, "{form}");
    }
}
