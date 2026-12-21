// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! AWS secret-key rule, fall-through and declared limits (MIK-11418.AWSSK.4 and
//! .6). A member value that is not exactly 40 characters of the class is
//! left to the existing generic member rule, and the rows here assert the
//! OUTPUT. The limits are pinned by rows that assert today's behaviour, so a
//! change is noticed: assignment text written inside a JSON string literal of
//! JSON carried as text (one mechanism for every named rule, tracked
//! separately), and an unlabelled secret.

use serde_json::json;

use super::REDACTED;
use super::awssk_fixtures::{carriers as doc_forms, fired, scan, value};

/// The generic member rule redacts the value: the output shows it, and the
/// AWS rule did not fire.
fn assert_generic_redacts(name: &str, secret: &str) {
    for (form, leaf) in doc_forms(name, &json!(secret)) {
        let (found, out) = scan(&leaf);
        assert!(
            !fired(&found),
            "{name} {form}: the AWS rule fired: {found:?}"
        );
        let shown = out.to_string();
        assert!(
            shown.contains(REDACTED),
            "{name} {form}: not redacted: {shown}"
        );
        assert!(!shown.contains(secret), "{name} {form}: value kept");
    }
}

#[test]
fn a_41_character_member_value_under_a_name_the_generic_rule_knows_is_redacted() {
    let v = value(1);
    assert_generic_redacts("aws_secret_access_key", &format!("{v}Z"));
    assert_generic_redacts("AWS_SECRET_ACCESS_KEY", &format!("{v}/"));
    assert_generic_redacts("secret-access-key", &format!("{v}+{v}"));
}

#[test]
fn a_40_character_member_value_outside_the_class_is_redacted_by_the_generic_rule() {
    let v = value(2);
    for odd in ['_', '-', '='] {
        assert_generic_redacts(
            "aws_secret_access_key",
            &format!("{}{odd}{}", &v[..20], &v[21..]),
        );
    }
}

/// A name only the AWS list knows (glued, so the generic name list has no
/// family for it) with a value of another length: nothing redacts it today and
/// nothing does after this rule. Pinned, not endorsed.
#[test]
fn a_name_only_the_aws_list_knows_with_another_length_is_delivered_unchanged() {
    let v = value(3);
    for name in ["awssecretkey", "awssecretaccesskey"] {
        for bad in [format!("{v}Z"), v[..39].to_owned()] {
            for (form, leaf) in doc_forms(name, &json!(bad)) {
                let (found, out) = scan(&leaf);
                assert!(found.is_empty(), "{name} {form}: {found:?}");
                assert_eq!(out, leaf, "{name} {form}: changed");
            }
        }
    }
}

#[test]
fn a_value_that_is_not_a_string_under_a_listed_name_is_untouched() {
    for other in [
        json!(12345),
        json!(true),
        json!(null),
        json!({"inner": value(4)}),
        json!([1, 2]),
    ] {
        for (form, leaf) in doc_forms("aws_secret_access_key", &other) {
            let (found, out) = scan(&leaf);
            assert!(!fired(&found), "{form}: {other}: {found:?}");
            assert_eq!(out, leaf, "{form}: {other}: changed");
        }
    }
}

/// Only a whole-run candidate may authorize a key projection: a key holding a
/// labelled 41-character run is left alone, a key holding a labelled 40 is not.
#[test]
fn only_a_whole_run_candidate_authorizes_a_key_projection() {
    let v = value(5);
    let long = json!({ format!("aws_secret_key={v}Z"): 1 }).to_string();
    let (found, out) = scan(&json!(long));
    assert!(!fired(&found), "{found:?}");
    assert_eq!(out, json!(long), "a 41-run key was projected");
    let exact = json!({ format!("aws_secret_key={v}"): 1 }).to_string();
    let (found, out) = scan(&json!(exact));
    assert!(fired(&found), "{found:?}");
    assert!(!out.to_string().contains(&v), "the key kept the secret");
    // The member survives under a redacted name, value as sent.
    let text = out.as_str().expect("a string leaf stays a string");
    let doc: serde_json::Value = serde_json::from_str(text).expect("still valid json");
    let members = doc.as_object().expect("an object");
    assert_eq!(members.len(), 1, "{text}");
    let (key, member) = members.iter().next().expect("one member");
    assert!(key.contains(REDACTED), "{key}");
    assert_eq!(member, &json!(1));
}

/// A 40-digit NUMBER under a listed name in JSON carried as text is not a
/// string, so it is not this rule's finding (as a parsed number is not): the
/// answer is delivered as sent and still parses, under the cap and over it.
#[test]
fn a_forty_digit_number_member_in_json_text_is_left_alone_and_still_parses() {
    let digits = "1234567890".repeat(4);
    let pad = "x".repeat(super::B2_MAX_LEAF_BYTES + 1024);
    for text in [
        format!("{{\"aws_secret_key\":{digits}}}"),
        format!("{{\"aws_secret_key\":{digits},\"pad\":\"{pad}\"}}"),
        format!("[{{\"secretaccesskey\": {digits}}}]"),
    ] {
        let (found, out) = scan(&json!(text));
        assert!(!fired(&found), "{found:?}");
        assert_eq!(out, json!(text), "the answer changed");
        assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
    }
}

/// Declared limit: assignment text with a quoted value INSIDE a JSON string
/// literal of JSON carried as text is serialized with escaped quotes, and this
/// rule handles no escapes. Not matched today; a change is noticed.
#[test]
fn assignment_text_with_escaped_quotes_inside_a_json_string_is_not_matched() {
    let v = value(6);
    let note = format!("aws_secret_access_key=\"{v}\"");
    let text = json!({ "note": note }).to_string();
    let (found, out) = scan(&json!(text));
    assert!(!fired(&found), "escaped quotes are out of scope: {found:?}");
    assert_eq!(out, json!(text));
}

/// Known limit, not an accident: the rule cannot tell a 40-character value from
/// a secret, so a 40-character hex id (a commit id, say) after one of the
/// names is redacted, with the label quoted or not.
#[test]
fn a_forty_character_hex_id_after_a_label_is_redacted_as_a_known_limit() {
    let id = "0123456789abcdef".repeat(3)[..40].to_owned();
    for text in [
        format!("Rotate aws_secret_access_key: {id}"),
        format!("Commit for \"Rotate aws_secret_access_key\": {id}"),
        format!("aws_secret_key={id}"),
    ] {
        let (found, out) = scan(&json!(text));
        assert!(fired(&found), "{text:?}: {found:?}");
        let out = out.as_str().expect("string");
        assert!(!out.contains(&id) && out.contains(REDACTED), "{out:?}");
    }
}

/// Declared limit: an unlabelled 40-character secret is not matched.
#[test]
fn an_unlabelled_secret_is_not_matched() {
    let v = value(7);
    for text in [v.clone(), format!("token {v}"), format!("see {v}.")] {
        let (found, out) = scan(&json!(text));
        assert!(!fired(&found), "{text:?}: {found:?}");
        assert_eq!(out, json!(text));
    }
}
