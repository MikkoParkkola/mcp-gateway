// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! AWS secret-key rule, plain-text forms (MIK-11418.AWSSK.1, .2, .4). The rule
//! reads text as text and handles no escapes; assignment text inside a JSON
//! string literal is out of scope and pinned in `redactor_awssk_limits_tests`.
//! A name matches when it is a listed alias, or ends in one right after a
//! character that is not an ASCII letter or digit; a letter or digit glued in
//! front does not match. The alias is followed by the sign, or by the name's
//! closing quote first, with spaces or tabs allowed around the sign.

use serde_json::json;

use super::REDACTED;
use super::awssk_fixtures::{AFTER_FOLLOWERS, ALIASES, fired, scan, value};

/// The spellings of `alias` the rule must fold: lower case, upper case, and
/// for a glued alias the two camel-case JSON-style spellings.
fn spellings(alias: &str) -> Vec<String> {
    let camel: &[&str] = match alias {
        "awssecretaccesskey" => &["AwsSecretAccessKey", "awsSecretAccessKey"],
        "awssecretkey" => &["AwsSecretKey", "awsSecretKey"],
        "secretaccesskey" => &["SecretAccessKey", "secretAccessKey"],
        _ => &[],
    };
    let mut all = vec![alias.to_owned(), alias.to_ascii_uppercase()];
    all.extend(camel.iter().map(|c| (*c).to_owned()));
    all
}

/// Plain-text renderings of `name` assigned `secret`, followed by `after`.
fn forms(name: &str, secret: &str, after: &str) -> Vec<String> {
    vec![
        format!("{name}={secret}{after}"),
        format!("{name} = {secret}{after}"),
        format!("{name}:\t{secret}{after}"),
        format!("{name}=\"{secret}\"{after}"),
        format!("{name} = '{secret}'{after}"),
        format!("export {name}={secret}{after}"),
        format!("[default]\n{name} = {secret}\n{after}"),
        format!("\"{name}\": {secret}{after}"),
        format!("'{name}': '{secret}'{after}"),
        format!("{name}: \"{secret}\"{after}"),
        format!("'{name}' = {secret}{after}"),
        format!("<{name}>{secret}</{name}>{after}"),
        format!("<{name}>\n  {secret}\n</{name}>{after}"),
    ]
}

/// A finding on a string leaf: the rule fired, the secret is gone, the marker
/// is there and the label is still there (the span is the value only). Where
/// the name also holds a spelling the generic rule knows (`secret_key` and its
/// kin) and the value is quoted, that rule takes the label from that word on,
/// so only the part before it must survive.
fn assert_blocks(text: &str, secret: &str, label: &str) {
    let (found, out) = scan(&json!(text));
    assert!(fired(&found), "{text:?}: {found:?}");
    let out = out.as_str().expect("a string leaf stays a string");
    assert!(!out.contains(secret), "{text:?}: value kept: {out:?}");
    assert!(out.contains(REDACTED), "{text:?}: no marker: {out:?}");
    let folded = label.to_ascii_lowercase();
    let generic_knows = ["secret_key", "secret-key", "secretkey"]
        .iter()
        .any(|spelling| folded.contains(spelling));
    let kept = if generic_knows {
        &label[..folded.find("secret").unwrap_or(label.len())]
    } else {
        label
    };
    assert!(out.contains(kept), "{text:?}: label lost: {out:?}");
}

fn assert_untouched(text: &str) {
    let (found, out) = scan(&json!(text));
    assert!(!fired(&found), "{text:?}: {found:?}");
    assert_eq!(out, json!(text), "{text:?}");
}

#[test]
fn every_alias_in_every_plain_text_form_blocks_alone() {
    for alias in ALIASES {
        for name in spellings(alias) {
            for (n, after) in AFTER_FOLLOWERS.into_iter().enumerate() {
                let secret = value(n);
                for text in forms(&name, &secret, after) {
                    assert_blocks(&text, &secret, &name);
                }
            }
        }
    }
}

#[test]
fn a_name_ending_in_an_alias_after_a_separator_blocks() {
    let secret = value(3);
    for prefix in ["PROD_", "TF_VAR_", "my-", "app.", "a.b_"] {
        for alias in ["aws_secret_access_key", "secret-access-key", "awssecretkey"] {
            for name in [
                format!("{prefix}{alias}"),
                format!("{prefix}{alias}").to_ascii_uppercase(),
            ] {
                assert_blocks(&format!("{name}={secret}"), &secret, &name);
            }
        }
    }
}

/// A letter or digit glued in front of an alias defeats the boundary. The
/// separated `aws` aliases are left out: after the glued letter they still end
/// in the shorter alias that starts after an underscore or hyphen.
#[test]
fn a_name_glued_to_a_letter_or_digit_in_front_does_not_match() {
    let secret = value(4);
    for alias in ALIASES {
        if alias.starts_with("aws_secret_access") || alias.starts_with("aws-secret-access") {
            continue;
        }
        for glue in ["x", "X", "9"] {
            assert_untouched(&format!("{glue}{alias}={secret}"));
        }
    }
}

#[test]
fn a_name_that_continues_after_the_alias_does_not_match() {
    let secret = value(5);
    for tail in ["_id", "-id", "2", "s", ".value"] {
        assert_untouched(&format!("aws_secret_access_key{tail}={secret}"));
    }
}

#[test]
fn xml_needs_the_same_alias_in_both_tags_and_a_closing_tag() {
    let secret = value(6);
    assert_blocks(
        &format!("<aws_secret_access_key>{secret}</aws_secret_access_key>"),
        &secret,
        "aws_secret_access_key",
    );
    assert_untouched(&format!("<awssecretkey>{secret}</secret-access-key>"));
    assert_untouched(&format!("<awssecretkey>{secret}"));
    assert_untouched(&format!("<awssecretkey>{secret}</other>"));
}

/// Quotes around a prefixed name, in either kind; a double-quoted name with a
/// double-quoted value inside text that is not a
/// whole JSON document is the shape a log line carries.
#[test]
fn a_quoted_prefixed_name_and_a_fragment_inside_log_text_block() {
    let secret = value(8);
    for quote in ['"', '\''] {
        for name in [
            "PROD_awssecretkey",
            "my-aws_secret_access_key",
            "app.secretaccesskey",
        ] {
            assert_blocks(&format!("{quote}{name}{quote}={secret}"), &secret, name);
            assert_blocks(
                &format!("{quote}{name}{quote}: {quote}{secret}{quote}"),
                &secret,
                name,
            );
        }
    }
    let fragment = format!("level=info msg={{\"aws_secret_key\": \"{secret}\"}} done");
    assert_blocks(&fragment, &secret, "aws_secret_key");
    // Quotes around the name are optional and need not match: a closing quote
    // with no opener, or one of another kind, still labels a secret, and a
    // quoted name may hold a space.
    assert_blocks(
        &format!("PROD_aws_secret_key\"={secret}"),
        &secret,
        "PROD_aws_secret_key",
    );
    assert_blocks(
        &format!("'PROD_aws_secret_key\"={secret}"),
        &secret,
        "PROD_aws_secret_key",
    );
    for quote in ['"', '\''] {
        assert_blocks(
            &format!("{quote}my aws_secret_key{quote}={secret}"),
            &secret,
            "my aws_secret_key",
        );
    }
}

/// The boundary is ASCII only: a non-ASCII character in front is not a letter
/// or digit for it, so the alias still matches.
#[test]
fn a_non_ascii_character_in_front_of_an_alias_does_not_defeat_it() {
    let secret = value(9);
    assert_blocks(
        &format!("\u{e9}aws_secret_key={secret}"),
        &secret,
        "aws_secret_key",
    );
    assert_blocks(
        &format!("\u{4e2d}secretaccesskey: {secret}"),
        &secret,
        "secretaccesskey",
    );
    // The quotes wrap a name that starts with a non-ASCII letter, a letter
    // with a combining mark, or a digit of another script: the delivered text
    // is the name as sent with only the value replaced.
    for prefix in ["\u{e9}", "e\u{301}", "\u{661}", "\u{4e2d}_"] {
        for quote in ['\'', '"'] {
            let text = format!("{quote}{prefix}PROD_aws_secret_key{quote}={secret}");
            assert_blocks(&text, &secret, "PROD_aws_secret_key");
            let (_, out) = scan(&json!(text));
            let expected = format!("{quote}{prefix}PROD_aws_secret_key{quote}={REDACTED}");
            assert_eq!(out, json!(expected));
        }
    }
}

#[test]
fn names_the_rule_does_not_own_are_untouched() {
    let secret = value(7);
    // An ordinary 40-character value under an unrelated name.
    assert_untouched(&format!("commit_hash={secret}"));
    assert_untouched(&format!("checksum: \"{secret}\""));
    // A non-ASCII case fold of a letter in the name does not match.
    assert_untouched(&format!("\u{17f}ecret_access_key={secret}"));
    // Bare secret-key names belong to the generic rule, which needs quotes.
    assert_untouched(&format!("secret_key={secret}"));
    assert_untouched(&format!("secretkey: {secret}"));
}
