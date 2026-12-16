// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! AWS secret-key rule, exactly 40 and overlap (MIK-11418.AWSSK.3, .4). The
//! value is a whole run of letters, digits, plus and slash. A value between
//! matching quotes is judged as the whole scalar: 40 characters between the
//! quotes, or no finding.

use serde_json::json;

use super::REDACTED;
use super::awssk_fixtures::{AFTER_FOLLOWERS, fired, scan, value};

fn blocked(text: &str, secret: &str) {
    let (found, out) = scan(&json!(text));
    assert!(fired(&found), "{text:?}: {found:?}");
    let out = out.as_str().expect("string");
    assert!(
        !out.contains(secret) && out.contains(REDACTED),
        "{text:?}: {out:?}"
    );
}

fn not_this_rule(text: &str) {
    let (found, out) = scan(&json!(text));
    assert!(!fired(&found), "{text:?}: {found:?}");
    assert_eq!(out, json!(text), "{text:?}: changed");
}

#[test]
fn values_of_39_and_41_characters_are_not_this_rule() {
    let v = value(1);
    for bad in [
        v[..39].to_owned(),
        format!("{v}Z"),
        format!("{v}+"),
        format!("{v}/"),
        format!("{v}{v}"),
    ] {
        not_this_rule(&format!("aws_secret_key={bad}"));
        not_this_rule(&format!("AWS_SECRET_KEY: {bad};"));
    }
}

#[test]
fn a_quoted_value_is_judged_as_the_whole_scalar() {
    let v = value(2);
    blocked(&format!("aws_secret_key=\"{v}\""), &v);
    blocked(&format!("aws_secret_key='{v}'"), &v);
    // A 40-character prefix of a longer quoted value (a commit id with a
    // suffix, say) is not a match, in either quote kind.
    not_this_rule(&format!("aws_secret_key=\"{v}0123\""));
    not_this_rule(&format!("aws_secret_key='{v}0123'"));
    // The same with a non-value character after the 40 (the whole-run check
    // alone would pass): the scalar between the quotes is longer than 40.
    not_this_rule(&format!("aws_secret_key=\"{v}-tail\""));
    not_this_rule(&format!("aws_secret_key='{v} tail'"));
    not_this_rule(&format!("aws_secret_key=\"{v}.git\""));
    not_this_rule(&format!("aws_secret_key=\"{}\"", &v[..39]));
}

#[test]
fn plus_and_slash_at_the_start_end_and_inside_match() {
    let v = value(9);
    for secret in [
        format!("+{}", &v[1..]),
        format!("{}/", &v[..39]),
        "+/".repeat(20),
        format!("{}+/{}", &v[..19], &v[21..]),
    ] {
        assert_eq!(secret.len(), 40);
        for after in AFTER_FOLLOWERS {
            blocked(&format!("secret_access_key={secret}{after}"), &secret);
        }
    }
}

/// An equals sign inside a 40-character value is outside the class, so such a
/// value does not match. UNVERIFIED: AWS documents the secret access key as 40
/// characters but this pin rests on the base64 alphabet without padding; no
/// documented alphabet is cited here.
#[test]
fn an_equals_sign_inside_a_value_is_pinned_as_no_match() {
    let v = value(3);
    not_this_rule(&format!("aws_secret_key={}={}", &v[..20], &v[21..]));
}

#[test]
fn two_adjacent_labelled_secrets_are_both_found() {
    let (a, b) = (value(4), value(5));
    let text = format!("aws_secret_key={a}\naws_secret_access_key={b}\n");
    let (found, out) = scan(&json!(text));
    assert!(fired(&found), "{found:?}");
    let out = out.as_str().expect("string");
    assert!(!out.contains(&a) && !out.contains(&b), "{out:?}");
    assert_eq!(out.matches(REDACTED).count(), 2, "{out:?}");
}

/// The worst case for overlapping captures: a first candidate that fails the
/// length check (a 41-character run) and contains the start of a second
/// label. The run is 22 characters, a plus, and the longest glued alias
/// (18 characters): the second label starts at character 24 of the run, well
/// inside the restart window (the traversal never restarts more than a fixed
/// window behind the covered end, far larger than a candidate), and is found.
#[test]
fn a_failing_first_candidate_that_holds_a_second_label_loses_nothing() {
    let first = &value(6)[..22];
    let secret = value(7);
    let text = format!("awssecretkey={first}+awssecretaccesskey={secret}");
    blocked(&text, &secret);
    // The same with a slash in front of the second label.
    let text = format!("awssecretkey={first}/awssecretaccesskey={secret}");
    blocked(&text, &secret);
}
