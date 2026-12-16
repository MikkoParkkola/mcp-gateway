// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Design B: an AWS key-ID match at a value site is exempt only when the bytes
//! before it are `?` or `&` plus `X-Amz-Credential=` (name ASCII
//! case-insensitive) and the bytes after it are a scope separator, exactly 8
//! ASCII digits and the same separator again (`/`, or `%2F` in either hex
//! case). The hex case of the same separator is NOT mixing: `%2F` paired with
//! `%2f`, in either order, is exempt; `/` paired with either encoded form is
//! mixed and fires. A leaf that cuts the window fires. Boundary rows model a
//! LEAF boundary only: the redactor sees a whole leaf string (spans come from
//! the regexes over the whole text, `redactor_large.rs:159`), so there is no
//! chunk boundary to cut and no streaming reader to test. Every row goes through
//! the redactor, which holds the exemption (for a finding it checks the rule,
//! the span (the id replaced by the marker) and the resulting output), and
//! through the inspector, which fails closed and reports every id. The
//! negative controls run
//! over both key prefixes.

use super::aws_link_fixtures::{Expect, Row, both_ids, id, link, link_with, row, run};

const NAME: &str = "X-Amz-Credential";
const DATE: &str = "20261215";

/// A link whose first scope separator is `first` and second is `second`.
fn mixed(akia: &str, first: &str, second: &str) -> String {
    format!("https://h/a?{NAME}={akia}{first}{DATE}{second}eu-west-1")
}

/// Rows for one id (one key prefix): all three groups.
fn rows_for(akia: &str, tag: &str) -> Vec<Row> {
    let mut rows = accepted_rows(akia, tag);
    rows.extend(scope_rows(akia, tag));
    rows.extend(context_rows(akia, tag));
    rows
}

/// The contexts and scopes that are exempt.
fn accepted_rows(akia: &str, tag: &str) -> Vec<Row> {
    let l = |lead: &str, name: &str, sep: &str, date: &str| link_with(lead, name, akia, sep, date);
    let n = |name: &str| format!("{name}_{tag}");
    vec![
        row(n("b_link_exempt"), link(akia), Expect::Exempt),
        row(
            n("b_sep_question"),
            l("?", NAME, "%2F", DATE),
            Expect::Exempt,
        ),
        row(
            n("b_sep_ampersand"),
            l("&", NAME, "%2F", DATE),
            Expect::Exempt,
        ),
        row(
            n("b_name_upper"),
            l("?", "X-AMZ-CREDENTIAL", "%2F", DATE),
            Expect::Exempt,
        ),
        row(
            n("b_name_lower"),
            l("&", "x-amz-credential", "%2F", DATE),
            Expect::Exempt,
        ),
        row(n("b_scope_slash"), l("?", NAME, "/", DATE), Expect::Exempt),
        row(
            n("b_scope_pct_upper"),
            l("?", NAME, "%2F", DATE),
            Expect::Exempt,
        ),
        row(
            n("b_scope_pct_lower"),
            l("?", NAME, "%2f", DATE),
            Expect::Exempt,
        ),
        row(
            n("b_hex_case_upper_then_lower"),
            mixed(akia, "%2F", "%2f"),
            Expect::Exempt,
        ),
        row(
            n("b_hex_case_lower_then_upper"),
            mixed(akia, "%2f", "%2F"),
            Expect::Exempt,
        ),
    ]
}

/// Mixed separators, malformed dates and missing scope: all fire.
fn scope_rows(akia: &str, tag: &str) -> Vec<Row> {
    let l = |lead: &str, name: &str, sep: &str, date: &str| link_with(lead, name, akia, sep, date);
    let n = |name: &str| format!("{name}_{tag}");
    vec![
        row(
            n("b_slash_then_pct_upper"),
            mixed(akia, "/", "%2F"),
            Expect::Fires,
        ),
        row(
            n("b_slash_then_pct_lower"),
            mixed(akia, "/", "%2f"),
            Expect::Fires,
        ),
        row(
            n("b_pct_upper_then_slash"),
            mixed(akia, "%2F", "/"),
            Expect::Fires,
        ),
        row(
            n("b_pct_lower_then_slash"),
            mixed(akia, "%2f", "/"),
            Expect::Fires,
        ),
        row(
            n("b_date_7_digits"),
            l("?", NAME, "%2F", "2026121"),
            Expect::Fires,
        ),
        row(
            n("b_date_9_digits"),
            l("?", NAME, "%2F", "202612150"),
            Expect::Fires,
        ),
        row(
            n("b_date_non_digit"),
            l("?", NAME, "%2F", "2026121a"),
            Expect::Fires,
        ),
        row(
            n("b_date_unicode_digits"),
            l(
                "?",
                NAME,
                "%2F",
                "\u{0662}\u{0660}\u{0662}\u{0666}\u{0661}\u{0662}\u{0661}\u{0665}",
            ),
            Expect::Fires,
        ),
        row(
            n("b_missing_second_separator"),
            format!("?{NAME}={akia}%2F{DATE}-eu"),
            Expect::Fires,
        ),
        row(n("b_no_scope"), format!("?{NAME}={akia}"), Expect::Fires),
    ]
}

/// Contexts that are not the credential parameter: all fire.
fn context_rows(akia: &str, tag: &str) -> Vec<Row> {
    let l = |lead: &str, name: &str, sep: &str, date: &str| link_with(lead, name, akia, sep, date);
    let n = |name: &str| format!("{name}_{tag}");
    vec![
        row(n("b_bare_id"), akia.to_owned(), Expect::Fires),
        row(
            n("b_bare_id_in_text"),
            format!("note: {akia} end"),
            Expect::Fires,
        ),
        row(
            n("b_other_param_name"),
            l("?", "X-Amz-Foo", "%2F", DATE),
            Expect::Fires,
        ),
        row(
            n("b_longer_name"),
            l("&", "foox-amz-credential", "%2F", DATE),
            Expect::Fires,
        ),
        row(
            n("b_shorter_name"),
            l("&", "amz-credential", "%2F", DATE),
            Expect::Fires,
        ),
        row(
            n("b_authorization_credential_form"),
            format!(
                "Authorization: AWS4-HMAC-SHA256 Credential={akia}/{DATE}/eu-west-1/s3/aws4_request"
            ),
            Expect::Fires,
        ),
        row(
            n("b_space_before_name"),
            l(" ", NAME, "%2F", DATE),
            Expect::Fires,
        ),
        row(
            n("b_no_lead"),
            format!("{NAME}={akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
        row(
            n("b_colon_not_equals"),
            format!("?{NAME}:{akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
        row(
            n("b_space_after_equals"),
            format!("?{NAME}= {akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
        row(
            n("b_encoded_prefix"),
            format!("%3F{NAME}%3D{akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
        row(
            n("b_encoded_ampersand_prefix"),
            format!("%26{NAME}={akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
        // Declared false blocks: escaped separators are not exempt.
        row(
            n("b_json_escaped_ampersand"),
            format!("\\u0026{NAME}={akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
        row(
            n("b_json_escaped_slash"),
            format!("?{NAME}={akia}\\/{DATE}\\/eu"),
            Expect::Fires,
        ),
        row(
            n("b_html_escaped_ampersand"),
            format!("&amp;{NAME}={akia}%2F{DATE}%2Feu"),
            Expect::Fires,
        ),
    ]
}

#[test]
fn the_context_matrix_holds_in_both_detectors_for_both_prefixes() {
    for (akia, tag) in both_ids().into_iter().zip(["akia", "asia"]) {
        run(rows_for(&akia, tag));
    }
}

#[test]
fn a_bare_id_beside_a_link_fires_and_the_links_id_does_not() {
    for akia in both_ids() {
        let bare = id("AKIA", "ZYXWVUTS87654321");
        let text = format!("{} and {bare}", link(&akia));
        let (found, out) = super::aws_link_fixtures::redactor_on(&text);
        assert!(
            found.iter().any(|d| d.contains("AWS Access Key ID")),
            "{found:?}"
        );
        assert!(out.contains(&akia) && !out.contains(&bare), "{out}");
        assert!(!super::aws_link_fixtures::inspect_id_findings(&text).is_empty());
    }
}

/// The window is the 18 bytes before the id (`?`, the 16-byte name and `=`)
/// and the scope after it (`sep`, 8 digits, `sep`). The redactor reads each
/// leaf string whole, so a window can only be cut where a leaf itself ends:
/// a link split across two leaves, or a leaf that starts or ends inside the
/// window. Any such cut leaves the id a finding; the whole window is exempt.
#[test]
fn a_leaf_that_cuts_the_window_anywhere_fires() {
    for akia in both_ids() {
        for sep in ["/", "%2F", "%2f"] {
            let prefix = format!("?{NAME}=");
            let scope = format!("{sep}{DATE}{sep}");
            let whole = format!("{prefix}{akia}{scope}eu-west-1");
            run(vec![row(format!("whole_{sep}"), whole, Expect::Exempt)]);
            // The leaf starts inside the prefix.
            let mut rows = Vec::new();
            for cut in 1..prefix.len() {
                let text = format!("{}{akia}{scope}eu-west-1", &prefix[cut..]);
                rows.push(row(format!("prefix_cut_{cut}_{sep}"), text, Expect::Fires));
            }
            // The leaf ends inside the scope.
            for cut in 0..scope.len() {
                let text = format!("{prefix}{akia}{}", &scope[..cut]);
                rows.push(row(format!("scope_cut_{cut}_{sep}"), text, Expect::Fires));
            }
            run(rows);
        }
    }
}

/// A link split across two content items is two leaves: the id is a finding
/// in the leaf that holds it without its full window.
#[test]
fn a_link_split_across_two_leaves_fires() {
    let akia = id("AKIA", "ABCDEFGH12345678");
    let whole = link(&akia);
    let at = whole.find(&akia).expect("id in link") + 20;
    let (head, tail) = whole.split_at(at);
    run(vec![
        row("split_head", head, Expect::Fires),
        row("split_tail_has_no_id", tail, Expect::Exempt),
    ]);
}

#[test]
fn multibyte_text_around_the_window_is_safe_and_correct() {
    for akia in both_ids() {
        let l = link(&akia);
        run(vec![
            row(
                "multibyte_before_link",
                format!("{}{l}", "\u{20ac}".repeat(40)),
                Expect::Exempt,
            ),
            row(
                "multibyte_just_before_lead",
                format!("\u{00e9}{}", link_with("?", NAME, &akia, "%2F", DATE)),
                Expect::Exempt,
            ),
            row(
                "multibyte_inside_name",
                format!("?X-Amz-Cr\u{00e9}dential={akia}%2F{DATE}%2Feu"),
                Expect::Fires,
            ),
            row(
                "multibyte_after_scope",
                format!("{l}\u{20ac}\u{20ac}"),
                Expect::Exempt,
            ),
            row("link_at_leaf_end", format!("see {l}"), Expect::Exempt),
        ]);
    }
}
