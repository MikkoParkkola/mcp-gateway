// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Google scope rule on its own: identity scopes ignored in every
//! spelling, anything unmappable refused.

use super::{ScopeComparison, compare_google};

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.readonly";

fn set(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

#[test]
fn identity_scopes_in_any_spelling_do_not_count() {
    let configured = set(&[DRIVE, "openid", "email"]);
    let granted = set(&[
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        DRIVE,
    ]);
    let equal = ScopeComparison::Equal;
    assert_eq!(compare_google(&granted, &configured), equal);
    assert_eq!(compare_google(&set(&[DRIVE]), &configured), equal);
}

#[test]
fn a_missing_api_scope_is_short_even_with_an_extra_one() {
    let configured = set(&[DRIVE, GMAIL]);
    let short = ScopeComparison::Short;
    assert_eq!(compare_google(&set(&[DRIVE]), &configured), short);
    let swapped = set(&[DRIVE, "https://www.googleapis.com/auth/calendar"]);
    assert_eq!(compare_google(&swapped, &configured), short);
}

#[test]
fn an_api_scope_beyond_the_configured_set_is_extra() {
    let granted = set(&[DRIVE, GMAIL, "openid"]);
    let configured = set(&[DRIVE]);
    assert_eq!(
        compare_google(&granted, &configured),
        ScopeComparison::Extra
    );
}

#[test]
fn a_scope_that_maps_to_no_api_scope_is_refused_on_either_side() {
    let configured = set(&[DRIVE]);
    let bare = set(&[DRIVE, "drive"]);
    let unmapped = ScopeComparison::Unmapped;
    assert_eq!(compare_google(&bare, &configured), unmapped);
    assert_eq!(compare_google(&configured, &bare), unmapped);
    let plain_http = set(&["http://www.googleapis.com/auth/drive.readonly"]);
    assert_eq!(compare_google(&plain_http, &configured), unmapped);
}
