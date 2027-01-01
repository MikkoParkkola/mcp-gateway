// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `secret-store` doctor row's status for each report shape.

use mcp_gateway::SecretStoreReport;

use super::super::CheckStatus;
use super::{row, sign_ins_row};

fn report(
    chosen: Option<&'static str>,
    fell_back: bool,
    unused: Option<usize>,
) -> SecretStoreReport {
    SecretStoreReport {
        setting: "auto",
        chosen,
        reason: "auto: the keychain probe failed: no session bus".to_owned(),
        fell_back,
        unused,
        unused_error: None,
        sign_ins: "encrypted=3".to_owned(),
        sign_ins_hint: None,
    }
}

/// The library decides the wording; the row warns when it has advice.
#[test]
fn the_saved_sign_ins_row_warns_only_with_a_hint() {
    let mut report = report(Some("keychain"), false, Some(0));
    let fine = sign_ins_row(&report);
    assert_eq!(fine.label, "saved-sign-ins");
    assert_eq!(fine.status, CheckStatus::Pass);
    assert_eq!(fine.detail, "encrypted=3");

    report.sign_ins_hint = Some("put the key back".to_owned());
    let warned = sign_ins_row(&report);
    assert_eq!(warned.status, CheckStatus::Warn);
    assert_eq!(warned.hint.as_deref(), Some("put the key back"));
}

#[test]
fn an_auto_fallback_to_files_is_a_warning_never_ok() {
    let row = row(&report(Some("files"), true, Some(0)));
    assert_eq!(row.status, CheckStatus::Warn);
    assert!(row.detail.contains("store=files"), "{}", row.detail);
    assert!(row.detail.contains("no session bus"), "{}", row.detail);
}

#[test]
fn a_keychain_that_refuses_saves_fails_and_a_clean_store_passes() {
    assert_eq!(row(&report(None, false, Some(0))).status, CheckStatus::Fail);
    let clean = row(&report(Some("keychain"), false, Some(0)));
    assert_eq!(clean.status, CheckStatus::Pass);
    assert!(clean.detail.contains("unused=0"), "{}", clean.detail);
}

#[test]
fn unused_entries_warn_with_their_count() {
    let row = row(&report(Some("keychain"), false, Some(2)));
    assert_eq!(row.status, CheckStatus::Warn);
    assert!(row.detail.contains("unused=2"), "{}", row.detail);
    // Offline, doctor reads the config file's capability directories only; a
    // running gateway's Settings listing also reads its live ones.
    assert_eq!(
        row.hint.as_deref(),
        Some(
            "unused entries stay until an admin removes them; doctor reads the config's \
             capability directories, and the running gateway's Settings list, which also reads \
             its live ones, can show fewer"
        )
    );
}

#[test]
fn a_count_that_could_not_be_taken_warns() {
    let mut failed = report(Some("keychain"), false, None);
    failed.unused_error = Some("another save held the vault lock".to_owned());
    let row = row(&failed);
    assert_eq!(row.status, CheckStatus::Warn);
    assert!(row.detail.contains("held the vault lock"), "{}", row.detail);
}
