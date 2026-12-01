// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W5, the grants file's half: no refusal the grants reader gives holds
//! the file's text. A marker sits in a VALUE at the fault and must not
//! appear; a grant id and a binding id are identifiers and may (lead ruling
//! 12: names may appear, values never).

use std::path::Path;

use super::{TEST_READER, read_identity_grants_file_with_bytes};

/// The refusal the real reader gives when its read returns what `read`
/// returns, the stand-in installed on this thread.
fn refusal(read: super::GrantsReader) -> String {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        TEST_READER.with(|slot| slot.set(Some(read)));
        let result = read_identity_grants_file_with_bytes(Path::new("grants.json")).await;
        TEST_READER.with(|slot| slot.set(None));
        match result {
            Err(refusal) => refusal,
            Ok(_) => panic!("expected a refusal"),
        }
    })
}

#[test]
fn w5_grants_that_fail_their_json_types_hold_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> std::io::Result<String> {
        Ok(r#"{"schema_version": "identity_grants.v1", "grants": "W5-G1-VALUE"}"#.to_owned())
    }
    let refusal = refusal(read);
    assert!(!refusal.contains("W5-G1-VALUE"), "{refusal}");
}

#[test]
fn w5_grants_that_do_not_parse_as_yaml_hold_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> std::io::Result<String> {
        Ok("schema_version: identity_grants.v1\ngrants: [W5-G2-VALUE, {unclosed\n".to_owned())
    }
    let refusal = refusal(read);
    assert!(!refusal.contains("W5-G2-VALUE"), "{refusal}");
}

#[test]
fn w5_a_wrong_schema_version_is_not_quoted() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> std::io::Result<String> {
        Ok(r#"{"schema_version": "W5-G3-VALUE", "grants": []}"#.to_owned())
    }
    let refusal = refusal(read);
    assert!(refusal.contains("schema version"), "{refusal}");
    assert!(!refusal.contains("W5-G3-VALUE"), "{refusal}");
}

/// Bare rows: the grant id and the binding id are named (identifiers), and
/// a value elsewhere in the file, at a second fault, is not.
#[test]
fn w5_bare_rows_name_their_ids_and_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> std::io::Result<String> {
        Ok(r#"{"schema_version": "identity_grants.v1", "grants": [{"grant_id": "W5-ID", "agent": {"exact": "W5-BIND"}, "subject": "W5-G4-VALUE", "capability": "c"}]}"#.to_owned())
    }
    let refusal = refusal(read);
    assert!(
        refusal.contains("W5-ID") && refusal.contains("W5-BIND"),
        "names the row: {refusal}"
    );
    assert!(!refusal.contains("W5-G4-VALUE"), "{refusal}");
}
