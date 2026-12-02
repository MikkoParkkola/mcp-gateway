// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W5, the grants file's half: no refusal the grants reader gives holds
//! the file's text. A marker sits in a VALUE at the fault and must not
//! appear; a grant id and a binding id are identifiers and may (lead ruling
//! 12: names may appear, values never). Row W4c: the text of every
//! unsuccessful load is wiped, and a good file's bytes only when they drop.
#![expect(
    clippy::unnecessary_wraps,
    reason = "each stand-in has the grants reader's fn type, which returns io::Result"
)]

use std::path::Path;

use super::{TEST_READER, read_identity_grants_file_with_bytes};
use crate::wiped_bytes::{ProbeWipe, probe_any_holds, probe_reset, probe_wipe_at, probe_wipes};

type Loaded = Result<
    (
        super::IdentityGrantFile,
        crate::config_reload::revision::RawBytes,
    ),
    String,
>;

/// What a stand-in read returns: the reader's own type.
type Read = std::io::Result<crate::wiped_bytes::WipedText>;

/// Each stand-in owner's buffer address, by the content it was made from.
/// The stand-in runs on the read thread, whose allocations this thread's
/// probe never sees, so rows find "its" wipe by this address, never by
/// length alone (another owner of the same length could stand in).
static OWNERS: std::sync::Mutex<Vec<(&'static str, usize)>> = std::sync::Mutex::new(Vec::new());

/// `content` in its own owner, as a stand-in read hands it over; its buffer
/// address is recorded for [`owner_of`].
fn text(content: &'static str) -> crate::wiped_bytes::WipedText {
    let owner = crate::wiped_bytes::WipedText::from(content.to_owned());
    let at = owner.expose_str().as_ptr() as usize;
    OWNERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((content, at));
    owner
}

/// The buffer address of the last owner a stand-in made from `content`.
fn owner_of(content: &'static str) -> usize {
    try_owner_of(content).expect("a stand-in made an owner from this content")
}

/// [`owner_of`], or `None` while no stand-in has made one yet.
fn try_owner_of(content: &'static str) -> Option<usize> {
    OWNERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .rev()
        .find(|(from, _)| *from == content)
        .map(|(_, at)| *at)
}

/// The wipe in `wipes` at `addr`, required all zero and `len` long.
fn zeroed_at(wipes: &[ProbeWipe], addr: usize, len: usize) -> bool {
    wipes
        .iter()
        .any(|w| w.addr == addr && w.bytes.len() == len && w.bytes.iter().all(|b| *b == 0))
}

/// What the real reader gives when its read returns what `read` returns, the
/// stand-in installed on this thread.
fn load(read: super::GrantsReader) -> Loaded {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        TEST_READER.with(|slot| slot.set(Some(read)));
        let result = read_identity_grants_file_with_bytes(Path::new("grants.json")).await;
        TEST_READER.with(|slot| slot.set(None));
        result
    })
}

/// The refusal [`load`] gives.
fn refusal(read: super::GrantsReader) -> String {
    match load(read) {
        Err(refusal) => refusal,
        Ok(_) => panic!("expected a refusal"),
    }
}

#[test]
fn w5_grants_that_fail_their_json_types_hold_no_value() {
    const BODY: &str = r#"{"schema_version": "identity_grants.v1", "grants": "W5-G1-VALUE"}"#;
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(BODY))
    }
    // The control: serde_json's own message does quote the marker, so the
    // absence below is the redaction's work, not a message that never had it.
    let raw = serde_json::from_str::<super::IdentityGrantFile>(BODY).expect_err("a type error");
    assert!(
        raw.to_string().contains("W5-G1-VALUE"),
        "serde quotes it: {raw}"
    );
    let refusal = refusal(read);
    assert!(
        refusal.contains("failed to parse identity grants file")
            && refusal.contains("invalid type"),
        "the type refusal: {refusal}"
    );
    assert!(!refusal.contains("W5-G1-VALUE"), "{refusal}");
}

#[test]
fn w5_grants_that_do_not_parse_as_yaml_hold_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(
            "schema_version: identity_grants.v1\ngrants: [W5-G2-VALUE, {unclosed\n",
        ))
    }
    let refusal = refusal(read);
    assert!(
        refusal.contains("failed to parse identity grants file"),
        "the parse refusal: {refusal}"
    );
    assert!(!refusal.contains("W5-G2-VALUE"), "{refusal}");
}

#[test]
fn w5_a_wrong_schema_version_is_not_quoted() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(r#"{"schema_version": "W5-G3-VALUE", "grants": []}"#))
    }
    let refusal = refusal(read);
    assert!(refusal.contains("schema version"), "{refusal}");
    assert!(!refusal.contains("W5-G3-VALUE"), "{refusal}");
}

/// Bare rows: the grant id and the binding id are named (identifiers), and
/// a value elsewhere in the file, at a second fault, is not.
#[test]
fn w5_bare_rows_name_their_ids_and_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(
            r#"{"schema_version": "identity_grants.v1", "grants": [{"grant_id": "W5-ID", "agent": {"exact": "W5-BIND"}, "subject": "W5-G4-VALUE", "capability": "c"}]}"#,
        ))
    }
    let refusal = refusal(read);
    assert!(
        refusal.contains("W5-ID") && refusal.contains("W5-BIND"),
        "names the row: {refusal}"
    );
    assert!(!refusal.contains("W5-G4-VALUE"), "{refusal}");
}

const W5_EMPTY: &str = r#"{"schema_version": "identity_grants.v1", "grants": [{"grant_id": "W5-EMPTY-ID", "subject": {"authority": "api_key", "subject": ""}, "agent": "any", "capability": "calendar_read", "scope": "execute", "owner": {"authority": "api_key", "subject": "alice"}, "provenance": "W5-G5-VALUE", "reason": "W5-G5-REASON"}]}"#;

/// The gateway's own check, a row naming no one (lead ruling on B5: its
/// message is forwarded, since it names ids only). The refusal names the
/// grant id, holds neither value set beside the empty subject, and the
/// file's text was zeroed with no other copy of it left showing them.
#[test]
fn w5_a_row_naming_no_one_names_its_id_and_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(W5_EMPTY))
    }
    probe_reset();
    let refusal = refusal(read);
    assert!(
        refusal.contains("W5-EMPTY-ID") && refusal.contains("name no one"),
        "the gateway's own message, naming the row: {refusal}"
    );
    for value in ["W5-G5-VALUE", "W5-G5-REASON", "alice"] {
        assert!(!refusal.contains(value), "{value} in: {refusal}");
    }
    assert!(
        zeroed_at(&probe_wipes(), owner_of(W5_EMPTY), W5_EMPTY.len()),
        "the stand-in's own owner was zeroed, at its address"
    );
    assert!(!probe_any_holds(b"W5-G5-VALUE"));
}

const W5_VARIANT: &str = r#"{"schema_version": "identity_grants.v1", "grants": [{"grant_id": "g", "subject": {"authority": "api_key", "subject": "alice"}, "agent": "any", "capability": "c", "scope": "W5-UV-VALUE", "provenance": "p", "reason": "r"}]}"#;

/// serde's `unknown variant` shape on JSON (lead ruling on B5, the
/// redactor): `serde_json` quotes the variant written; the refusal keeps the
/// kind and the expected list, never the marker.
#[test]
fn w5_an_unknown_json_variant_is_not_quoted() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(W5_VARIANT))
    }
    let refusal = refusal(read);
    assert!(refusal.contains("unknown variant"), "{refusal}");
    assert!(!refusal.contains("W5-UV-VALUE"), "{refusal}");
}

const W5_CUSTOM: &str = r#"{"schema_version": "identity_grants.v1", "grants": [{"grant_id": "g", "subject": {"authority": "api_key", "subject": "alice"}, "agent": "any", "capability": "c", "scope": "execute", "expires_at": "W5-CU-VALUE", "provenance": "p", "reason": "r"}]}"#;

/// A custom error (the timestamp type's own, raised through serde's
/// `custom`): forwarded, and the marker in the bad timestamp is absent.
#[test]
fn w5_a_custom_json_error_holds_no_value() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(W5_CUSTOM))
    }
    let refusal = refusal(read);
    assert!(
        refusal.contains("failed to parse identity grants file"),
        "the parse refusal: {refusal}"
    );
    assert!(!refusal.contains("W5-CU-VALUE"), "{refusal}");
}

/// Whether some wipe in `wipes` covered `len` bytes, all zero.
fn zero_wipe_in(wipes: &[ProbeWipe], len: usize) -> bool {
    wipes
        .iter()
        .any(|w| w.bytes.len() == len && w.bytes.iter().all(|b| *b == 0))
}

/// Whether some wipe in `wipes` showed `marker`.
fn holds(wipes: &[ProbeWipe], marker: &str) -> bool {
    let marker = marker.as_bytes();
    wipes
        .iter()
        .any(|w| w.bytes.windows(marker.len()).any(|seen| seen == marker))
}

const W4C_I: &str = "W4c-I-MARKER: [unclosed {";

/// W4c (i): neither parser accepts it; the refused text is zeroed.
#[test]
fn w4c_i_grants_that_do_not_parse_are_wiped() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(W4C_I))
    }
    probe_reset();
    let _ = refusal(read);
    assert!(
        zeroed_at(&probe_wipes(), owner_of(W4C_I), W4C_I.len()),
        "the stand-in's own owner was zeroed, at its address"
    );
    assert!(!probe_any_holds(b"W4c-I-MARKER"));
}

const W4C_II: &str = r#"{"schema_version": "W4c-II-MARKER", "grants": []}"#;

/// W4c (ii): the schema check refuses it; the text is zeroed all the same.
#[test]
fn w4c_ii_a_wrong_schema_version_is_wiped() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(W4C_II))
    }
    probe_reset();
    let _ = refusal(read);
    assert!(
        zeroed_at(&probe_wipes(), owner_of(W4C_II), W4C_II.len()),
        "the stand-in's own owner was zeroed, at its address"
    );
    assert!(!probe_any_holds(b"W4c-II-MARKER"));
}

const W4C_III: &str =
    r#"{"schema_version": "identity_grants.v1", "grants": [], "W4c-III-MARKER": 1}"#;

/// Holds the cancelled row's read back until its load is gone: the flag and
/// the signal that wakes the read once the test sets it.
static W4C_III_OPEN: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
static W4C_III_GATE: std::sync::Condvar = std::sync::Condvar::new();

/// W4c (iii): the load's future is dropped mid-read, so nobody receives the
/// text. The read thread, where it ends up dropping, must zero it there.
#[test]
fn w4c_iii_a_cancelled_load_is_wiped_on_the_read_thread() {
    use std::sync::PoisonError;
    use std::time::Instant;

    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        let mut open = W4C_III_OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        while !*open {
            open = W4C_III_GATE
                .wait(open)
                .unwrap_or_else(PoisonError::into_inner);
        }
        Ok(text(W4C_III))
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let cancelled = runtime.block_on(async {
        TEST_READER.with(|slot| slot.set(Some(read)));
        let load = read_identity_grants_file_with_bytes(Path::new("grants.json"));
        tokio::pin!(load);
        // Polled once (the read thread starts and blocks on the gate), then
        // dropped: a cancel with no clock in it.
        let finished = tokio::select! {
            biased;
            _ = &mut load => true,
            () = std::future::ready(()) => false,
        };
        TEST_READER.with(|slot| slot.set(None));
        !finished
    });
    assert!(cancelled, "the load was still pending when it was dropped");
    *W4C_III_OPEN.lock().unwrap_or_else(PoisonError::into_inner) = true;
    W4C_III_GATE.notify_all();

    // Another test's cancelled read may report too, so look for this one's.
    // Woken by each report, up to the shared hang bound: a slow host still
    // passes, and a missing wipe fails once the bound runs out.
    let deadline = Instant::now() + crate::test_wait::HANG_BOUND;
    let mut reports = super::CANCELLED_READ_WIPES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    loop {
        assert!(
            !reports.iter().any(|wipes| holds(wipes, "W4c-III-MARKER")),
            "no wipe showed the text"
        );
        // This read's own owner, by address: another test's cancelled read
        // reporting a same-length wipe cannot satisfy it.
        if let Some(mine) = try_owner_of(W4C_III)
            && reports
                .iter()
                .any(|wipes| zeroed_at(wipes, mine, W4C_III.len()))
        {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "the read thread zeroed the text nobody took"
        );
        reports = super::CANCELLED_READ_REPORTED
            .wait_timeout(reports, left)
            .map_or_else(|poisoned| poisoned.into_inner().0, |(guard, _)| guard);
    }
}

const W4C_GOOD: &str = r#"{"schema_version": "identity_grants.v1", "grants": []}    "#;

/// W4c twin: on success the caller gets the very bytes that were read, none
/// zeroed on the way out; the zeroing comes when the caller lets them go.
#[test]
fn w4c_a_good_files_bytes_are_handed_back_and_wiped_on_their_drop() {
    fn read(_: &Path, _: crate::config::CheckedFile) -> Read {
        Ok(text(W4C_GOOD))
    }
    probe_reset();
    let (_, bytes) = load(read).expect("the file loads");
    assert_eq!(bytes.expose_bytes(), W4C_GOOD.as_bytes());
    assert!(
        !zero_wipe_in(&probe_wipes(), W4C_GOOD.len()),
        "nothing of the file's length was zeroed before the caller had it"
    );
    let addr = bytes.expose_bytes().as_ptr() as usize;
    assert_eq!(
        addr,
        owner_of(W4C_GOOD),
        "the very buffer the read made, not a clone of it"
    );
    drop(bytes);
    let wipe = probe_wipe_at(addr).expect("the caller's copy was zeroed when dropped");
    assert_eq!(wipe.bytes, vec![0; W4C_GOOD.len()]);
}
