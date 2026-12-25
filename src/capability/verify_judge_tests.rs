// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `judge` on bytes in hand: no file is read, so the digest and the parse can
//! only be of one buffer. Rows J1 to J7.

use super::Integrity;
use super::lock::{Lock, parse};
use super::parser::parses_on_this_thread;
use super::verify::{Admission, Verdict, judge};
use super::verify_fixture_tests::{cap_yaml, with_pin};

/// A lock listing `rel` under `/r` with the digest of `approved`.
fn lock_of(rel: &str, approved: &[u8], name: &str) -> Lock {
    let text = format!(
        "version: 1\nroots:\n  \"/r\":\n    \"{rel}\": {{sha256: \"{}\", name: {name}}}\n",
        crate::hashing::sha256_hex(approved)
    );
    parse(text.as_bytes()).expect("the fixture lock parses")
}

/// J1: a listed file whose bytes differ is a Mismatch without the parser
/// ever being called, even when the changed bytes parse fine.
#[test]
fn a_listed_mismatch_never_reaches_the_parser() {
    let approved = cap_yaml("foo", "approved");
    let lock = lock_of("a.yaml", approved.as_bytes(), "foo");
    let before = parses_on_this_thread();
    let judged = judge(
        &lock,
        "/r",
        "a.yaml",
        "/r/a.yaml",
        cap_yaml("foo", "edited").as_bytes(),
    );
    assert_eq!(parses_on_this_thread(), before, "the parser was not called");
    assert!(judged.definition.is_none());
    let finding = judged.finding.expect("a finding");
    assert_eq!(finding.verdict, Verdict::Mismatch);
    assert_eq!(finding.name, "foo");
}

/// J2: the definition comes from the bytes that were hashed, not from
/// anything on disk (there is no file).
#[test]
fn the_definition_is_of_the_hashed_bytes() {
    let approved = cap_yaml("foo", "from the buffer");
    let lock = lock_of("a.yaml", approved.as_bytes(), "foo");
    let judged = judge(&lock, "/r", "a.yaml", "/r/a.yaml", approved.as_bytes());
    let definition = judged.definition.expect("served");
    assert_eq!(definition.description, "from the buffer");
    assert_eq!(definition.providers.integrity(), Integrity::Verified);
}

/// J3: raw bytes that are not UTF-8: a different invalid buffer is a
/// Mismatch, the approved invalid buffer is Approved but not loadable.
#[test]
fn listed_bytes_that_are_not_text_are_judged_by_digest() {
    let approved: &[u8] = b"\xff\xfe not yaml";
    let lock = lock_of("a.yaml", approved, "foo");
    let changed = judge(&lock, "/r", "a.yaml", "/r/a.yaml", b"\xff\xfd other bytes");
    assert_eq!(changed.finding.unwrap().verdict, Verdict::Mismatch);
    let same = judge(&lock, "/r", "a.yaml", "/r/a.yaml", approved)
        .finding
        .unwrap();
    assert_eq!(same.verdict, Verdict::Approved);
    assert!(matches!(same.admission, Admission::Rejected(_)));
}

/// J4: approved bytes carrying a stale embedded pin are Verified: the legacy
/// pin check does not veto them.
#[test]
fn a_stale_embedded_pin_does_not_veto_approved_bytes() {
    let approved = with_pin(&cap_yaml("foo", "approved"), &"0".repeat(64));
    let lock = lock_of("a.yaml", approved.as_bytes(), "foo");
    let judged = judge(&lock, "/r", "a.yaml", "/r/a.yaml", approved.as_bytes());
    let definition = judged.definition.expect("served");
    assert_eq!(definition.providers.integrity(), Integrity::Verified);
    assert!(definition.providers.pinned.is_some());
}

/// J5: an unlisted, unparseable file is a rejected finding with no name and no
/// definition, and does not disturb a valid approval beside it.
#[test]
fn an_unlisted_malformed_file_is_a_finding_with_no_name() {
    let approved = cap_yaml("foo", "approved");
    let lock = lock_of("a.yaml", approved.as_bytes(), "foo");
    let bad = judge(&lock, "/r", "b.yaml", "/r/b.yaml", b"name: [unclosed");
    assert!(bad.definition.is_none());
    let finding = bad.finding.expect("a finding");
    assert_eq!(
        (finding.verdict, finding.name.as_str()),
        (Verdict::Unapproved, "")
    );
    assert!(matches!(finding.admission, Admission::Rejected(why) if !why.is_empty()));
    let good = judge(&lock, "/r", "a.yaml", "/r/a.yaml", approved.as_bytes());
    assert!(good.definition.is_some());
}

/// J6, J7: an approved file that parses but fails the structural checks is
/// Approved and not loadable; the name it parsed as is not reserved by that
/// rejection, so an unlisted file with that name is admitted as Unapproved.
#[test]
fn a_rejected_approval_does_not_reserve_its_parsed_name() {
    let invalid = "name: \"bad name!\"\ndescription: refused by the loader\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n";
    let lock = lock_of("a.yaml", invalid.as_bytes(), "listed");
    let approved = judge(&lock, "/r", "a.yaml", "/r/a.yaml", invalid.as_bytes());
    let finding = approved.finding.expect("a finding");
    assert_eq!(finding.verdict, Verdict::Approved);
    assert!(matches!(finding.admission, Admission::Rejected(_)));
    assert!(approved.definition.is_none());
    let other = judge(
        &lock,
        "/r",
        "c.yaml",
        "/r/c.yaml",
        cap_yaml("bad_name", "x").as_bytes(),
    );
    assert_eq!(other.finding.unwrap().verdict, Verdict::Unapproved);
}
