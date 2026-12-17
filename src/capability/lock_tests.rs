// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Lock format v1 and the sticky lock state. Rows P1, P2, P3, C0, T21, T25b.

use super::lock::parse;
use super::lock_place::{Misplaced, Observed, Unreadable};
use super::lock_state::{LockMode, LockState};

const HEX: &str = "3f1c0a9be1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6d5e4f30211203948576";

fn lock_text(root: &str, path: &str, name: &str) -> String {
    format!(
        "version: 1\nroots:\n  \"{root}\":\n    {}: {{sha256: \"{HEX}\", name: {name}}}\n",
        crate::yaml::double_quoted(path)
    )
}

fn good() -> super::lock::Lock {
    parse(lock_text("/caps", "weather/forecast.yaml", "forecast").as_bytes())
        .expect("a v1 lock parses")
}

/// P1 (LOCK.6 format): an entry is found by the root as written and the
/// relative path.
#[test]
fn a_v1_lock_resolves_entries_by_root_and_relative_path() {
    let lock = good();
    let entry = lock.get("/caps", "weather/forecast.yaml").expect("listed");
    assert_eq!(entry.sha256, HEX);
    assert_eq!(entry.name, "forecast");
    assert!(lock.get("/caps", "weather/other.yaml").is_none());
    assert!(lock.get("/other", "weather/forecast.yaml").is_none());
    assert_eq!(lock.len(), 1);
    // Two roots may share a relative path; a root's spelling is its key.
    let two = format!(
        "version: 1\nroots:\n  \"/caps\":\n    \"a.yaml\": {{sha256: \"{HEX}\", name: one}}\n  \"/caps/\":\n    \"a.yaml\": {{sha256: \"{HEX}\", name: two}}\n"
    );
    let two = parse(two.as_bytes()).expect("two roots parse");
    assert_eq!(two.get("/caps", "a.yaml").unwrap().name, "one");
    assert_eq!(two.get("/caps/", "a.yaml").unwrap().name, "two");
}

/// P2: an entry with no `name` makes the whole lock unparseable, as does any
/// other deviation from the v1 shape.
#[test]
fn a_lock_entry_without_a_name_is_unparseable() {
    assert!(
        parse(lock_text("/caps", "a.yaml", "a").as_bytes()).is_ok(),
        "control"
    );
    let no_name =
        format!("version: 1\nroots:\n  \"/caps\":\n    \"a.yaml\": {{sha256: \"{HEX}\"}}\n");
    assert!(parse(no_name.as_bytes()).is_err(), "no name");
    // A valid sibling beside the nameless entry does not save the document.
    let mixed = format!(
        "version: 1\nroots:\n  \"/caps\":\n    \"b.yaml\": {{sha256: \"{HEX}\", name: b}}\n    \"a.yaml\": {{sha256: \"{HEX}\"}}\n"
    );
    assert!(
        parse(mixed.as_bytes()).is_err(),
        "nameless entry beside a valid one"
    );
    // The pre-name shape: a bare digest string.
    let bare = format!("version: 1\nroots:\n  \"/caps\":\n    \"a.yaml\": \"{HEX}\"\n");
    assert!(parse(bare.as_bytes()).is_err(), "bare digest");
    let no_sha = "version: 1\nroots:\n  \"/caps\":\n    \"a.yaml\": {name: a}\n";
    assert!(parse(no_sha.as_bytes()).is_err(), "no sha256");
    let short = "version: 1\nroots:\n  \"/caps\":\n    \"a.yaml\": {sha256: abc, name: a}\n";
    assert!(parse(short.as_bytes()).is_err(), "sha256 not 64 hex");
    let v2 = lock_text("/caps", "a.yaml", "a").replace("version: 1", "version: 2");
    assert!(parse(v2.as_bytes()).is_err(), "unknown version");
    let extra = format!("{}extra: 1\n", lock_text("/caps", "a.yaml", "a"));
    assert!(parse(extra.as_bytes()).is_err(), "unknown top-level key");
    assert!(parse(b"").is_err(), "empty");
    assert!(parse(b"version: 1\nroots:\n  \"/caps\":\n    \"a.yaml\": {sha").is_err());
}

/// P3 (LOCK.5, parse half): the limit is exact.
#[test]
fn a_lock_over_four_mib_does_not_parse() {
    let mut text = lock_text("/caps", "a.yaml", "a");
    // The limit as specified (4 MiB), not read back from the implementation.
    let pad = 4_194_304 - text.len();
    text.push_str(&"#".repeat(pad - 1));
    text.push('\n');
    assert_eq!(text.len(), 4_194_304);
    assert!(parse(text.as_bytes()).is_ok(), "exactly the limit parses");
    text.push('#');
    assert!(parse(text.as_bytes()).is_err(), "one byte over does not");
}

/// P2: a key must name a file below its root.
#[test]
fn a_key_outside_its_root_makes_the_lock_unparseable() {
    for key in ["", "/etc/x.yaml", "../x.yaml", "a/../../x.yaml"] {
        let text = lock_text("/caps", key, "a");
        assert!(parse(text.as_bytes()).is_err(), "key {key:?}");
    }
    assert!(parse(lock_text("/caps", "a/./b.yaml", "a").as_bytes()).is_ok());
}

/// P2: a key is stored in the form the loader looks files up by (`/`
/// separators, no `.` or empty step), so an entry spelled another way still
/// lists the file; two spellings of one file are one entry too many.
#[test]
fn a_key_is_stored_in_the_form_the_loader_looks_up() {
    for key in ["a/./b.yaml", "a//b.yaml", "a\\b.yaml"] {
        let lock = parse(lock_text("/caps", key, "a").as_bytes()).expect(key);
        assert!(lock.get("/caps", "a/b.yaml").is_some(), "key {key:?}");
    }
    let twice = format!(
        "version: 1\nroots:\n  \"/caps\":\n    \"a/b.yaml\": {{sha256: \"{HEX}\", name: one}}\n    \"a//b.yaml\": {{sha256: \"{HEX}\", name: two}}\n"
    );
    assert!(
        parse(twice.as_bytes()).is_err(),
        "two spellings of one file"
    );
}

/// C0 (LOCK.1): degraded-open only until a lock has been read in this
/// process.
#[test]
fn no_good_lock_yet_is_degraded_open() {
    let mut state = LockState::default();
    assert_eq!(state.mode(), LockMode::DegradedOpen);
    state.refresh(Observed::Missing);
    assert_eq!(state.mode(), LockMode::DegradedOpen);
    state.refresh(Observed::Unreadable(Unreadable::Parse("bad".into())));
    assert_eq!(state.mode(), LockMode::DegradedOpen);
    state.refresh(Observed::Misplaced(Misplaced::ThroughRoot));
    assert_eq!(state.mode(), LockMode::DegradedOpen);
    state.refresh(Observed::Present(good()));
    assert!(matches!(state.mode(), LockMode::Enforced(l) if l.len() == 1));
}

/// T21, T25, T25b (LOCK.1): after a good read, every later bad read keeps the
/// last good lock in force and shows in the observed state; a new good read
/// replaces it.
#[test]
fn the_last_good_lock_survives_every_bad_read() {
    let first = good();
    let second = parse(lock_text("/caps", "b.yaml", "b").as_bytes()).unwrap();
    for bad in [
        Observed::Unreadable(Unreadable::Parse("truncated".into())),
        Observed::Unreadable(Unreadable::TooLarge),
        Observed::Unreadable(Unreadable::NotRegular),
        Observed::Unreadable(Unreadable::Swapping),
        Observed::Missing,
        Observed::Misplaced(Misplaced::OutsideDir),
        Observed::Misplaced(Misplaced::AliasesConfig),
    ] {
        let mut state = LockState::default();
        state.refresh(Observed::Present(first.clone()));
        state.refresh(bad.clone());
        assert_eq!(state.observed(), &bad);
        assert!(
            matches!(state.mode(), LockMode::Enforced(l) if *l == first),
            "still enforcing the last good lock after {bad:?}"
        );
        state.refresh(Observed::Present(second.clone()));
        assert!(matches!(state.mode(), LockMode::Enforced(l) if *l == second));
    }
}

/// Adding an entry and writing the lock out keeps every other entry, in
/// roots the gateway is no longer configured with too, quotes a Windows path
/// so it parses back, and the lock's digest is that of its text.
#[test]
fn a_lock_with_an_entry_added_round_trips_and_keeps_the_others() {
    use super::lock::Entry;
    let windows = "C:\\caps\\team";
    let text = format!(
        "version: 1\nroots:\n  {}:\n    \"old.yaml\": {{sha256: \"{HEX}\", name: old}}\n  \"/gone\":\n    \"x.yaml\": {{sha256: \"{HEX}\", name: kept}}\n",
        crate::yaml::double_quoted(windows)
    );
    let lock = parse(text.as_bytes()).expect("parses");
    assert_eq!(lock.digest(), crate::hashing::sha256_hex(text.as_bytes()));
    let entry = Entry {
        sha256: "a".repeat(64),
        name: "fresh".to_owned(),
    };
    let next = lock.with_entry(windows, "dir\\new.yaml", entry.clone());
    let written = next.to_yaml();
    assert_eq!(
        next.digest(),
        crate::hashing::sha256_hex(written.as_bytes())
    );
    let back = parse(written.as_bytes()).expect("the written lock parses");
    assert_eq!(back.len(), 3);
    assert_eq!(
        back.get("/gone", "x.yaml").map(|e| e.name.as_str()),
        Some("kept")
    );
    assert_eq!(
        back.get(windows, "old.yaml").map(|e| e.name.as_str()),
        Some("old")
    );
    assert_eq!(back.get(windows, "dir/new.yaml"), Some(&entry));
    assert!(back.has_name("fresh"));
    assert_eq!(back.digest(), next.digest());
}
