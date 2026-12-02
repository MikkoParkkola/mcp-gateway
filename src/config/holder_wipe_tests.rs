// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows W4a and W4b: the holders of a config file's and an env file's text
//! wipe it, on a refusal and when the holder goes. Seen through the owners'
//! test probe; since D5b PR 1 the read itself wipes its buffer, so what each
//! row adds is the holder's own copy.

use std::path::PathBuf;

use crate::config::{EnvOverlay, PENDING_SLOT_PREFIX};
use crate::wiped_bytes::{
    ProbeWipe, probe_allocations, probe_any_holds, probe_reset, probe_wipes,
};

/// A temp file holding `text`, private to its owner on every platform (0600
/// on Unix, an owner-only ACL on Windows) so the guarded read takes it; kept
/// alive with its path.
pub(super) fn file(name: &str, text: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write owner-only");
    (dir, path)
}

/// Whether some wipe since the last reset covered `len` bytes, all zero.
fn zero_wipe_of(len: usize) -> bool {
    zero_wipe_in(&probe_wipes(), len)
}

/// Whether some wipe in `wipes` covered `len` bytes, all zero.
fn zero_wipe_in(wipes: &[ProbeWipe], len: usize) -> bool {
    wipes
        .iter()
        .any(|w| w.bytes.len() == len && w.bytes.iter().all(|b| *b == 0))
}

/// Every owner allocated since the reset has an all-zero wipe at its own
/// address.
fn every_owner_zeroed() {
    owners_zeroed(&probe_allocations(), &probe_wipes());
}

/// Every owner in `owners` has an all-zero wipe in `wipes` at its own address,
/// counted per address: an address the allocator reused needs one zeroed wipe
/// for each owner it held, so one wipe never stands in for two owners. (A
/// plain `String` copy is no owner and is not seen here; the types and row
/// W6, which would see the borrow such a copy needs, rule it out.)
fn owners_zeroed(owners: &[(usize, usize)], wipes: &[ProbeWipe]) {
    let mut held = std::collections::BTreeMap::<usize, usize>::new();
    for (addr, _) in owners {
        *held.entry(*addr).or_default() += 1;
    }
    for (addr, n) in held {
        let here: Vec<_> = wipes.iter().filter(|w| w.addr == addr).collect();
        assert!(
            here.len() >= n,
            "{n} owner(s) at {addr:#x}, {} zeroed",
            here.len()
        );
        assert!(
            here.iter().all(|w| w.bytes.iter().all(|b| *b == 0)),
            "an owner at {addr:#x} kept data"
        );
    }
}

/// W4a: a refused config file's text is wiped, and a loaded one's text is
/// readable until its `ConfigFile` drops and wiped at that drop.
#[test]
fn w4a_a_refused_config_file_is_wiped_and_a_loaded_one_on_drop() {
    let marker = "W4a-REFUSED-MARKER";
    let text = format!("server:\n  name: \"{marker} ${{{PENDING_SLOT_PREFIX}1}}\"\n");
    let (_refused_dir, path) = file("gateway.yaml", &text);
    probe_reset();
    assert!(
        super::ConfigFile::read(path).is_err(),
        "a reserved name is refused"
    );
    assert!(zero_wipe_of(text.len()), "the refused text was wiped");
    every_owner_zeroed();
    assert!(!probe_any_holds(marker.as_bytes()));

    let marker = "W4a-LOADED-MARKER";
    let text = format!("server:\n  name: {marker}\n");
    let (_loaded_dir, path) = file("gateway.yaml", &text);
    let loaded = super::ConfigFile::read(path).expect("the file loads");
    assert!(loaded.text().contains(marker), "readable until the drop");
    probe_reset();
    drop(loaded);
    assert!(
        zero_wipe_of(text.len()),
        "dropping the ConfigFile wipes its text"
    );
}

/// W4b, refused: a file with a value and then a malformed line. Once the
/// overlay under construction drops, the file's bytes AND the value already
/// inserted were wiped (two markers, two lengths, asserted apart).
#[test]
fn w4b_a_refused_env_file_and_its_parsed_value_are_wiped() {
    let value = "W4b-VALUE-MARKER-0123456789";
    let text = format!("W4B_KEY={value}\nW4B BAD LINE\n");
    let (_dir, path) = file(".env", &text);
    probe_reset();
    let mut overlay = EnvOverlay::default();
    assert!(
        overlay.apply_file(&path).is_err(),
        "a malformed line is refused"
    );
    drop(overlay);
    assert!(zero_wipe_of(text.len()), "the file's bytes were wiped");
    assert!(
        zero_wipe_of(value.len()),
        "the value already inserted was wiped"
    );
    every_owner_zeroed();
    assert!(!probe_any_holds(value.as_bytes()));
}

/// W4b, loaded: no value is wiped while an `Arc` of the overlay lives, and
/// the text and each value are wiped when the last one drops. The owners are
/// taken before the `Arc`s, so the last check covers the overlay's own.
#[test]
fn w4b_a_loaded_env_file_is_wiped_when_its_last_overlay_goes() {
    let value = "W4b-LOADED-MARKER-abcdefghijkl";
    let text = format!("W4B_KEY={value}\n");
    let (_dir, path) = file(".env", &text);
    probe_reset();
    let mut overlay = EnvOverlay::default();
    overlay.apply_file(&path).expect("the env file loads");
    let owners = probe_allocations();
    let mark = probe_wipes().len();
    let shared = std::sync::Arc::new(overlay);
    let held = std::sync::Arc::clone(&shared);
    drop(shared);
    assert!(
        !zero_wipe_in(&probe_wipes()[mark..], value.len()),
        "no value is wiped while an Arc lives"
    );
    drop(held);
    let after = probe_wipes().split_off(mark);
    assert!(
        zero_wipe_in(&after, text.len()),
        "the text was wiped at the last drop"
    );
    assert!(
        zero_wipe_in(&after, value.len()),
        "the value was wiped at the last drop"
    );
    owners_zeroed(&owners, &probe_wipes());
}
