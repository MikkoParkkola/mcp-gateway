// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W9: env-file bytes go once the load is done with them. The real
//! loader over two env files; the probe counts zeroed records by the first
//! file's length, which no other buffer in the load shares.
//! Class (v), the per-process digest key, comes with the keyed digest itself.

use std::path::{Path, PathBuf};

use super::holder_wipe_tests::file;
use crate::config::Config;
use crate::wiped_bytes::{probe_reset, probe_wipes};

/// A gateway.yaml listing `env_files`, in order.
fn config_listing(env_files: &[&Path]) -> (tempfile::TempDir, PathBuf) {
    use std::fmt::Write as _;
    let mut text = String::from("env_files:\n");
    for path in env_files {
        // Single-quoted: YAML reads a Windows path's backslashes literally,
        // and a quote inside the path is doubled, as single quotes escape it.
        let quoted = path.display().to_string().replace('\'', "''");
        writeln!(text, "  - '{quoted}'").expect("write to a String");
    }
    file("gateway.yaml", &text)
}

/// The refusal a load of a config listing `first` then `second` gives.
fn refusal(first: &str, second: &str) -> (String, PathBuf) {
    let (_a_dir, a) = file("a.env", first);
    let (_b_dir, b) = file("b.env", second);
    let (_dir, config) = config_listing(&[&a, &b]);
    match Config::load_evaluated(Some(&config)) {
        Err(e) => (format!("{e:#}"), b),
        Ok(_) => panic!("expected a refusal"),
    }
}

/// W9 (i): both in-load readers of the env text still see it: the
/// substitution scan and the line lookup name the second file (and its line).
#[test]
fn w9_i_the_in_load_readers_see_live_text() {
    let (refusal_text, b) = refusal("W9_A=1\n", "W9_B=${W9_A}\n");
    assert!(
        refusal_text.contains(&b.display().to_string()) && refusal_text.contains("W9_A"),
        "the substitution names the file: {refusal_text}"
    );

    let (refusal_text, b) = refusal("W9_A=1\n", "W9_C=2\nMCPGW_PENDING_SLOT_W9=3\n");
    assert!(
        refusal_text.contains(&format!("{} line 2", b.display())),
        "the reserved name is placed: {refusal_text}"
    );
}

/// Zeroed records of exactly `len` bytes on this thread; panics on a record
/// of that length that still holds data.
fn zeroed_records_of(len: usize) -> usize {
    let records: Vec<_> = probe_wipes()
        .into_iter()
        .filter(|w| w.bytes.len() == len)
        .collect();
    assert!(
        records.iter().all(|w| w.bytes.iter().all(|b| *b == 0)),
        "a record of length {len} kept data"
    );
    records.len()
}

/// W9 (ii) to (iv): after a clean load the overlay keeps no env text yet
/// still answers; the revision's copy is zeroed when the inputs go; and the
/// change check still tells an edited, a deleted and a restored file apart.
#[test]
fn w9_a_clean_load_keeps_no_env_text_and_still_sees_changes() {
    let value = "W9-CLEAN-MARKER-0123456789abcdef";
    let first = format!("W9_KEY={value}\n");
    let second = "W9_OTHER=1\n";
    let (_a_dir, a) = file("a.env", &first);
    let (_b_dir, b) = file("b.env", second);
    let (_dir, config) = config_listing(&[&a, &b]);
    let config_len = std::fs::metadata(&config).expect("config").len();
    assert!(
        second.len() != first.len() && usize::try_from(config_len).ok() != Some(first.len()),
        "the first env file's length is unique in the load"
    );

    probe_reset();
    let evaluated = Config::load_evaluated(Some(&config)).expect("the config loads");
    assert!(
        !evaluated.overlay.holds_source_text(),
        "(ii) no env text is held"
    );
    assert_eq!(evaluated.overlay.resolve("W9_KEY").as_deref(), Some(value));
    assert_eq!(
        zeroed_records_of(first.len()),
        1,
        "(ii) one record: the overlay's own text"
    );

    let crate::config::Evaluated {
        overlay, inputs, ..
    } = evaluated;
    drop(inputs);
    assert_eq!(
        zeroed_records_of(first.len()),
        2,
        "(iii) the revision's copy is zeroed too"
    );

    assert!(!overlay.differs_on_disk(&a), "(iv) unchanged");
    let edited = first.replacen("W9-CLEAN", "W9-CLEAX", 1);
    std::fs::write(&a, &edited).expect("edit in place");
    assert!(
        overlay.differs_on_disk(&a),
        "(iv) one byte changed, same length"
    );
    std::fs::remove_file(&a).expect("delete");
    assert!(overlay.differs_on_disk(&a), "(iv) deleted");
    let (_restored_dir, restored) = file("a.env", &first);
    std::fs::rename(&restored, &a).expect("restore");
    assert!(
        !overlay.differs_on_disk(&a),
        "(iv) the original bytes are back"
    );
}

/// W9, fail closed: an overlay whose env text is already gone when the load
/// reaches its readers is refused, never loaded. In a release build the text
/// accessor cannot panic, so without this refusal the substitution scan would
/// read an empty file and pass. Proven red/green with `--release`.
#[test]
fn w9_a_load_refuses_an_overlay_whose_text_is_already_gone() {
    // A file whose substitution the scan must refuse, if it could read it.
    let (_a_dir, a) = file("a.env", "W9_A=1\n");
    let (_b_dir, b) = file("b.env", "W9_B=${W9_A}\n");
    let mut overlay = crate::config::EnvOverlay::default();
    overlay.apply_file(&a).expect("a loads");
    overlay.apply_file(&b).expect("b loads");
    overlay.drop_source_texts();
    let paths = crate::config::ResolvedEnvFiles::new(vec![a, b], false);
    match Config::finish(None, overlay, paths, super::super::Expansion::Resolve) {
        Err(e) => assert!(
            e.to_string().contains("released before the load read it"),
            "the refusal says why: {e}"
        ),
        Ok(_) => panic!("an overlay with no env text left was loaded"),
    }
}
