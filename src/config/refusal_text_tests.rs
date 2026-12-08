// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W5, the config file's and an env file's half: no refusal a load gives
//! holds the file's text. Each case puts a marker in a VALUE at the fault;
//! the refusal, as an operator reads it, must not contain it. Names may
//! appear (a variable name, a key name), values never.

// Fixtures are owner-only on every platform, so the guarded read's mode or
// ACL check passes and the refusal under test is the one the row means.
use super::holder_wipe_tests::file;
use crate::config::{Config, EnvOverlay, PENDING_SLOT_PREFIX};

/// The refusal `load` gives for `text` as gateway.yaml, as the operator reads
/// it (the whole cause chain).
fn config_refusal(text: &str) -> String {
    let (_dir, path) = file("gateway.yaml", text);
    match Config::load(Some(&path)) {
        Err(e) => {
            let refusal = format!("{e:#}");
            assert!(
                !refusal.contains("lets other users"),
                "the mode check, not the row's refusal: {refusal}"
            );
            refusal
        }
        Ok(_) => panic!("expected a refusal for:\n{text}"),
    }
}

#[test]
fn w5_a_reserved_name_refusal_holds_no_value() {
    let text = format!("server:\n  name: \"W5-C1-VALUE ${{{PENDING_SLOT_PREFIX}1}}\"\n");
    let refusal = config_refusal(&text);
    assert!(
        refusal.contains(PENDING_SLOT_PREFIX),
        "names the reference: {refusal}"
    );
    assert!(!refusal.contains("W5-C1-VALUE"), "{refusal}");
}

#[test]
fn w5_yaml_that_does_not_parse_holds_no_value() {
    let refusal = config_refusal("server:\n  name: [W5-C2-VALUE, {unclosed\n");
    // The parser's own refusal, which gives a position; no other refusal a
    // load can give here does.
    assert!(
        refusal.contains(" column "),
        "the YAML parse refusal: {refusal}"
    );
    assert!(!refusal.contains("W5-C2-VALUE"), "{refusal}");
}

#[test]
fn w5_an_unread_key_refusal_holds_no_value() {
    let refusal = config_refusal("server:\n  w5_unknown_key: W5-C3-VALUE\n");
    assert!(
        refusal.contains("w5_unknown_key"),
        "the unread-key refusal names the key: {refusal}"
    );
    assert!(!refusal.contains("W5-C3-VALUE"), "{refusal}");
}

#[test]
fn w5_a_malformed_env_line_refusal_holds_no_value() {
    // The marker in a VALUE position too: an assignment whose quoted value
    // never closes, so the parser fails inside the value itself.
    for (body, marker) in [
        ("GOOD=1\nW5 BAD LINE W5-C4-VALUE\n", "W5-C4-VALUE"),
        (
            "GOOD=1\nW5_KEY=\"W5-C4-QUOTED-VALUE\n",
            "W5-C4-QUOTED-VALUE",
        ),
    ] {
        let (_dir, path) = file(".env", body);
        let mut overlay = EnvOverlay::default();
        let refusal = match overlay.apply_file(&path) {
            Err(e) => format!("{e:#}"),
            Ok(()) => panic!("a malformed line must be refused: {body}"),
        };
        assert!(
            !refusal.contains("lets other users"),
            "the mode check, not the row's refusal: {refusal}"
        );
        assert!(
            refusal.contains("is not a KEY=value assignment"),
            "the env parse refusal: {refusal}"
        );
        assert!(!refusal.contains(marker), "{refusal}");
    }
}

/// W7, the holder cases (erratum E2, PR 2): `Debug`, both forms, of a
/// loaded `ConfigFile` and of an `EnvOverlay` holding a marker contains no
/// marker.
#[test]
fn w7_the_holders_debug_prints_no_text() {
    let (_dir, path) = file("gateway.yaml", "server:\n  name: W7-CONFIG-MARKER\n");
    let config_file = super::ConfigFile::read(path).expect("the config file reads");
    let shown = format!("{config_file:?} {config_file:#?}");
    assert!(!shown.contains("W7-CONFIG-MARKER"), "{shown}");

    let (_env_dir, env) = file(".env", "W7_KEY=W7-ENV-MARKER\n");
    let mut overlay = EnvOverlay::default();
    overlay.apply_file(&env).expect("the env file loads");
    let shown = format!("{overlay:?} {overlay:#?}");
    assert!(!shown.contains("W7-ENV-MARKER"), "{shown}");
}
