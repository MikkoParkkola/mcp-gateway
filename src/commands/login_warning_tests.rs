// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row R3b (design W12), the command layer: an accepted login whose previous
//! key could not be deleted still exits 0 and says, once, that the next login
//! or logout removes it; the other two outcomes say nothing of the kind.

use super::{PREVIOUS_KEY_WARNING, accepted_outcome};
use crate::cli::credential::PreviousKey;
use crate::commands::cli_exit::CliExit;

const KEY: &str = "canary-key-3b9d71e4a2c80f65";

/// The text a login printed, standard output and standard error together.
fn printed(previous: PreviousKey) -> (CliExit, String) {
    let out = accepted_outcome("https://gateway.test", KEY, previous);
    let text = format!("{}{}", String::from_utf8_lossy(out.stdout()), out.stderr());
    (out.exit(), text)
}

#[test]
fn a_left_previous_key_exits_0_and_warns_once() {
    let (exit, text) = printed(PreviousKey::Left);
    assert_eq!(exit, CliExit::Ok, "{text}");
    assert_eq!(text.matches(PREVIOUS_KEY_WARNING).count(), 1, "{text}");
    for part in ["default", "https://gateway.test", "****0f65"] {
        assert!(text.contains(part), "{part} missing from {text:?}");
    }
    assert!(!text.contains(KEY), "the key was printed: {text:?}");
}

#[test]
fn no_left_key_no_warning() {
    for previous in [PreviousKey::None, PreviousKey::Removed] {
        let (exit, text) = printed(previous);
        assert_eq!(exit, CliExit::Ok, "{previous:?}: {text}");
        assert!(!text.contains(PREVIOUS_KEY_WARNING), "{previous:?}: {text}");
        assert!(
            text.contains("****0f65"),
            "{previous:?}: the accepted line is missing: {text}"
        );
    }
}

/// W12's wording, written out (A8): the warning names what happens next.
#[test]
fn the_warning_names_the_next_login_or_logout() {
    let want = "The old stored key could not be removed; the next login or logout removes it.";
    assert_eq!(PREVIOUS_KEY_WARNING, want);
}
