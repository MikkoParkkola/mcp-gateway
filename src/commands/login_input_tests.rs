// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `login` input rows L2-L6 (design W1, W1c): what is read from standard input,
//! and what is refused before anything is sent or stored. Each refusal case
//! breaks ONE thing, so the row names the rule that decided it.

use std::io::Read;

use clap::Parser as _;
use mcp_gateway::cli::{Cli, Command};

use super::{TERMINAL_REFUSAL, run_login_with};
use crate::commands::cli_exit::CliExit;
use crate::commands::cli_exit::saved_login::fixture::private_dir;

/// A reader that fails the row if it is read: a refusal that must come
/// before any byte is taken.
struct NeverRead;

impl Read for NeverRead {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("standard input was read");
    }
}

/// `login` with `flags` after its name; the parsed arguments.
fn parsed(flags: &[&str]) -> Result<mcp_gateway::cli::login::LoginArgs, clap::Error> {
    let mut full = vec!["mcp-gateway", "login"];
    full.extend_from_slice(flags);
    match Cli::try_parse_from(full)?.command {
        Some(Command::Login(args)) => Ok(args),
        other => panic!("not login: {other:?}"),
    }
}

/// The stored state after a refusal: no profile, no key, no intent.
fn nothing_stored(root: &std::path::Path, case: &str) {
    for sub in ["credentials", "profiles", "intents"] {
        let held = std::fs::read_dir(root.join(sub)).map_or(0, Iterator::count);
        assert_eq!(held, 0, "{case}: {sub} holds something");
    }
}

/// A closed local port: a request sent anywhere is refused, so the refusals
/// below are proven by what they leave behind and by their exit.
const NOWHERE: &str = "http://127.0.0.1:9";

/// L2: each refusal exits 2 with nothing stored. One broken thing per case.
#[tokio::test]
async fn bad_keys_are_refused_with_exit_2_and_nothing_stored() {
    let long = vec![b'k'; 4097];
    let cases: [(&str, &[u8]); 6] = [
        ("empty", b""),
        ("only a newline", b"\n"),
        ("whitespace only", b"   \t \n"),
        ("an inner line break", b"abc\ndef\n"),
        ("a control character", b"abc\x07def\n"),
        ("4097 bytes", &long),
    ];
    for (case, input) in cases {
        let root = private_dir();
        let args = parsed(&["--with-token", "--url", NOWHERE]).unwrap();
        let mut stdin = std::io::Cursor::new(input.to_vec());
        let out = run_login_with(args, &mut stdin, false, root.path(), None).await;
        assert_eq!(out.exit(), CliExit::Usage, "{case}");
        assert!(out.stdout().is_empty(), "{case}: stdout");
        nothing_stored(root.path(), case);
    }
}

/// L2b: `login` without `--with-token` refuses before reading anything.
#[tokio::test]
async fn login_without_with_token_refuses_before_reading() {
    let root = private_dir();
    let args = parsed(&["--url", NOWHERE]).unwrap();
    let out = run_login_with(args, &mut NeverRead, false, root.path(), None).await;
    assert_eq!(out.exit(), CliExit::Usage);
    nothing_stored(root.path(), "no --with-token");
}

/// L2c: a key given as an argument is not a thing `login` parses.
#[test]
fn a_key_as_an_argument_is_a_parse_error() {
    let got = parsed(&["--with-token", "--url", NOWHERE, "sk-secret-argument"]);
    let kind = got.err().map(|e| e.kind());
    assert_eq!(kind, Some(clap::error::ErrorKind::UnknownArgument));
    let got = parsed(&["--with-token", "sk-secret-argument", "--url", NOWHERE]);
    assert!(got.is_err(), "an argument key before the flag");
    // Both sides (A1): the flags alone parse.
    assert!(parsed(&["--with-token", "--url", NOWHERE]).is_ok());
}

/// L5: standard input that is a terminal refuses before any byte is read.
#[tokio::test]
async fn a_terminal_is_refused_before_reading() {
    let root = private_dir();
    let args = parsed(&["--with-token", "--url", NOWHERE]).unwrap();
    let out = run_login_with(args, &mut NeverRead, true, root.path(), None).await;
    assert_eq!(out.exit(), CliExit::Usage);
    assert!(out.stderr().contains(TERMINAL_REFUSAL), "{}", out.stderr());
    nothing_stored(root.path(), "terminal");
}

/// L6 (W1c): the terminal sentence is written out here, not read back from the
/// constant (A8): it names a file redirect and a password-manager pipe and has
/// no `echo` example.
#[test]
fn the_terminal_sentence_names_a_redirect_and_a_password_manager() {
    let want = "Standard input is a terminal. Redirect the key from a file, or pipe it from a password manager.";
    assert_eq!(TERMINAL_REFUSAL, want);
    assert!(!TERMINAL_REFUSAL.to_lowercase().contains("echo"));
}
