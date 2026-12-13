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

/// The stored state after a refusal: no profile, no key, no intent. Only a
/// missing folder counts as empty; any other read error fails the row.
fn nothing_stored(root: &std::path::Path, case: &str) {
    for sub in ["credentials", "profiles", "intents"] {
        let held = match std::fs::read_dir(root.join(sub)) {
            Ok(dir) => dir.count(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => panic!("{case}: {sub}: {e}"),
        };
        assert_eq!(held, 0, "{case}: {sub} holds something");
    }
}

/// Endless `k` bytes that panic when more than `limit` bytes are asked for in
/// all: a login that reads past its bound (or waits for an end) fails here.
struct Endless {
    served: usize,
    limit: usize,
}

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let room = self.limit.saturating_sub(self.served);
        assert!(room > 0, "read past {} bytes", self.limit);
        let n = buf.len().min(room);
        buf[..n].fill(b'k');
        self.served += n;
        Ok(n)
    }
}

/// L2: each refusal exits 2 with nothing stored and nothing sent (a loopback
/// gateway that would sign any key in counts its requests). One broken thing
/// per case.
#[tokio::test]
async fn bad_keys_are_refused_with_exit_2_and_nothing_stored() {
    let long = vec![b'k'; 4097];
    let cases: [(&str, &[u8]); 12] = [
        ("4097 bytes", &long),
        ("empty", b""),
        ("only a newline", b"\n"),
        ("spaces only", b"     \n"),
        ("a leading space", b" abc\n"),
        ("a trailing space", b"abc \n"),
        ("a leading tab", b"\tabc\n"),
        ("an inner line break", b"abc\ndef\n"),
        ("a control character", b"abc\x07def\n"),
        ("two trailing LF", b"abc\n\n"),
        ("two trailing CRLF", b"abc\r\n\r\n"),
        ("not UTF-8", b"abc\xff\xfe\n"),
    ];
    for (case, input) in cases {
        let gw =
            super::probe_tests::gateway(200, r#"{"auth":{"enabled":true,"signed_in":true}}"#).await;
        let root = private_dir();
        let args = parsed(&["--with-token", "--url", &gw.base]).unwrap();
        let mut stdin = std::io::Cursor::new(input.to_vec());
        let out = run_login_with(args, &mut stdin, false, root.path(), None).await;
        assert_eq!(out.exit(), CliExit::Usage, "{case}");
        assert!(out.stdout().is_empty(), "{case}: stdout");
        assert!(gw.requests().is_empty(), "{case}: a request was sent");
        nothing_stored(root.path(), case);
    }
}

/// L2d: a key of 4097 bytes is refused after at most one byte past the bound
/// is read, even when the input never ends.
#[tokio::test]
async fn an_endless_input_is_refused_at_the_bound() {
    let gw =
        super::probe_tests::gateway(200, r#"{"auth":{"enabled":true,"signed_in":true}}"#).await;
    let root = private_dir();
    let args = parsed(&["--with-token", "--url", &gw.base]).unwrap();
    // 4099 bytes are served in all (a 4096-byte key, a CRLF, and the byte that
    // shows the overflow); the next read would panic.
    let mut stdin = Endless {
        served: 0,
        limit: 4099,
    };
    let out = run_login_with(args, &mut stdin, false, root.path(), None).await;
    assert_eq!(out.exit(), CliExit::Usage);
    assert!(gw.requests().is_empty(), "a request was sent");
    nothing_stored(root.path(), "4097 bytes");
}

/// L2b: `login` without `--with-token` refuses before reading anything or
/// sending anything.
#[tokio::test]
async fn login_without_with_token_refuses_before_reading() {
    let gw =
        super::probe_tests::gateway(200, r#"{"auth":{"enabled":true,"signed_in":true}}"#).await;
    let root = private_dir();
    let args = parsed(&["--url", &gw.base]).unwrap();
    let out = run_login_with(args, &mut NeverRead, false, root.path(), None).await;
    assert_eq!(out.exit(), CliExit::Usage);
    assert!(gw.requests().is_empty(), "a request was sent");
    nothing_stored(root.path(), "no --with-token");
}

/// L2c: a key given as an argument is not a thing `login` parses.
#[test]
fn a_key_as_an_argument_is_a_parse_error() {
    const URL: &str = "https://gateway.test";
    let got = parsed(&["--with-token", "--url", URL, "sk-secret-argument"]);
    let kind = got.err().map(|e| e.kind());
    assert_eq!(kind, Some(clap::error::ErrorKind::UnknownArgument));
    let got = parsed(&["--with-token", "sk-secret-argument", "--url", URL]);
    assert!(got.is_err(), "an argument key before the flag");
    // Both sides (A1): the flags alone parse.
    assert!(parsed(&["--with-token", "--url", URL]).is_ok());
}

/// L5: standard input that is a terminal refuses before any byte is read or
/// any request is sent.
#[tokio::test]
async fn a_terminal_is_refused_before_reading() {
    let gw =
        super::probe_tests::gateway(200, r#"{"auth":{"enabled":true,"signed_in":true}}"#).await;
    let root = private_dir();
    let args = parsed(&["--with-token", "--url", &gw.base]).unwrap();
    let out = run_login_with(args, &mut NeverRead, true, root.path(), None).await;
    assert_eq!(out.exit(), CliExit::Usage);
    assert!(out.stderr().contains(TERMINAL_REFUSAL), "{}", out.stderr());
    assert!(gw.requests().is_empty(), "a request was sent");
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
