// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! macOS keychain entries written and read through `/usr/bin/security`, so
//! that an updated gateway can still read them.
//!
//! Every row uses temporary keychains it makes itself, never the login
//! keychain. Each is deleted through `security` at the end, which also takes it
//! off the user's search list, should `create-keychain` have put it there.
//! Rows about what `security` is asked, or how it fails, put a small script in
//! its place.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use security_framework::os::macos::keychain::SecKeychain;

use super::Config;
use super::keychain::{KeychainError, KeychainRead, security_program, with_test_keychain};
use super::keychain_macos::MacKeychain;
use crate::secret_store::{
    NewSecret, SaveError, SecretStore, StoreError, Vault, save_secrets, unused_entries,
};

const SECURITY: &str = "/usr/bin/security";
const PREFIX: &str = "mcp-gateway:base64:";
const VALUE: &str = "kc-sentinel-7f3a-0123456789abcdef";
const NAME: &str = "mcp-gateway.row.1.00ff";

fn base64(value: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

/// `/usr/bin/security` with `args`, killed after 10 s: a window nobody
/// answers must not hang the suite. `None` if it gave no answer.
fn bounded(args: &[&str]) -> Option<Output> {
    let mut child = Command::new(SECURITY)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    // The output is a few lines, so a full pipe cannot hold the child.
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn security(args: &[&str]) -> Output {
    bounded(args).unwrap_or_else(|| panic!("security {} gave no answer in 10 s", args[0]))
}

fn done(args: &[&str]) {
    let out = security(args);
    assert!(out.status.success(), "security {} failed: {out:?}", args[0]);
}

/// An unlocked temporary keychain in a folder called `folder`.
struct Temporary {
    dir: tempfile::TempDir,
    path: PathBuf,
}

impl Temporary {
    fn new(folder: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let parent = dir.path().join(folder);
        std::fs::create_dir_all(&parent).expect("keychain folder");
        let path = parent.join("row.keychain-db");
        let made = Self { dir, path };
        done(&["create-keychain", "-p", "temporary", made.text()]);
        done(&["unlock-keychain", "-p", "temporary", made.text()]);
        made
    }

    fn text(&self) -> &str {
        self.path.to_str().expect("a UTF-8 path")
    }

    /// The product's keychain, pinned to this one.
    fn store(&self) -> MacKeychain {
        MacKeychain::with_keychain(&self.path, Duration::from_secs(2), Duration::ZERO)
    }

    /// An entry as a user makes it by hand, with the marker.
    fn by_hand(&self, name: &str, value: &str) {
        done(&[
            "add-generic-password",
            "-a",
            "mcp-gateway",
            "-j",
            "mcp-gateway",
            "-s",
            name,
            "-w",
            value,
            self.text(),
        ]);
    }

    /// An entry as the pre-releases wrote it: by the program itself, no marker.
    fn by_a_beta(&self, name: &str, value: &str) {
        SecKeychain::open(&self.path)
            .expect("open the keychain")
            .add_generic_password(name, "mcp-gateway", value.as_bytes())
            .expect("add an entry");
    }

    /// The entry's attributes; asks for no secret, so no window can open.
    fn attributes(&self, name: &str) -> Option<String> {
        let args = ["find-generic-password", "-a", "mcp-gateway", "-s", name];
        let out = security(&[&args[..], &[self.text()][..]].concat());
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        out.status.success().then_some(text)
    }

    /// The text the entry really holds. Checks the marker first: without it
    /// this question could open a window.
    fn held(&self, name: &str) -> String {
        let attributes = self.attributes(name).expect("the entry exists");
        assert!(
            attributes.contains(r#""icmt"<blob>="mcp-gateway""#),
            "no marker on {name}: {attributes}"
        );
        let args = [
            "find-generic-password",
            "-a",
            "mcp-gateway",
            "-s",
            name,
            "-w",
        ];
        let out = security(&[&args[..], &[self.text()][..]].concat());
        assert!(out.status.success(), "read {name}: {:?}", out.status);
        let text = String::from_utf8(out.stdout).expect("text");
        text.strip_suffix('\n').expect("one newline").to_owned()
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        // Before the folder goes. No panic here: the row may be failing already.
        if let Some(path) = self.path.to_str() {
            let _ = bounded(&["delete-keychain", path]);
        }
    }
}

/// A script in the place of `security`. It records its arguments and its
/// input, names `keychain` as the default one, and then runs `write` for
/// `-i` and `other` for everything else.
struct StandIn {
    dir: tempfile::TempDir,
    program: PathBuf,
}

/// The stand-in's `write` and `other` that ask the real program.
const REAL_WRITE: &str = r#"exec /usr/bin/security -i < "$here/input""#;
const REAL: &str = r#"exec /usr/bin/security "$@""#;
/// Never answers.
const HANGS: &str = "exec /bin/sleep 600";

impl StandIn {
    fn new(keychain: &Temporary, write: &str, other: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let program = dir.path().join("security");
        let script = format!(
            "#!/bin/sh\nhere='{}'\n\
             printf '%s\\n' \"$*\" >> \"$here/args\"\n\
             if [ \"$1\" = default-keychain ]; then printf '    \"%s\"\\n' '{}'; exit 0; fi\n\
             echo $$ > \"$here/pid\"\n\
             if [ \"$1\" = -i ]; then cat > \"$here/input\"\n{write}\nfi\n{other}\n",
            dir.path().display(),
            keychain.text().replace('\'', r"'\''"),
        );
        crate::test_stub::write_executable(&program, &script);
        Self { dir, program }
    }

    /// One that never answers, not even which keychain is the default.
    fn silent(keychain: &Temporary) -> Self {
        let made = Self::new(keychain, HANGS, HANGS);
        let pid = made.dir.path().join("pid");
        let script = format!("#!/bin/sh\necho $$ > '{}'\n{HANGS}\n", pid.display());
        crate::test_stub::write_executable(&made.program, &script);
        made
    }

    fn run<T>(&self, body: impl FnOnce() -> T) -> T {
        security_program::with(&self.program, body)
    }

    fn recorded(&self, what: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(what)).unwrap_or_default()
    }

    /// Whether it was asked anything but the default keychain's path.
    fn asked(&self) -> bool {
        let args = self.recorded("args");
        args.lines().any(|line| line != "default-keychain")
    }

    /// Whether its last process has ended.
    fn ended(&self) -> bool {
        let pid = self.recorded("pid");
        assert!(!pid.is_empty(), "the stand-in never ran");
        !Command::new("/bin/kill")
            .args(["-0", pid.trim()])
            .stderr(Stdio::null())
            .status()
            .expect("ask for the process")
            .success()
    }
}

/// The log lines `run` writes on this thread.
fn logged(run: impl FnOnce()) -> String {
    let file = tempfile::NamedTempFile::new().expect("log file");
    crate::test_log_capture::keep_interest_open();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(file.reopen().expect("log writer"))
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    std::fs::read_to_string(file.path()).expect("log lines")
}

/// The start's refusal of a config whose admin token, or whose server's
/// value, is `keychain:NAME`, read from `keychain`.
fn refused_start(keychain: &Temporary, slot: &str) -> String {
    let body = if slot == "auth.bearer_token" {
        format!("server:\n  port: 0\nauth:\n  enabled: true\n  bearer_token: keychain:{NAME}\n")
    } else {
        format!(
            "server:\n  port: 0\nbackends:\n  tool:\n    command: \"/bin/true\"\n    enabled: true\n    env:\n      API_KEY: keychain:{NAME}\n"
        )
    };
    let path = keychain.dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, body).expect("write config");
    with_test_keychain(Arc::new(keychain.store()), || {
        Config::load_evaluated(Some(&path))
    })
    .err()
    .unwrap_or_else(|| panic!("{slot}: the config loaded"))
    .to_string()
}

#[test]
fn a_new_entry_carries_the_marker_and_the_prefixed_value() {
    let keychain = Temporary::new("plain");
    let made = keychain.store().create(NAME, VALUE.as_bytes());
    assert_eq!(made, Ok(format!("keychain:{NAME}")));
    let want = format!("{PREFIX}{}", base64(VALUE.as_bytes()));
    assert_eq!(keychain.held(NAME), want);
}

#[test]
fn odd_values_come_back_byte_for_byte() {
    let keychain = Temporary::new("plain");
    let store = keychain.store();
    let texts = [
        "a\"b",
        "a'b",
        "a\\b\\",
        " a  b ",
        "-a",
        "-",
        "ab\n",
        "a\nb",
        "a\r\tb",
        "h\u{e4}\u{df}\u{20ac}",
        "68c3a4",
        "$HOME`x`",
        "mcp-gateway:base64:not a prefix of ours",
    ];
    // A NUL, a byte UTF-8 never has, and a character cut off in the middle.
    let raw: [&[u8]; 3] = [b"a\0b", b"a\xffb", b"a\xe2\x82"];
    let values = texts.iter().map(|text| text.as_bytes()).chain(raw);
    for (number, value) in values.enumerate() {
        let name = format!("{NAME}.{number}");
        let made = store.create(&name, value);
        assert_eq!(made, Ok(format!("keychain:{name}")), "{value:?}");
        assert!(keychain.held(&name).starts_with(PREFIX), "{value:?}");
        let read = store.read(&name).expect("read back");
        assert_eq!(read.expose_bytes(), value, "{value:?}");
    }
}

/// 2,560 raw bytes fit with the longest name; one more is refused before
/// anything is written.
#[test]
fn the_largest_value_fits_and_one_byte_more_writes_nothing() {
    let keychain = Temporary::new("plain");
    let store = keychain.store();
    assert_eq!(store.limit(), 2_560);
    let longest = "n".repeat(128);
    let value = "x".repeat(2_560);
    store
        .create(&longest, value.as_bytes())
        .expect("at the limit");
    assert_eq!(
        store.read(&longest).expect("read back").expose_bytes(),
        value.as_bytes()
    );

    let config = tempfile::tempdir().expect("tempdir");
    let vault = Vault::with_lock(config.path(), config.path().join("vault.lock"));
    let over = "x".repeat(2_561);
    let secret = [NewSecret {
        field: "f",
        value: over.as_bytes(),
    }];
    let stand_in = StandIn::new(&keychain, REAL_WRITE, REAL);
    let got = stand_in.run(|| save_secrets(&vault, &store, &secret, |_| Ok::<_, ()>(())));
    assert!(
        matches!(
            got,
            Err(SaveError::Refused(StoreError::TooLarge {
                limit: 2_560,
                ..
            }))
        ),
        "{got:?}"
    );
    assert!(!stand_in.asked(), "security was started");
    assert!(!vault.index_exists(), "the refused value was indexed");
}

/// Hand-typed values are taken as they are, up to the length `security`'s
/// own question surely keeps.
#[test]
fn a_hand_typed_value_is_taken_as_it_is_up_to_126_bytes() {
    let keychain = Temporary::new("plain");
    let store = keychain.store();
    let whole = "t".repeat(126);
    for (name, value) in [("row.typed", " typed value "), ("row.126", whole.as_str())] {
        keychain.by_hand(name, value);
        let read = store.read(name).expect(name);
        assert_eq!(read.expose_bytes(), value.as_bytes(), "{name}");
    }
    // `security` ends its answer with one newline; any other is the value's.
    let stand_in = StandIn::new(&keychain, HANGS, r"printf 'typed\n\n'; exit 0");
    let read = stand_in.run(|| store.read("row.typed")).expect("typed");
    assert_eq!(read.expose_bytes(), b"typed\n");
    let cut = "t".repeat(127);
    keychain.by_hand("row.127", &cut);
    let why = store.read("row.127").expect_err("maybe cut").reason();
    assert!(why.contains("127 bytes") && why.contains("file:"), "{why}");
    assert!(!why.contains(&cut), "the value is shown");
}

#[test]
fn bad_base64_after_the_prefix_is_a_refusal_naming_the_entry() {
    let keychain = Temporary::new("plain");
    let broken = format!("{PREFIX}***{VALUE}");
    keychain.by_hand(NAME, &broken);
    let error = refused_start(&keychain, "auth.bearer_token");
    assert!(error.contains(NAME) && error.contains("base64"), "{error}");
    assert!(!error.contains(VALUE), "the value is shown: {error}");
}

/// The entry every pre-release user has: refused with the whole repair,
/// without a question to `security`, which would open a window.
#[test]
fn a_beta_entry_stops_the_start_with_the_repair_and_security_is_not_started() {
    // Without the quote the repair's own quoting would go untested.
    let keychain = Temporary::new("it's here");
    keychain.by_a_beta(NAME, VALUE);
    let path = keychain.text().replace('\'', r"'\''");
    for slot in ["auth.bearer_token", "backends.tool.env.API_KEY"] {
        let stand_in = StandIn::new(&keychain, HANGS, HANGS);
        let error = stand_in.run(|| refused_start(&keychain, slot));
        for part in [
            slot.to_owned(),
            format!("security find-generic-password -a mcp-gateway -s '{NAME}' -w '{path}'"),
            format!(
                "security add-generic-password -a mcp-gateway -j mcp-gateway -s '{NAME}-2' -w\n"
            ),
            format!("keychain:{NAME}-2"),
            "non-ASCII".to_owned(),
            "127 bytes".to_owned(),
            "file:".to_owned(),
        ] {
            assert!(error.contains(&part), "{slot}: {part} missing: {error}");
        }
        assert!(!error.contains("delete-generic-password"), "{error}");
        assert!(!error.contains(VALUE), "the value is shown: {error}");
        assert!(!stand_in.asked(), "{slot}: security was started");
    }
}

/// A new sign-in replaces the entry a pre-release wrote: the delete needs no
/// marker, and the name is free again.
#[test]
fn a_beta_entry_can_be_deleted_and_its_name_used_again() {
    let keychain = Temporary::new("plain");
    keychain.by_a_beta(NAME, "the-old-one");
    let store = keychain.store();
    store.delete(NAME).expect("delete the beta's entry");
    assert!(keychain.attributes(NAME).is_none(), "it is still there");
    store.create(NAME, VALUE.as_bytes()).expect("create");
    assert!(keychain.held(NAME).starts_with(PREFIX));
    let read = store.read(NAME).expect("read");
    assert_eq!(read.expose_bytes(), VALUE.as_bytes());
}

#[test]
fn a_locked_keychain_is_refused_and_security_is_not_started() {
    let keychain = Temporary::new("plain");
    keychain.by_hand(NAME, VALUE);
    done(&["lock-keychain", keychain.text()]);
    let store = keychain.store();
    let stand_in = StandIn::new(&keychain, HANGS, HANGS);
    let (read, made) = stand_in.run(|| (store.read(NAME), store.create("row.new", b"x")));
    assert_eq!(read.expect_err("locked"), KeychainError::Locked);
    let why = match made {
        Err(StoreError::Unavailable(why)) => why,
        other => panic!("a write to a locked keychain: {other:?}"),
    };
    assert!(why.contains("locked"), "{why}");
    assert!(!stand_in.asked(), "security was started");
}

/// The keychain locked after the check, or `security` waits for something
/// else: 2 seconds, a timeout, and no process left.
#[test]
fn a_security_that_never_answers_is_ended() {
    let keychain = Temporary::new("plain");
    keychain.by_hand(NAME, VALUE);
    let store = keychain.store();
    let stand_in = StandIn::new(&keychain, HANGS, HANGS);
    let started = Instant::now();
    let read = stand_in.run(|| store.read(NAME));
    assert_eq!(read.expect_err("no answer"), KeychainError::Timeout);
    assert!(stand_in.ended(), "the read's process is left");
    let made = stand_in.run(|| store.create("row.new", b"x"));
    assert_eq!(made, Err(StoreError::TimedOut));
    assert!(stand_in.ended(), "the write's process is left");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "waited for an answer"
    );
}

/// The same when already the question for the default keychain gets no answer.
#[test]
fn a_default_keychain_that_is_never_named_is_a_timeout() {
    let stand_in = StandIn::silent(&Temporary::new("plain"));
    let store = stand_in.run(MacKeychain::default_keychain);
    let started = Instant::now();
    // The read comes first: a gateway that does not ask ends the row here,
    // before it could write to a real keychain.
    let read = stand_in.run(|| store.read(NAME));
    assert_eq!(read.expect_err("no answer"), KeychainError::Timeout);
    assert!(stand_in.ended(), "the read's process is left");
    let made = stand_in.run(|| store.create(NAME, b"x"));
    assert_eq!(made, Err(StoreError::TimedOut));
    assert!(stand_in.ended(), "the write's process is left");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "waited for an answer"
    );
}

/// Only exit 0 is success, and "taken" and "missing" need the search to agree.
#[test]
fn an_exit_code_the_search_contradicts_is_a_failure() {
    let keychain = Temporary::new("plain");
    keychain.by_hand(NAME, VALUE);
    let store = keychain.store();
    let stand_in = StandIn::new(&keychain, "exit 45", "exit 44");
    let read = stand_in.run(|| store.read(NAME)).expect_err("exit 44");
    assert_ne!(read, KeychainError::Missing, "the entry is there");
    let made = stand_in.run(|| store.create("row.new", b"x"));
    assert!(made.is_err(), "exit 45 is no success");
    assert_ne!(made, Err(StoreError::Exists), "the name is free");
    assert!(stand_in.asked(), "the stand-in never ran");
}

/// "Taken", and then nobody can say by whom. A timeout is never deleted, so
/// an entry that somebody else made stays.
#[test]
fn a_taken_name_that_cannot_be_confirmed_counts_as_a_timeout() {
    let keychain = Temporary::new("plain");
    // The look before the write takes 4 of the 6 seconds; the one after it
    // needs 4 more and cannot finish.
    let seconds = Duration::from_secs;
    let store = MacKeychain::with_keychain(&keychain.path, seconds(6), seconds(4));
    let stand_in = StandIn::new(&keychain, "exit 45", HANGS);
    let made = stand_in.run(|| store.create("row.new", b"x"));
    assert!(stand_in.asked(), "the write never ran");
    assert_eq!(made, Err(StoreError::TimedOut));
}

#[test]
fn a_taken_name_is_refused_and_the_first_value_stays() {
    let keychain = Temporary::new("plain");
    let store = keychain.store();
    let stand_in = StandIn::new(&keychain, REAL_WRITE, REAL);
    // `-U` would replace an entry that appears after a check.
    let replaces = || stand_in.recorded("input").contains(" -U");
    stand_in.run(|| {
        store.create(NAME, VALUE.as_bytes()).expect("first");
        let line = stand_in.recorded("input");
        assert!(line.contains("add-generic-password"), "no line written");
        assert!(!replaces(), "the first write may replace an entry");
        assert_eq!(store.create(NAME, b"other"), Err(StoreError::Exists));
        assert!(!replaces(), "the second write may replace an entry");
    });
    let read = store.read(NAME).expect("kept");
    assert_eq!(read.expose_bytes(), VALUE.as_bytes());
    assert!(keychain.held(NAME).starts_with(PREFIX));
}

/// The value that comes back is not the one written: the save fails, and
/// neither the entry nor its index record goes.
#[test]
fn a_read_back_mismatch_fails_the_save_and_deletes_nothing() {
    let keychain = Temporary::new("plain");
    let store = keychain.store();
    let config = tempfile::tempdir().expect("tempdir");
    let vault = Vault::with_lock(config.path(), config.path().join("vault.lock"));
    let secret = [NewSecret {
        field: "f",
        value: VALUE.as_bytes(),
    }];
    let stand_in = StandIn::new(&keychain, REAL_WRITE, "echo another-value; exit 0");
    let mut committed = false;
    let got = stand_in.run(|| {
        save_secrets(&vault, &store, &secret, |_| {
            committed = true;
            Ok::<_, ()>(())
        })
    });
    assert!(matches!(got, Err(SaveError::Store(_))), "{got:?}");
    assert!(!committed, "the config was written");
    assert!(
        !stand_in.recorded("args").contains("delete-generic"),
        "a delete was asked for"
    );
    let args = stand_in.recorded("args");
    assert!(
        args.lines()
            .any(|line| line.starts_with("find-generic-password") && line.contains(" -w")),
        "the value was never read back: {args}"
    );
    // Listed only while both the index record and the entry are there.
    let kept = unused_entries(&vault, &[&store], &BTreeSet::new()).expect("listed");
    assert_eq!(kept.len(), 1, "{kept:?}");
    let entry = keychain.held(&kept[0].name);
    assert_eq!(entry, format!("{PREFIX}{}", base64(VALUE.as_bytes())));
}

/// The entry is written, but `security` never ends: the save fails, and
/// neither the entry nor its index record goes.
#[test]
fn a_write_that_times_out_fails_the_save_and_deletes_nothing() {
    let keychain = Temporary::new("plain");
    let store = keychain.store();
    let config = tempfile::tempdir().expect("tempdir");
    let vault = Vault::with_lock(config.path(), config.path().join("vault.lock"));
    let secret = [NewSecret {
        field: "f",
        value: VALUE.as_bytes(),
    }];
    let lands = format!("/usr/bin/security -i < \"$here/input\"\n{HANGS}");
    let stand_in = StandIn::new(&keychain, &lands, REAL);
    let got = stand_in.run(|| save_secrets(&vault, &store, &secret, |_| Ok::<_, ()>(())));
    assert!(
        matches!(got, Err(SaveError::Store(StoreError::TimedOut))),
        "{got:?}"
    );
    assert!(
        !stand_in.recorded("args").contains("delete-generic"),
        "a delete was asked for"
    );
    let kept = unused_entries(&vault, &[&store], &BTreeSet::new()).expect("listed");
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(keychain.held(&kept[0].name).starts_with(PREFIX));
}

/// `security` repeats part of its input when a line is wrong. Neither that
/// nor the value itself reaches an argument, an error or a log line.
#[test]
fn the_value_is_in_no_argument_error_or_log_line() {
    let keychain = Temporary::new("plain");
    keychain.by_hand(NAME, VALUE);
    let store = keychain.store();
    let coded = base64(VALUE.as_bytes());
    let good = StandIn::new(&keychain, REAL_WRITE, REAL);
    let fails = StandIn::new(
        &keychain,
        r#"cat "$here/input" >&2; exit 1"#,
        &format!("echo '{VALUE} {coded}' >&2; exit 1"),
    );
    let mut shown = String::new();
    let lines = logged(|| {
        good.run(|| {
            store.create("row.good", VALUE.as_bytes()).expect("saved");
            let read = store.read("row.good").expect("read");
            assert_eq!(read.expose_bytes(), VALUE.as_bytes());
        });
        fails.run(|| {
            let made = store.create("row.bad", VALUE.as_bytes());
            let made = made.expect_err("a failed write");
            let read = store.read(NAME).expect_err("a failed read");
            shown = format!("{made:?} {} {read:?} {}", made.reason(), read.reason());
        });
    });
    // The premise: the value did go through both, on standard input.
    for stand_in in [&good, &fails] {
        assert!(stand_in.recorded("input").contains(&coded), "no input");
    }
    let args = good.recorded("args") + &fails.recorded("args");
    for (place, text) in [("error", &shown), ("log", &lines), ("argument", &args)] {
        assert!(!text.contains(VALUE), "the value in an {place}: {text}");
        assert!(!text.contains(&coded), "its base64 in an {place}: {text}");
    }
}

/// The same account and name in two keychains: only the one the gateway uses
/// is read and deleted, and an entry only the other holds is missing.
#[test]
fn only_the_default_keychain_is_used() {
    let (ours, other) = (Temporary::new("ours"), Temporary::new("other"));
    ours.by_hand(NAME, VALUE);
    other.by_hand(NAME, "the-other-one");
    let store = ours.store();
    let read = store.read(NAME).expect("ours");
    assert_eq!(read.expose_bytes(), VALUE.as_bytes());
    store.delete(NAME).expect("delete ours");
    assert!(ours.attributes(NAME).is_none(), "ours is still there");
    assert_eq!(other.held(NAME), "the-other-one");
    assert_eq!(store.read(NAME).expect_err("gone"), KeychainError::Missing);
    let error = refused_start(&ours, "auth.bearer_token");
    assert!(error.contains("default keychain"), "{error}");
}

/// The keychain as the gateway makes it: `security` names the default one,
/// and an entry of the same name in another keychain is left alone.
#[test]
fn the_gateways_own_keychain_is_the_one_security_names() {
    let (ours, other) = (Temporary::new("ours"), Temporary::new("other"));
    ours.by_hand(NAME, VALUE);
    other.by_hand(NAME, "the-other-one");
    let stand_in = StandIn::new(&ours, REAL_WRITE, REAL);
    stand_in.run(|| {
        let store = MacKeychain::default_keychain();
        // The read comes first: a wrong choice ends the row before the delete.
        let read = store.read(NAME).expect("ours");
        assert_eq!(read.expose_bytes(), VALUE.as_bytes());
        store.delete(NAME).expect("delete ours");
        assert_eq!(store.read(NAME).expect_err("gone"), KeychainError::Missing);
    });
    assert!(ours.attributes(NAME).is_none(), "ours is still there");
    assert_eq!(other.held(NAME), "the-other-one");
}

#[test]
fn a_keychain_path_with_spaces_and_non_ascii_works() {
    let keychain = Temporary::new("My K\u{e4}ychains 'x'");
    let store = keychain.store();
    store.create(NAME, VALUE.as_bytes()).expect("create");
    assert!(keychain.held(NAME).starts_with(PREFIX));
    let read = store.read(NAME).expect("read");
    assert_eq!(read.expose_bytes(), VALUE.as_bytes());
    store.delete(NAME).expect("delete");
    assert!(keychain.attributes(NAME).is_none());
}

/// These characters could end the quoted path on `security`'s input line, and
/// a line past 4,097 bytes would be cut.
#[test]
fn a_keychain_path_that_could_break_the_line_is_refused_before_a_write() {
    // Over 600 bytes: too long beside the longest name and value, which
    // leave 473.
    let long = ["d".repeat(200), "e".repeat(200), "f".repeat(200)].join("/");
    let longest = ("n".repeat(128), "x".repeat(2_560));
    let short = (NAME.to_owned(), VALUE.to_owned());
    for (folder, (name, value)) in [
        ("a\"b", &short),
        ("a\\b", &short),
        ("a\nb", &short),
        ("a\u{7}b", &short),
        (long.as_str(), &longest),
    ] {
        let keychain = Temporary::new(folder);
        let store = keychain.store();
        let stand_in = StandIn::new(&keychain, REAL_WRITE, REAL);
        let made = stand_in.run(|| store.create(name, value.as_bytes()));
        assert!(
            matches!(made, Err(StoreError::Unavailable(_))),
            "{folder:?}: {made:?}"
        );
        assert!(!stand_in.asked(), "{folder:?}: security was started");
        assert!(keychain.attributes(name).is_none(), "{folder:?}: written");
    }
}

/// The older `{keychain.X}` reader: what users put there by hand still works,
/// our own entries are decoded, and it no longer waits for ever.
#[test]
fn the_older_reader_decodes_our_entries_and_ends() {
    let unused = Temporary::new("unused");
    // Fresh each time: a resolver keeps what it read.
    let resolve =
        || crate::secrets::SecretResolver::new().resolve("k={keychain.mcp-gateway-test-absent}");
    let coded = format!("echo '{PREFIX}{}'", base64(VALUE.as_bytes()));
    let by_hand = ("echo typed-by-hand", "typed-by-hand");
    for (held, want) in [by_hand, (coded.as_str(), VALUE)] {
        let stand_in = StandIn::new(&unused, HANGS, &format!("{held}; exit 0"));
        let got = stand_in.run(resolve).expect(want);
        assert_eq!(got, format!("k={want}"));
        // By service alone, as ever: users chose their own account names.
        assert_eq!(
            stand_in.recorded("args").trim_end(),
            "find-generic-password -s mcp-gateway-test-absent -w"
        );
    }
    let stand_in = StandIn::new(&unused, HANGS, HANGS);
    let started = Instant::now();
    assert!(stand_in.run(resolve).is_err(), "no answer is no value");
    assert!(stand_in.ended(), "its process is left");
    assert!(started.elapsed() < Duration::from_secs(20), "it waited");
}

/// Only exit 44 says there is no entry. After any other end the entry may well
/// be there, so the hint to create one would be wrong.
#[test]
fn an_older_reader_calls_an_entry_missing_only_after_exit_44() {
    let unused = Temporary::new("unused");
    for (end, want) in [
        ("exit 44", Ok(None)),
        ("exit 51", Err("exit code 51")),
        ("kill -9 $$", Err("exit code none")),
    ] {
        let stand_in = StandIn::new(&unused, HANGS, end);
        let got = stand_in.run(|| crate::config::keychain::lookup_service("row.absent"));
        match (got, want) {
            (Ok(got), Ok(want)) => assert_eq!(got, want, "{end}"),
            (Err(KeychainError::Unavailable(why)), Err(want)) => {
                assert!(why.contains(want), "{end}: {why}");
            }
            (got, _) => panic!("{end}: {got:?}"),
        }
    }
}

/// Nobody can answer macOS's permission window within the limit, so the
/// refusal says how to give the permission, and that this shows the value.
#[test]
fn an_older_reader_without_an_answer_says_how_to_allow_it() {
    let stand_in = StandIn::silent(&Temporary::new("unused"));
    let error = stand_in
        .run(|| crate::secrets::SecretResolver::new().resolve("{keychain.mcp-gateway-test-absent}"))
        .expect_err("no answer")
        .to_string();
    for part in [
        "asking for permission",
        "security find-generic-password -s 'mcp-gateway-test-absent' -w",
        "\"Always Allow\"",
        "prints the value",
    ] {
        assert!(error.contains(part), "{part} missing: {error}");
    }
}

/// The hint for a missing entry has `security` ask for the value, so it does
/// not land in the shell's history, and names what that question cannot take.
#[test]
fn the_older_readers_hint_puts_no_secret_on_the_command_line() {
    let stand_in = StandIn::new(&Temporary::new("unused"), HANGS, "exit 44");
    let error = stand_in
        .run(|| crate::secrets::SecretResolver::new().resolve("{keychain.mcp-gateway-test-absent}"))
        .expect_err("missing")
        .to_string();
    assert!(!error.contains("YOUR_SECRET"), "{error}");
    // A bare `-w` at the very end: anything after it would be the value.
    assert!(
        error.lines().map(str::trim).any(|line| {
            line.starts_with("security add-generic-password") && line.ends_with(" -w")
        }),
        "no command that ends with -w: {error}"
    );
    for part in ["127 bytes", "ASCII"] {
        assert!(error.contains(part), "{part} missing: {error}");
    }
}

/// The premise of every row above: the stand-in is a runnable program that
/// names the keychain it was given.
#[test]
fn the_stand_in_names_its_keychain_and_records_what_it_is_asked() {
    let keychain = Temporary::new("a b");
    let stand_in = StandIn::new(&keychain, "exit 45", "exit 44");
    let ask = |program: &Path, arg: &str| {
        Command::new(program)
            .arg(arg)
            .stdin(Stdio::null())
            .output()
            .expect("run the stand-in")
    };
    let named = ask(&stand_in.program, "default-keychain");
    let want = format!("    \"{}\"\n", keychain.text());
    assert_eq!(String::from_utf8_lossy(&named.stdout), want);
    assert!(!stand_in.asked(), "naming the keychain is no question");
    assert_eq!(ask(&stand_in.program, "-i").status.code(), Some(45));
    assert!(stand_in.asked());
    assert!(stand_in.ended());
}
