// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The operator's key: where it may be, when a start is refused, and what the
//! sign-ins say when it cannot be read. No assertion prints a key.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
use crate::config::Config;
use crate::config::keychain::{FakeKeychain, KeychainError};
use crate::gateway::test_helpers::write_owner_only;
use crate::oauth::storage::{SignInKey, Stored};
use crate::oauth::{TokenInfo, TokenStorage};

const KEY: [u8; 32] = [9; 32];

fn text_of(key: &[u8]) -> String {
    STANDARD.encode(key)
}

/// A folder with a sign-in folder in it, and a place for a key beside that.
struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        std::fs::create_dir(dir.path().join("oauth")).expect("a sign-in folder");
        Self { dir }
    }

    fn sign_ins(&self) -> PathBuf {
        self.dir.path().join("oauth")
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        write_owner_only(&path, text).expect("the file is written");
        path
    }

    fn key(&self, reference: &str, env: EnvOverlay) -> ConfiguredKey {
        ConfiguredKey::new(reference, Arc::new(env), self.sign_ins())
    }

    /// The environment of an env file that assigns `text`.
    fn env(&self, text: &str) -> EnvOverlay {
        EnvOverlay::from_paths(&[self.file("gateway.env", text)])
    }
}

fn file_ref(path: &Path) -> String {
    format!("file:{}", path.display())
}

fn is_ready(answer: &KeyAnswer) -> bool {
    matches!(answer, KeyAnswer::Ready(key) if key.bytes.expose_bytes() == KEY)
}

/// Why there is no key for now.
fn why_not(answer: KeyAnswer) -> String {
    match answer {
        KeyAnswer::Unavailable(why) => why,
        KeyAnswer::Ready(_) => panic!("there is a key"),
        KeyAnswer::Lost => panic!("the key counts as gone"),
    }
}

/// What a start with `reference` answers.
fn start(reference: &str, env: &EnvOverlay) -> Result<()> {
    let mut config = Config::default();
    config.secrets.sign_in_key = Some(reference.to_owned());
    config.validate_with_env(env)
}

/// The reason a start with `reference` is refused; it never shows `secret`.
fn refused(reference: &str, env: &EnvOverlay, secret: &str) -> String {
    let why = start(reference, env).expect_err("the start is refused");
    let why = why.to_string();
    assert!(why.contains("secrets.sign_in_key"), "the setting is named");
    assert!(!why.contains(secret), "the value is shown");
    why
}

#[test]
fn each_kind_of_reference_leads_to_the_key() {
    let place = Place::new();
    let text = text_of(&KEY);
    for end in ["", "\n", "\r\n"] {
        let path = place.file("key", &format!("{text}{end}"));
        let key = place.key(&file_ref(&path), EnvOverlay::none());
        assert!(is_ready(&key.active()), "a file ending in {end:?}");
        start(&file_ref(&path), &EnvOverlay::none()).expect("the gateway starts");
    }
    let env = place.env(&format!("SIGN_IN_KEY_ROW={text}\n"));
    start("env:SIGN_IN_KEY_ROW", &env).expect("the gateway starts");
    assert!(is_ready(&place.key("env:SIGN_IN_KEY_ROW", env).active()));

    let keychain = Arc::new(FakeKeychain::default());
    keychain.insert("sign-in", format!("{text}\n").as_bytes());
    let env = EnvOverlay::none().with_keychain(keychain);
    assert!(is_ready(&place.key("keychain:sign-in", env).active()));
}

#[test]
fn a_key_that_can_never_work_refuses_the_start() {
    let place = Place::new();
    let none = EnvOverlay::none();
    let text = text_of(&KEY);
    // The key itself where a reference belongs.
    refused(&text, &none, &text);

    let short = text_of(&[9; 31]);
    let short_file = place.file("short", &short);
    refused(&file_ref(&short_file), &none, &short);
    let long = text_of(&[9; 33]);
    refused(&file_ref(&place.file("long", &long)), &none, &long);
    let words = "no base64 at all, but a secret";
    refused(&file_ref(&place.file("words", words)), &none, words);
    refused(&file_ref(&place.file("empty", "")), &none, &text);

    refused("env:SIGN_IN_KEY_NOWHERE", &none, &text);
    let env = place.env(&format!("SIGN_IN_KEY_ROW={short}\n"));
    refused("env:SIGN_IN_KEY_ROW", &env, &short);

    let keychain = Arc::new(FakeKeychain::default());
    keychain.insert("sign-in", short.as_bytes());
    let env = EnvOverlay::none().with_keychain(keychain);
    refused("keychain:sign-in", &env, &short);
    refused("keychain:not a name", &env, "not a name");
}

/// Without a home folder no sign-in is kept, so no key can stop the start.
#[test]
fn a_gateway_without_a_sign_in_folder_starts_with_any_key() {
    let none = EnvOverlay::none();
    let bad = "env:SIGN_IN_KEY_NOWHERE";
    let folder = Place::new().sign_ins();
    assert!(ConfiguredKey::check(bad, &none, Some(folder)).is_err());
    assert!(ConfiguredKey::check(bad, &none, None).is_ok());
}

/// Two sign-ins ask at the same moment, and the later one had to wait. It gets
/// the key that is known by then, even if its file has just gone.
#[test]
fn a_lookup_that_had_to_wait_uses_the_key_already_found() {
    let place = Place::new();
    let path = place.file("key", &text_of(&KEY));
    let key = &place.key(&file_ref(&path), EnvOverlay::none());
    let Ok(found) = read(&key.reference, &key.env, &key.folder) else {
        panic!("the first finds none");
    };
    let first = key.lookup.lock();
    // Judged only after the lock is free: a panic before that would leave the
    // later one waiting for ever.
    let (asked, kept, gone, later) = std::thread::scope(|sign_ins| {
        let (asks, asked) = std::sync::mpsc::channel();
        let later = sign_ins.spawn(move || {
            let _ = asks.send(());
            key.look_up()
        });
        let asked = asked.recv();
        // Time to reach the lock; too little of it fails no correct lookup.
        std::thread::sleep(std::time::Duration::from_millis(50)); // timing: precondition
        let kept = key.ready.set(Arc::new(found)).is_ok();
        let gone = std::fs::remove_file(&path);
        drop(first);
        (asked, kept, gone, later.join())
    });
    asked.expect("the later one asked");
    assert!(kept, "another key was there first");
    gone.expect("the file goes");
    let later = later.expect("the later one is answered");
    assert!(is_ready(&later), "the later one looked again");
}

/// The gateway's own sign-in folder: whoever copies it would have the key too.
#[test]
fn a_key_inside_the_sign_in_folder_refuses_the_start() {
    let folder = TokenStorage::default_folder().expect("the test home's sign-in folder");
    std::fs::create_dir_all(&folder).expect("the folder is there");
    let inside = tempfile::Builder::new()
        .prefix("sign-in-key-row-")
        .tempdir_in(folder)
        .expect("a folder inside");
    let text = text_of(&KEY);
    let path = inside.path().join("key");
    write_owner_only(&path, &text).expect("the key is written");
    let why = refused(&file_ref(&path), &EnvOverlay::none(), &text);
    assert!(why.contains("inside the folder"), "another reason: {why}");
    // Also before the file is there.
    let later = inside.path().join("later");
    refused(&file_ref(&later), &EnvOverlay::none(), &text);
    #[cfg(unix)]
    {
        let place = Place::new();
        let link = place.dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("a link");
        refused(&file_ref(&link), &EnvOverlay::none(), &text);
    }
}

#[test]
fn a_key_that_is_not_there_yet_is_asked_for_again() {
    let place = Place::new();
    let path = place.dir.path().join("key");
    let reference = file_ref(&path);
    start(&reference, &EnvOverlay::none()).expect("the gateway starts");
    let key = place.key(&reference, EnvOverlay::none());
    why_not(key.active());
    place.file("key", &text_of(&KEY));
    assert!(is_ready(&key.active()), "the first failure was kept");

    let keychain = Arc::new(FakeKeychain::default());
    keychain.fail("sign-in", KeychainError::Locked);
    let env = EnvOverlay::none().with_keychain(keychain.clone());
    start("keychain:sign-in", &env).expect("the gateway starts");
    let key = place.key("keychain:sign-in", env);
    let why = why_not(key.active());
    assert!(why.contains("the keychain is locked"), "{why}");
    keychain.insert("sign-in", text_of(&KEY).as_bytes());
    assert!(is_ready(&key.active()), "the first failure was kept");
    assert!(key.last_failure().is_none(), "doctor would still show it");
}

#[test]
fn a_ready_key_is_kept_and_asked_for_once() {
    let place = Place::new();
    let keychain = Arc::new(FakeKeychain::default());
    keychain.insert("sign-in", text_of(&KEY).as_bytes());
    let env = EnvOverlay::none().with_keychain(keychain.clone());
    let key = Arc::new(place.key("keychain:sign-in", env));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| assert!(is_ready(&key.active())));
        }
    });
    keychain.fail("sign-in", KeychainError::Locked);
    assert!(is_ready(&key.active()), "a keychain locked later counts");
    assert_eq!(keychain.asked().len(), 1);
}

/// Any caller of a tool can meet the reason. It names the setting and what is
/// wrong; which file or keychain entry it is stands in the log.
#[test]
fn a_caller_learns_neither_path_nor_entry_name() {
    let place = Place::new();
    let folder = place.dir.path().display().to_string();
    let inside = place.sign_ins().join("key");
    let short = place.file("short-key", "c2hvcnQ=");
    let locked = Arc::new(FakeKeychain::default());
    locked.fail("private-entry", KeychainError::Locked);
    let foreign = "'foreign-entry' was made by another program".to_owned();
    locked.fail("foreign-entry", KeychainError::Refused(foreign));
    for (reference, says, hidden) in [
        (
            file_ref(&place.dir.path().join("gone")),
            "not there",
            &*folder,
        ),
        (file_ref(&inside), "inside the folder", &*folder),
        (file_ref(place.dir.path()), "cannot be used", &*folder),
        (file_ref(&short), "32 bytes", &*folder),
        (
            "keychain:private-entry".to_owned(),
            "locked",
            "private-entry",
        ),
        (
            "keychain:foreign-entry".to_owned(),
            "cannot be read",
            "foreign-entry",
        ),
    ] {
        let env = EnvOverlay::none().with_keychain(locked.clone());
        let key = place.key(&reference, env);
        let (told, log) = crate::test_log_capture::capture_warnings(|| {
            key.active();
            why_not(key.active())
        });
        assert!(told.contains("secrets.sign_in_key"), "{says}: no setting");
        assert!(told.contains(says), "another reason than {says}: {told}");
        assert!(!told.contains(hidden), "{says}: a caller learns it");
        if says != "32 bytes" {
            let named = log.lines().filter(|line| line.contains(hidden)).count();
            assert_eq!(named, 1, "{says}: once in the log");
        }
    }
}

/// The start saw no file, so only the load can find the link.
#[cfg(unix)]
#[test]
fn a_link_into_the_sign_in_folder_is_refused_at_the_next_load() {
    let place = Place::new();
    let link = place.dir.path().join("key");
    let key = place.key(&file_ref(&link), EnvOverlay::none());
    why_not(key.active());
    let target = place.sign_ins().join("hidden");
    write_owner_only(&target, text_of(&KEY)).expect("the key is written");
    std::os::unix::fs::symlink(&target, &link).expect("a link");
    let why = why_not(key.active());
    assert!(why.contains("inside the folder"), "another reason: {why}");
}

#[test]
fn sign_ins_are_sealed_with_it_and_another_key_opens_none() {
    let place = Place::new();
    let path = place.file("key", &text_of(&KEY));
    let reference = file_ref(&path);
    let config = |key: &str| {
        let mut config = Config::default();
        config.secrets.sign_in_key = Some(key.to_owned());
        config
    };
    let storage = |config: &Config| {
        let env = crate::config::LiveEnv::default();
        env.use_sign_in_key(config);
        TokenStorage::with_keys(place.sign_ins(), env.sign_in_keys()).expect("a storage")
    };
    let token = TokenInfo::from_response("access".to_owned(), None, None, None, None);
    let first = storage(&config(&reference));
    first.save("one", "url", &token).expect("it is saved");
    assert!(!first.token_path("one", "url").exists(), "not encrypted");
    let after_a_restart = storage(&config(&reference));
    assert!(matches!(
        after_a_restart.stored("one", "url"),
        Stored::Sealed(found) if found.access_token == "access"
    ));

    let other = place.file("other", &text_of(&[8; 32]));
    let found = storage(&config(&file_ref(&other))).stored("one", "url");
    let Stored::Unreadable(why) = found else {
        panic!("another key opened it, or it counts as missing");
    };
    let id = SignInKey::new(KEY).id;
    assert!(why.to_string().contains(&id), "the key's id is not named");
}

#[test]
fn without_the_setting_there_is_no_operators_key() {
    let env = crate::config::LiveEnv::default();
    env.use_sign_in_key(&Config::default());
    // No test build has a password store, so there is no other key either.
    let why = why_not(env.sign_in_keys().active());
    assert!(why.contains("no password store"), "another reason: {why}");
}

/// The running gateway keeps the old key, so a reload says a restart is due.
#[test]
fn a_key_changed_in_place_is_reported_at_a_reload() {
    let place = Place::new();
    let path = place.file("key", &text_of(&KEY));
    let reference = serde_json::to_string(&file_ref(&path)).expect("a quoted text");
    let yaml = place.file(
        "gateway.yaml",
        &format!("secrets:\n  sign_in_key: {reference}\n"),
    );
    let load = || {
        Config::load_evaluated(Some(&yaml))
            .expect("the config loads")
            .overlay
    };
    let before = load();
    assert!(load().rotated_secret_files(&before).is_empty());
    place.file("key", &text_of(&[8; 32]));
    assert_eq!(load().rotated_secret_files(&before).len(), 1);
}

/// A key written into the config by mistake is in no log line.
#[test]
fn the_setting_is_not_printed() {
    let mut config = Config::default();
    config.secrets.sign_in_key = Some(text_of(&KEY));
    let shown = format!("{:?}", config.secrets);
    assert!(!shown.contains(&text_of(&KEY)), "the value is shown");
}
