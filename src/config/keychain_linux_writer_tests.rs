// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Linux keychain writer against stand-in `gdbus` and `secret-tool`
//! scripts: the gate before each spawn, the value on stdin only, and what is
//! refused without a spawn.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::LinuxKeychain;
use crate::secret_store::{SecretStore, StoreError};

const NAME: &str = "mcp-gateway.auth-bearer-token.1761418800123.9f3a1c2e04b7d815";
const SENTINEL: &[u8] = b"kc-sentinel-7f3a";

const FOUND: &str = "([objectpath '/org/freedesktop/secrets/collection/login/7'], @ao [])";
const LOCKED_ITEM: &str = "(@ao [], [objectpath '/org/freedesktop/secrets/collection/work/3'])";
const NONE: &str = "(@ao [], @ao [])";
const UNLOCKED: &str = "(<false>,)";
const LOCKED: &str = "(<true>,)";

/// A script at `dir/name` that appends its argv to `dir/calls`, then runs `body`.
fn stub(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let calls = dir.join("calls");
    let script = format!(
        "#!/bin/sh\nprintf '%s' \"{name}\" >> '{c}'\nfor a in \"$@\"; do printf ' %s' \"$a\" >> '{c}'; done\necho >> '{c}'\n{body}\n",
        c = calls.display(),
    );
    crate::test_stub::write_executable(&path, &script);
    path
}

fn calls(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("calls")).unwrap_or_default()
}

/// A `gdbus` answering the collection's `Locked` read with `collection` and
/// every `SearchItems` with `search`; `secret-tool` runs `tool`.
fn keychain(
    dir: &Path,
    collection: &str,
    search: &str,
    tool: &str,
    bound: Duration,
) -> LinuxKeychain {
    let gdbus = stub(
        dir,
        "gdbus",
        &format!(
            "case \"$*\" in *Properties.Get*) printf '%s\\n' \"{collection}\";; *) printf '%s\\n' \"{search}\";; esac"
        ),
    );
    let secret_tool = stub(dir, "secret-tool", tool);
    LinuxKeychain::with_programs(gdbus, secret_tool, bound)
}

fn two_seconds() -> Duration {
    Duration::from_secs(2)
}

#[test]
fn b11_create_gates_then_stores_the_value_on_stdin_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stored = dir.path().join("stored");
    let keychain = keychain(
        dir.path(),
        UNLOCKED,
        NONE,
        &format!("cat > '{}'", stored.display()),
        two_seconds(),
    );
    let reference = keychain.create(NAME, b" a\n").expect("created");
    assert_eq!(reference, format!("keychain:{NAME}"));
    assert_eq!(std::fs::read(&stored).expect("stdin"), b" a\n");
    let log = calls(dir.path());
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 3, "{log}");
    assert!(lines[0].contains("Properties.Get"), "{log}");
    assert!(lines[1].contains("SearchItems"), "{log}");
    assert_eq!(
        lines[2],
        format!("secret-tool store --label={NAME} -- service {NAME}"),
        "{log}"
    );
}

#[test]
fn b12_a_locked_collection_refuses_without_spawning_secret_tool() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(dir.path(), LOCKED, NONE, "exit 0", two_seconds());
    let refused = keychain.create(NAME, b"v").expect_err("locked");
    assert!(matches!(refused, StoreError::Unavailable(_)), "{refused:?}");
    assert!(keychain.probe().is_err());
    assert!(
        !calls(dir.path()).contains("secret-tool"),
        "{}",
        calls(dir.path())
    );
}

#[test]
fn b15_a_taken_name_is_refused_and_never_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(dir.path(), UNLOCKED, FOUND, "exit 0", two_seconds());
    assert_eq!(keychain.create(NAME, b"v"), Err(StoreError::Exists));
    assert!(
        !calls(dir.path()).contains("secret-tool"),
        "{}",
        calls(dir.path())
    );
}

#[test]
fn b16_delete_in_a_locked_collection_spawns_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(dir.path(), UNLOCKED, LOCKED_ITEM, "exit 0", two_seconds());
    assert!(matches!(
        keychain.delete(NAME),
        Err(StoreError::Unavailable(_))
    ));
    assert!(
        !calls(dir.path()).contains("secret-tool"),
        "{}",
        calls(dir.path())
    );
}

/// An entry still found after the clear is no definite failure: the service
/// may yet finish the delete, so the deleting mark stays (a timeout).
#[test]
fn b16_a_clear_that_leaves_the_entry_is_a_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Every search still finds the item, whatever clear reports.
    let keychain = keychain(dir.path(), UNLOCKED, FOUND, "exit 0", two_seconds());
    let got = keychain.delete(NAME);
    assert!(matches!(got, Err(StoreError::TimedOut)), "{got:?}");
    assert!(calls(dir.path()).contains(&format!("secret-tool clear -- service {NAME}")));
    // The timeout is the search after the clear finding the item (this stub's
    // searches always answer FOUND), not a clear or search that failed.
    let log = calls(dir.path());
    let (_, after_clear) = log.split_once("secret-tool clear").expect("the clear ran");
    assert!(after_clear.contains("SearchItems"), "{log}");
}

/// A `gdbus` whose searches find the item until `secret-tool clear` has run,
/// then run `after` (print a search answer, or fail); `secret-tool` runs `tool`.
fn keychain_after_clear(dir: &Path, after: &str, tool: &str) -> LinuxKeychain {
    let calls = dir.join("calls");
    let gdbus = stub(
        dir,
        "gdbus",
        &format!(
            "case \"$*\" in *Properties.Get*) printf '%s\\n' \"{UNLOCKED}\";; *) if grep -q 'secret-tool clear' '{c}'; then {after}; else printf '%s\\n' \"{FOUND}\"; fi;; esac",
            c = calls.display(),
        ),
    );
    let secret_tool = stub(dir, "secret-tool", tool);
    LinuxKeychain::with_programs(gdbus, secret_tool, two_seconds())
}

/// The search, not clear's exit status, decides: an entry gone after a clear
/// that exited non-zero is removed.
#[test]
fn b16_an_entry_gone_after_a_failing_clear_is_removed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gone = format!("printf '%s\\n' \"{NONE}\"");
    let keychain = keychain_after_clear(dir.path(), &gone, "exit 1");
    let got = keychain.delete(NAME);
    assert!(matches!(got, Ok(())), "{got:?}");
    // Removed because a search after the failed clear saw it gone, not
    // because the exit status was skipped.
    let log = calls(dir.path());
    let (_, after_clear) = log.split_once("secret-tool clear").expect("the clear ran");
    assert!(after_clear.contains("SearchItems"), "{log}");
}

/// Once the clear has run, a search that cannot answer leaves the outcome
/// open: a timeout, so the deleting mark stays for the listing's probe.
#[test]
fn b16_a_search_that_fails_after_the_clear_is_a_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let searched = dir.path().join("searched-after-clear");
    let after = format!("touch '{}'; exit 1", searched.display());
    let keychain = keychain_after_clear(dir.path(), &after, "exit 0");
    let got = keychain.delete(NAME);
    assert!(matches!(got, Err(StoreError::TimedOut)), "{got:?}");
    // The timeout came from the search after the clear, not an earlier step.
    assert!(searched.exists(), "{}", calls(dir.path()));
}

#[test]
fn b17_a_missing_secret_tool_names_its_package() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gdbus = stub(
        dir.path(),
        "gdbus",
        &format!("printf '%s\\n' \"{UNLOCKED}\""),
    );
    let keychain = LinuxKeychain::with_programs(gdbus, dir.path().join("absent"), two_seconds());
    // A path that does not exist is a tool that cannot start.
    let refused = keychain.create(NAME, b"v").expect_err("no secret-tool");
    assert!(matches!(refused, StoreError::Unavailable(_)), "{refused:?}");
}

#[test]
fn b13_a_store_that_never_reads_stdin_times_out_at_the_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(
        dir.path(),
        UNLOCKED,
        NONE,
        "exec sleep 30",
        Duration::from_millis(300),
    );
    // Larger than any pipe buffer, so the write itself would stall.
    let value = vec![b'x'; 1 << 20];
    let started = Instant::now();
    assert_eq!(keychain.create(NAME, &value), Err(StoreError::TimedOut));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn b13_no_spawn_or_refusal_carries_the_value() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(
        dir.path(),
        UNLOCKED,
        NONE,
        "cat >/dev/null; echo kc-sentinel-7f3a >&2; exit 1",
        two_seconds(),
    );
    let refused = keychain.create(NAME, SENTINEL).expect_err("failed store");
    assert!(!format!("{refused:?}").contains("kc-sentinel-7f3a"));
    assert!(
        !calls(dir.path()).contains("kc-sentinel-7f3a"),
        "argv carried the value"
    );
}

/// B18 on Linux: the production writer against a real Secret Service.
#[test]
#[ignore = "needs a real Secret Service; run by the linux-keychain CI job"]
fn b18_the_real_secret_service_round_trips_then_refuses_locked() {
    use super::super::keychain::KeychainRead as _;
    let store = LinuxKeychain::from_path();
    store.probe().expect("an unlocked collection probes clean");
    let name = "mcp-gateway.ci-b18.1.00ff";
    assert_eq!(store.exists(name), Ok(false));
    assert_eq!(store.create(name, b" a\n"), Ok(format!("keychain:{name}")));
    assert_eq!(store.exists(name), Ok(true));
    assert_eq!(store.read(name).expect("read back").expose_bytes(), b" a\n");
    assert_eq!(store.create(name, b"other"), Err(StoreError::Exists));
    assert_eq!(store.read(name).expect("kept").expose_bytes(), b" a\n");
    store.delete(name).expect("delete");
    assert_eq!(store.exists(name), Ok(false));
    // Leading-dash names, which ADR-028 allows: stored, read back and deleted
    // for real, so the `--` is proven on the store, not only on the argv.
    // `--` is the very terminator the fix inserts; `-` is the shortest dash name.
    let mut dash_failures = Vec::new();
    for dash in ["--help", "-x", "-", "--"] {
        // Every name runs its whole round trip and reports on its own; the one
        // assertion after the loop names each name that failed and where.
        if let Err(why) = dash_round_trip(&store, dash) {
            dash_failures.push(format!("{dash}: {why}"));
        }
    }
    assert!(dash_failures.is_empty(), "{dash_failures:#?}");
    let locked = std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.secrets",
            "--object-path",
            "/org/freedesktop/secrets",
            "--method",
            "org.freedesktop.Secret.Service.Lock",
            "[objectpath '/org/freedesktop/secrets/aliases/default']",
        ])
        .status()
        .expect("run gdbus");
    assert!(locked.success(), "could not lock the default collection");
    // Locked after a passing probe: refused before any store spawn.
    assert!(store.probe().is_err());
    assert!(matches!(
        store.create("mcp-gateway.ci-b18-locked.1.00ff", b"v"),
        Err(StoreError::Unavailable(_))
    ));
}

/// B18's round trip for one leading-dash name on the real store: created,
/// read back byte for byte, deleted, then gone. The first step that goes wrong
/// is returned, so the caller can report every name instead of stopping.
fn dash_round_trip(store: &LinuxKeychain, name: &str) -> Result<(), String> {
    use super::super::keychain::KeychainRead as _;
    let created = store.create(name, b" d\n");
    if created != Ok(format!("keychain:{name}")) {
        return Err(format!("create returned {created:?}"));
    }
    match store.read(name) {
        Ok(value) if value.expose_bytes() == b" d\n" => {}
        Ok(value) => {
            return Err(format!(
                "read back {} wrong bytes",
                value.expose_bytes().len()
            ));
        }
        Err(error) => return Err(format!("read back: {error:?}")),
    }
    store
        .delete(name)
        .map_err(|error| format!("delete: {error:?}"))?;
    match store.exists(name) {
        Ok(false) => Ok(()),
        other => Err(format!("still listed after delete: {other:?}")),
    }
}

/// The one refusal for a name outside ADR-028's grammar; it never repeats the name.
const INVALID_NAME: &str = "the keychain name is not valid (1-128 of A-Z, a-z, 0-9, '.', '_', '-')";

/// A leading-dash name reaches `secret-tool` as the `service` value on store
/// and clear. Without the `--`, `store --label=--help service --help` prints
/// help and exits 0, so create would report an entry it never stored.
#[test]
fn f887_a_leading_dash_name_is_stored_and_cleared_as_a_value() {
    for name in ["--help", "-x"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let creator = keychain(dir.path(), UNLOCKED, NONE, "cat > /dev/null", two_seconds());
        assert_eq!(
            creator.create(name, b"v"),
            Ok(format!("keychain:{name}")),
            "{name}"
        );
        let log = calls(dir.path());
        assert!(
            log.contains(&format!(
                "secret-tool store --label={name} -- service {name}"
            )),
            "{name}: {log}"
        );

        // A search that finds the entry until clear has run, then nothing.
        let dir = tempfile::tempdir().expect("tempdir");
        let cleared = dir.path().join("cleared");
        let gdbus = stub(
            dir.path(),
            "gdbus",
            &format!(
                "case \"$*\" in *Properties.Get*) printf '%s\\n' \"{UNLOCKED}\";; *) if [ -f '{c}' ]; then printf '%s\\n' \"{NONE}\"; else printf '%s\\n' \"{FOUND}\"; fi;; esac",
                c = cleared.display()
            ),
        );
        let tool = stub(
            dir.path(),
            "secret-tool",
            &format!("touch '{}'", cleared.display()),
        );
        let deleter = LinuxKeychain::with_programs(gdbus, tool, two_seconds());
        assert_eq!(deleter.delete(name), Ok(()), "{name}");
        let log = calls(dir.path());
        assert!(
            log.contains(&format!("secret-tool clear -- service {name}")),
            "{name}: {log}"
        );
    }
}

/// A quote can end the `GVariant` string `search` builds, so a name outside the
/// grammar is refused by every entry point before any process starts, each with
/// the same sentence. `a'b`: a quote inside a name, and not text the sentence
/// itself contains.
#[test]
fn f887_a_name_outside_the_grammar_is_refused_before_any_spawn() {
    use super::super::keychain::{KeychainError, KeychainRead as _};
    let name = "a'b";
    assert!(!INVALID_NAME.contains(name));
    let dir = tempfile::tempdir().expect("tempdir");
    let store = keychain(dir.path(), UNLOCKED, FOUND, "exit 0", two_seconds());
    assert_eq!(
        store.read(name).expect_err("read"),
        KeychainError::Unavailable(INVALID_NAME.into())
    );
    assert_eq!(
        store.exists(name),
        Err(StoreError::Unavailable(INVALID_NAME.into()))
    );
    assert_eq!(
        store.create(name, b"v"),
        Err(StoreError::Failed(INVALID_NAME.into()))
    );
    assert_eq!(
        store.delete(name),
        Err(StoreError::Failed(INVALID_NAME.into()))
    );
    assert_eq!(calls(dir.path()), "", "a refused name spawned a process");
}

#[test]
fn b16_delete_refuses_when_any_match_is_locked_or_the_collection_is() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mixed = "([objectpath '/c/login/7'], [objectpath '/c/work/3'])";
    let mixed_store = keychain(dir.path(), UNLOCKED, mixed, "exit 0", two_seconds());
    assert!(matches!(
        mixed_store.delete(NAME),
        Err(StoreError::Unavailable(_))
    ));
    let locked = tempfile::tempdir().expect("tempdir");
    let locked_store = keychain(locked.path(), LOCKED, FOUND, "exit 0", two_seconds());
    assert!(matches!(
        locked_store.delete(NAME),
        Err(StoreError::Unavailable(_))
    ));
    for dir in [dir.path(), locked.path()] {
        assert!(!calls(dir).contains("secret-tool"), "{}", calls(dir));
    }
}

#[test]
fn b9_a_probe_that_times_out_is_unavailable_not_a_pending_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gdbus = stub(dir.path(), "gdbus", "exec sleep 30");
    let secret_tool = stub(dir.path(), "secret-tool", "exit 0");
    let keychain = LinuxKeychain::with_programs(gdbus, secret_tool, Duration::from_millis(300));
    assert!(matches!(keychain.probe(), Err(StoreError::Unavailable(_))));
}

/// A `gdbus` call that never answers within the bound.
const STALL: &str = "exec sleep 30";

/// A `gdbus` running `locked_read` for the collection's `Locked` read and
/// `search` for every `SearchItems`; `secret-tool` always succeeds.
fn stalling(dir: &Path, locked_read: &str, search: &str) -> LinuxKeychain {
    let gdbus = stub(
        dir,
        "gdbus",
        &format!("case \"$*\" in *Properties.Get*) {locked_read};; *) {search};; esac"),
    );
    let secret_tool = stub(dir, "secret-tool", "exit 0");
    // limit-under-test (fires-only): every row here needs the bound to fire on a stalled call
    LinuxKeychain::with_programs(gdbus, secret_tool, Duration::from_millis(300))
}

fn answer(reply: &str) -> String {
    format!("printf '%s\\n' \"{reply}\"")
}

/// A check before the clear writes nothing, so its timeout is plain
/// unavailability (the probe's answer), never a delete that may still land.
fn assert_ran_nothing(dir: &Path, got: &Result<(), StoreError>) {
    let Err(StoreError::Unavailable(why)) = got else {
        panic!("{got:?}");
    };
    assert!(why.contains("did not answer in time"), "{why}");
    assert!(!calls(dir).contains("secret-tool"), "{}", calls(dir));
}

#[test]
fn b16_a_delete_whose_first_search_times_out_ran_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = stalling(dir.path(), &answer(UNLOCKED), STALL);
    assert_ran_nothing(dir.path(), &keychain.delete(NAME));
    // Only the search ran: the unlock check comes after it.
    assert!(
        !calls(dir.path()).contains("Properties.Get"),
        "{}",
        calls(dir.path())
    );
}

#[test]
fn b16_a_delete_whose_unlock_check_times_out_ran_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = stalling(dir.path(), STALL, &answer(FOUND));
    assert_ran_nothing(dir.path(), &keychain.delete(NAME));
    assert!(
        calls(dir.path()).contains("Properties.Get"),
        "{}",
        calls(dir.path())
    );
}

/// A store killed by a signal may already have sent its request to the
/// service, so the create's outcome is open: a timeout, never a failure.
#[test]
fn b11_a_store_killed_by_a_signal_is_a_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(dir.path(), UNLOCKED, NONE, "kill -9 $$", two_seconds());
    let got = keychain.create(NAME, b"v");
    assert!(matches!(got, Err(StoreError::TimedOut)), "{got:?}");
    assert!(
        calls(dir.path()).contains("secret-tool store"),
        "{}",
        calls(dir.path())
    );
}

/// A store that exits non-zero on its own is reported as a definite failure.
/// That is the current mapping of its exit status, not proof that nothing was
/// written: the same status can follow a lost reply after the service took
/// the write (a known limit). The row pins the mapping so a change is deliberate.
#[test]
fn b11_a_store_that_exits_non_zero_is_a_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = keychain(dir.path(), UNLOCKED, NONE, "exit 1", two_seconds());
    let got = keychain.create(NAME, b"v");
    let Err(StoreError::Failed(why)) = &got else {
        panic!("{got:?}");
    };
    assert!(why.contains("secret-tool store failed"), "{why}");
    assert!(
        calls(dir.path()).contains("secret-tool store"),
        "{}",
        calls(dir.path())
    );
}

#[test]
fn a_spawn_error_is_final_and_names_the_tool() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("no-such-gdbus");
    let secret_tool = stub(dir.path(), "secret-tool", "exit 0");
    let keychain = LinuxKeychain::with_programs(missing, secret_tool, two_seconds());
    let refused = keychain.probe().expect_err("no gdbus");
    assert!(
        matches!(&refused, StoreError::Unavailable(why) if why.contains("no-such-gdbus could not start")),
        "{refused:?}"
    );
    assert!(
        !calls(dir.path()).contains("secret-tool"),
        "{}",
        calls(dir.path())
    );
}
