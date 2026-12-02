// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8042 (family config-writers): one writer loads, edits and writes
//! gateway.yaml under a single hold of the config lock, so a concurrent
//! writer's change is never lost, and the comments an edit drops are named
//! by one shared helper (MIK-8051 AC4).

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use super::{CommentLoss, edit_config, edit_config_text, when_waiting_for_lock};
use crate::config::{BackendConfig, Config};

fn backend(command: &str) -> BackendConfig {
    crate::yaml::from_str(&format!("command: {command}\n")).expect("backend")
}

fn names(path: &Path) -> Vec<String> {
    let config = Config::load_literal_with_text(path).expect("loads").0;
    let mut names: Vec<String> = config.backends.keys().cloned().collect();
    names.sort();
    names
}

fn config_file(text: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write");
    (dir, path)
}

/// Another writer adds backend `x` through the locked editor, released from
/// inside our edit. Under one lock hold it must wait for our write, then
/// edit the result; a writer that read before the lock overwrites it.
fn with_a_concurrent_add<T>(path: &Path, ours: impl FnOnce(Option<&mpsc::Sender<()>>) -> T) -> T {
    let (go, started) = mpsc::channel::<()>();
    let (finished, done) = mpsc::channel::<()>();
    let at = path.to_path_buf();
    let other = std::thread::spawn(move || {
        started.recv().expect("released");
        let added = edit_config(&at, CommentLoss::Refuse, |config| {
            config.backends.insert("x".into(), backend("x-server"));
            Ok(())
        });
        let _ = finished.send(());
        added
    });
    let result = ours(Some(&go));
    // Ours is written; the other writer now gets the lock if it waited.
    let _ = done.recv_timeout(Duration::from_secs(30));
    other
        .join()
        .expect("other writer")
        .expect("other writer wrote");
    result
}

/// Release the other writer from inside our edit, and return once it has
/// tried the lock and queued behind ours: its edit must see our write.
fn release(go: Option<&mpsc::Sender<()>>, path: &Path) {
    if let Some(go) = go {
        let queued = when_waiting_for_lock(path);
        go.send(()).expect("release");
        assert!(
            queued.recv_timeout(Duration::from_secs(10)).is_ok(),
            "the other writer never waited for the config lock"
        );
    }
}

/// CAS.1/2: two overlapping adds both survive.
#[test]
fn an_add_racing_another_add_keeps_both() {
    let (_dir, path) = config_file("backends:\n  a:\n    command: a-server\n");
    with_a_concurrent_add(&path, |go| {
        edit_config(&path, CommentLoss::Refuse, |config| {
            release(go, &path);
            config.backends.insert("y".into(), backend("y-server"));
            Ok(())
        })
        .expect("ours written")
    });
    let names = names(&path);
    assert!(
        names.contains(&"x".to_string()) && names.contains(&"y".to_string()),
        "{names:?}"
    );
}

/// CAS.1/2: a remove racing another writer's add keeps that add.
#[test]
fn a_remove_racing_an_add_keeps_the_add() {
    let (_dir, path) =
        config_file("backends:\n  a:\n    command: a-server\n  b:\n    command: b-server\n");
    with_a_concurrent_add(&path, |go| {
        edit_config(&path, CommentLoss::Refuse, |config| {
            release(go, &path);
            config.backends.remove("b");
            Ok(())
        })
        .expect("ours written")
    });
    assert_eq!(names(&path), vec!["a".to_string(), "x".to_string()]);
}

/// CAS.3: `--force` (Rewrite) loads, edits and writes in the same hold. A
/// port change cannot be spliced, so ours rewrites the whole file.
#[test]
fn a_forced_rewrite_racing_an_add_keeps_the_add() {
    let (_dir, path) = config_file("# mine\nbackends:\n  a:\n    command: a-server\n");
    let edited = with_a_concurrent_add(&path, |go| {
        edit_config(&path, CommentLoss::Rewrite, |config| {
            release(go, &path);
            config.server.port = 39_999;
            Ok(())
        })
        .expect("ours written")
    });
    let config = Config::load_literal_with_text(&path).expect("loads").0;
    assert_eq!(config.server.port, 39_999);
    assert_eq!(names(&path), vec!["a".to_string(), "x".to_string()]);
    assert_eq!(
        edited,
        ["line 1"],
        "the rewrite names the comment it dropped"
    );
}

/// `upgrade`'s byte-keeping rewrite reads the text under the lock.
#[test]
fn a_text_rewrite_racing_an_add_keeps_the_add() {
    let (_dir, path) = config_file("# note\nbackends:\n  a:\n    command: a-server\n");
    with_a_concurrent_add(&path, |go| {
        edit_config_text(&path, |current| {
            release(go, &path);
            Ok(current.map(|text| text.replace("# note", "# renamed")))
        })
        .expect("ours written")
    });
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(text.contains("# renamed"), "{text}");
    assert!(names(&path).contains(&"x".to_string()), "{text}");
}

/// `init` creates only: a file that exists by the time it holds the lock is
/// refused and left as it is.
#[test]
fn a_create_only_text_write_refuses_an_existing_file() {
    let (_dir, path) = config_file("backends:\n  a:\n    command: a-server\n");
    let refused = edit_config_text(&path, |current| match current {
        None => Ok(Some("backends: {}\n".to_string())),
        Some(_) => Err("already exists".to_string()),
    });
    assert_eq!(refused, Err("already exists".to_string()));
    assert_eq!(names(&path), vec!["a".to_string()]);
}

/// GH462: text that would not load as a config is refused, never written.
#[test]
fn a_text_write_that_would_not_load_is_refused() {
    let (_dir, path) = config_file("backends:\n  a:\n    command: a-server\n");
    let refused = edit_config_text(&path, |_| Ok(Some("backends: [\n".to_string())));
    let error = refused.expect_err("refused");
    assert!(error.starts_with("Not saved:"), "{error}");
    assert_eq!(names(&path), vec!["a".to_string()]);
}

/// A path that is not a regular file is refused before it is read: a FIFO
/// would block the read, a device would never end it.
#[test]
fn a_text_edit_of_a_non_file_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    std::fs::create_dir(&path).expect("dir in the way");
    let error = edit_config_text(&path, |_| Ok(None)).expect_err("refused");
    assert!(error.contains("not a regular file"), "{error}");
}

/// A FIFO at the config path is refused at once as "not a regular file":
/// the locked read opens without blocking and checks the open handle, so no
/// writer can hang while it holds the config lock.
#[cfg(unix)]
#[test]
fn a_text_edit_of_a_fifo_is_refused_without_hanging() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    let made = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo failed");
    let (tell, told) = mpsc::channel();
    let at = path.clone();
    std::thread::spawn(move || {
        let _ = tell.send(edit_config_text(&at, |_| Ok(None)));
    });
    let Ok(result) = told.recv_timeout(Duration::from_secs(5)) else {
        // Release a reader blocked on the FIFO so the suite can finish. A
        // non-blocking open never waits: with no reader left it just fails.
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&path);
        panic!("a locked read of a FIFO hung instead of refusing it");
    };
    let error = result.expect_err("refused");
    assert!(error.contains("not a regular file"), "{error}");
}

/// MIK-8051 AC4: a removal names the comment lines inside the removed entry,
/// from the one shared helper.
#[test]
fn a_removal_names_the_comments_it_took() {
    let (_dir, path) = config_file(
        "backends:\n  a:\n    command: a-server\n  b:\n    # b's note\n    command: b-server\n",
    );
    let edited = edit_config(&path, CommentLoss::Refuse, |config| {
        config.backends.remove("b");
        Ok(())
    })
    .expect("removed");
    assert_eq!(edited, ["line 5"]);
}

/// MIK-8051 AC4: the CLI keeps no second copy of the dropped-comment compare.
#[test]
fn the_cli_keeps_no_copy_of_the_comment_compare() {
    let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands/config_write.rs");
    let text = std::fs::read_to_string(cli).expect("read");
    assert!(
        !text.contains("fn dropped_comments"),
        "the CLI still has its own copy"
    );
}

/// CAS.4: no public config writer takes a `bool`.
#[test]
fn no_public_config_writer_takes_a_bool() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let text = ["config_persistence.rs", "config_persistence_scratch.rs"]
        .map(|file| std::fs::read_to_string(src.join(file)).expect("read"))
        .concat();
    let flagged: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("pub fn ") && line.contains(": bool"))
        .collect();
    assert!(flagged.is_empty(), "{flagged:?}");
}

/// The modes the config guard refuses on a file this process owns: group
/// write, group read (refused because the test owns the file) and world write.
#[cfg(unix)]
const REFUSED_MODES: [u32; 3] = [0o620, 0o640, 0o602];

/// The locked text editor (`init`, the `upgrade` rewrite) reads gateway.yaml
/// through the guard every loader uses: a file another account can change or
/// read is refused, never rewritten owner-only, and keeps its bytes and mode.
#[cfg(unix)]
#[test]
fn the_text_editor_refuses_a_config_the_guard_refuses() {
    use std::os::unix::fs::PermissionsExt as _;
    for mode in REFUSED_MODES {
        let text = "backends: {}\n";
        let (_dir, path) = config_file(text);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");

        let mut ran = false;
        let edited = edit_config_text(&path, |current| {
            ran = true;
            Ok(current.map(|text| format!("{text}# edited\n")))
        });

        // The guard's own refusal, not some other failure, and the edit never
        // saw the refused text.
        let error = edited.expect_err("refused");
        assert!(
            error.contains("Refusing to load config file"),
            "mode {mode:o}: {error}"
        );
        assert!(!ran, "mode {mode:o}: the edit ran on refused text");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
        let now = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(now & 0o777, mode, "mode {mode:o}: the file was rewritten");
    }
}

/// Row W8 (D5b PR 3a): the config writer's own buffers of the file's text,
/// old and new, are wiping owners, seen through the owners' test probe.
mod w8 {
    use super::{CommentLoss, Config, Path, config_file, edit_config, edit_config_text};
    use crate::wiped_bytes::{probe_allocations, probe_any_holds, probe_reset, probe_wipes};

    /// Whether a wipe since the last reset hit `addr` and left it all zero.
    fn zeroed_at(addr: usize) -> bool {
        probe_wipes()
            .iter()
            .any(|w| w.addr == addr && w.bytes.iter().all(|b| *b == 0))
    }

    /// Whether a wipe since the last reset covered `len` bytes, all zero.
    fn zero_wipe_of(len: usize) -> bool {
        probe_wipes()
            .iter()
            .any(|w| w.bytes.len() == len && w.bytes.iter().all(|b| *b == 0))
    }

    fn text_of(path: &Path) -> String {
        std::fs::read_to_string(path).expect("read back")
    }

    /// (iii) What an `edit_config_text` closure returns becomes the writer's
    /// owner by MOVE: an owner is made at that `String`'s own address and is
    /// zeroed there. A copy into a fresh owner (M14) leaves the closure's
    /// buffer unseen, so the address is what this row checks, not a length.
    #[test]
    fn w8_iii_the_returned_text_is_moved_into_an_owner_and_wiped() {
        let old = "server:\n  port: 39003\n";
        let (_dir, path) = config_file(old);
        let body = "backends:\n  w8:\n    command: W8-III-NEW-MARKER-abcdef\n";
        // A capacity no copy of the text gets: a later owner that reuses this
        // freed block (a copy of the text, M14) cannot pass as the move.
        let mut new = String::with_capacity(body.len() + 61);
        new.push_str(body);
        let (at, cap) = (new.as_ptr() as usize, new.capacity());
        probe_reset();
        let written = edit_config_text(&path, move |current| {
            assert_eq!(current, Some(old), "the closure sees the file as it is");
            Ok(Some(new))
        })
        .expect("the text is written");
        assert!(written);
        assert_eq!(
            text_of(&path),
            "backends:\n  w8:\n    command: W8-III-NEW-MARKER-abcdef\n"
        );
        assert!(
            probe_allocations().contains(&(at, cap)),
            "no owner took the returned text's own buffer"
        );
        assert!(
            zeroed_at(at),
            "the returned text was not wiped at its address"
        );
        assert!(zero_wipe_of(old.len()), "the old text's owner was wiped");
        assert!(!probe_any_holds(b"W8-III-NEW-MARKER"));
    }

    /// (iv) Text that does not parse is never written, and is wiped all the
    /// same: the refusal holds no value from it (the marker sits in a value),
    /// the file is unchanged, and the returned buffer is zeroed at its address.
    #[test]
    fn w8_iv_refused_text_is_not_written_and_is_wiped() {
        let old = "server:\n  port: 39004\n";
        let (_dir, path) = config_file(old);
        let bad = "backends:\n  w8:\n    command: [W8-IV-VALUE-MARKER, {unclosed\n".to_owned();
        let at = bad.as_ptr() as usize;
        probe_reset();
        let refusal = edit_config_text(&path, move |_| Ok(Some(bad)))
            .expect_err("text that does not parse is refused");
        assert!(refusal.starts_with("Not saved"), "{refusal}");
        assert!(!refusal.contains("W8-IV-VALUE-MARKER"), "{refusal}");
        assert_eq!(text_of(&path), old, "the file is unchanged");
        assert!(
            zeroed_at(at),
            "the refused text was not wiped at its address"
        );
        assert!(!probe_any_holds(b"W8-IV-VALUE-MARKER"));
    }

    /// Each address the creation log shows took as many zeroed wipes as it
    /// held owners: a reused address cannot let one wipe count twice.
    fn every_owner_wiped() {
        let wipes = probe_wipes();
        let mut made = std::collections::BTreeMap::<usize, usize>::new();
        for (addr, _) in probe_allocations() {
            *made.entry(addr).or_insert(0) += 1;
        }
        for (addr, owners) in made {
            let zeroed = wipes
                .iter()
                .filter(|w| w.addr == addr && w.bytes.iter().all(|b| *b == 0))
                .count();
            assert!(
                zeroed >= owners,
                "{owners} owner(s) made at {addr:#x}, {zeroed} zeroed"
            );
        }
    }

    /// (i) A one-backend add to a commented file goes through the splice: the
    /// old text's owner and the new text's are both zeroed, every owner the
    /// call made is zeroed, and no wipe shows either marker.
    #[test]
    fn w8_i_the_splice_leaves_old_and_new_text_wiped() {
        let old = "# kept comment\nserver:\n  port: 39001\nbackends:\n  keep:\n    command: W8-I-OLD-MARKER\n";
        let (_dir, path) = config_file(old);
        probe_reset();
        edit_config(&path, CommentLoss::Refuse, |config| {
            config.backends.insert(
                "w8i".into(),
                super::backend("w8-i-new-marker-server-0123456789"),
            );
            Ok(())
        })
        .expect("the splice writes");
        let new = text_of(&path);
        assert!(
            new.contains("# kept comment"),
            "spliced, not rewritten: {new}"
        );
        assert_ne!(new.len(), old.len());
        assert!(zero_wipe_of(old.len()), "the old text's owner was wiped");
        assert!(zero_wipe_of(new.len()), "the new text's owner was wiped");
        every_owner_wiped();
        assert!(!probe_any_holds(b"W8-I-OLD-MARKER"));
        assert!(!probe_any_holds(b"w8-i-new-marker"));
    }

    /// (ii) An edit outside `backends` under `CommentLoss::Rewrite` takes the
    /// full render: the old text's owner and the rendered text's are both
    /// zeroed, every owner the call made is zeroed, and no wipe shows the
    /// marker the backend carries into the render.
    #[test]
    fn w8_ii_the_full_render_leaves_old_and_new_text_wiped() {
        let old = "server:\n  port: 39002\nbackends:\n  keep:\n    command: W8-II-OLD-MARKER\n";
        let (_dir, path) = config_file(old);
        probe_reset();
        edit_config(&path, CommentLoss::Rewrite, |config| {
            config.server.port = 39222;
            Ok(())
        })
        .expect("the full render writes");
        let new = text_of(&path);
        assert!(
            new.contains("39222") && new.contains("W8-II-OLD-MARKER"),
            "{new}"
        );
        assert_ne!(new.len(), old.len());
        assert!(zero_wipe_of(old.len()), "the old text's owner was wiped");
        assert!(
            zero_wipe_of(new.len()),
            "the rendered text's owner was wiped"
        );
        every_owner_wiped();
        assert!(!probe_any_holds(b"W8-II-OLD-MARKER"));
    }

    /// (vi-a) A staged replace journal: `surviving_text` gives back the
    /// recovery reader's owner itself, and `recover` restores the staged text
    /// through one. An owner's `Debug` is its length; a plain `String`'s is
    /// its text, so the marker in it is what tells a copy from the owner.
    #[test]
    fn w8_vi_a_recovery_hands_back_an_owner_and_zeroes_it() {
        use super::super::journal;
        let original = "backends:\n  via:\n    command: W8-VIA-MARKER-0123456789\n";
        let (_dir, path) = config_file("server:\n  port: 39405\n");
        journal::stage_original(&path, original.as_bytes()).expect("staged original");
        let digest = crate::hashing::sha256_hex(original.as_bytes());
        journal::begin(&path, digest).expect("journal begun");

        probe_reset();
        let Ok(Some(kept)) = journal::surviving_text(&path) else {
            panic!("a staged journal keeps its original");
        };
        let debug = format!("{kept:?}");
        assert!(!debug.contains("W8-VIA-MARKER"), "not an owner: {debug}");
        drop(kept);
        assert!(zero_wipe_of(original.len()), "surviving text not zeroed");
        assert!(!probe_any_holds(b"W8-VIA-MARKER"));

        probe_reset();
        assert!(journal::recover(&path).is_ok(), "recovery restores it");
        assert_eq!(text_of(&path), original);
        assert!(zero_wipe_of(original.len()), "restored text not zeroed");
        assert!(!probe_any_holds(b"W8-VIA-MARKER"));
    }

    /// `render` called directly, as the writer calls it: the text it hands
    /// back must itself be an owner (its `Debug` a length, not the text) and
    /// be zeroed when it drops. Unlike (i) and (ii), this does not lean on a
    /// later parse's own copy of the text.
    fn rendered_is_an_owner(
        old: &str,
        mode: CommentLoss,
        edit: impl FnOnce(&mut Config),
        marker: &str,
    ) {
        let (_dir, path) = config_file(old);
        let (before, text) = Config::load_literal_with_text(&path).expect("loads");
        let mut config = before.clone();
        edit(&mut config);
        probe_reset();
        let Ok(Some((written, _))) = super::super::render(
            &path,
            Some(&before),
            Some(text.expose_str()),
            &config,
            mode,
            super::super::Splice::NoRemoval,
        ) else {
            panic!("render gives text to write");
        };
        // The value's own type, read at run time, so the row compiles against
        // a plain `String` and an owner alike and judges no formatting.
        let kind = std::any::type_name_of_val(&written);
        assert!(
            kind.ends_with("WipedText"),
            "render handed back a {kind}, not an owner"
        );
        // The wipe that dropping it records must sit at an address `render`
        // itself allocated, so no earlier or unrelated owner can stand in.
        let made: Vec<usize> = probe_allocations().iter().map(|(at, _)| *at).collect();
        let seen = probe_wipes().len();
        drop(written);
        assert!(
            probe_wipes()[seen..].iter().any(|w| made.contains(&w.addr)
                && !w.bytes.is_empty()
                && w.bytes.iter().all(|b| *b == 0)),
            "dropping the writer's text zeroed none of render's own owners"
        );
        assert!(!probe_any_holds(marker.as_bytes()));
    }

    /// (i-d) The splice's own result, through `render`.
    #[test]
    fn w8_i_d_the_splice_result_is_an_owner() {
        let old = "# kept\nserver:\n  port: 39011\nbackends:\n  keep:\n    command: W8-ID-MARKER\n";
        rendered_is_an_owner(
            old,
            CommentLoss::Refuse,
            |config| {
                config
                    .backends
                    .insert("w8id".into(), super::backend("w8-id-new"));
            },
            "W8-ID-MARKER",
        );
    }

    /// (ii-d) The full render's own result, through `render`.
    #[test]
    fn w8_ii_d_the_full_render_result_is_an_owner() {
        let old = "server:\n  port: 39012\nbackends:\n  keep:\n    command: W8-IID-MARKER\n";
        rendered_is_an_owner(
            old,
            CommentLoss::Rewrite,
            |config| config.server.port = 39213,
            "W8-IID-MARKER",
        );
    }
}
