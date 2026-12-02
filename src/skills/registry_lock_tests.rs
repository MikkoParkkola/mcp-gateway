// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows K2-K8: the registry's one writer holds its lock from the load to the save. The witness is always the
//! registry's bytes on disk, read back here, or a lock attempt this row makes itself; every sidecar path is spelled
//! here, never asked of the code under test.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

use super::{Edit, NotEdited, Point, SkillRegistry, observe};
use crate::config_persistence::lock::{NotLocked, lock_file_blocking};

/// A skill called `name`, through the SKILL.md parser.
fn skill(name: &str) -> super::ImportedSkill {
    crate::skills::parse_skill_md(&format!(
        "---\nname: {name}\ndescription: row skill {name}\n---\nbody of {name}\n"
    ))
    .expect("a row skill parses")
}

/// A folder for one row, and the registry path in it, with the folder spelled canonically (on macOS the temp
/// folder sits behind /var -> /private/var).
fn folder() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a folder");
    let canonical = dir.path().canonicalize().expect("canonical folder");
    (dir, canonical)
}

/// The sidecar this ticket puts beside `skills.json` in `folder`, spelled literally.
fn sidecar(folder: &Path) -> PathBuf {
    folder.join(".skills.json.lock")
}

/// Write a registry holding exactly `names` at `path`, as another writer finishing would.
fn holding(path: &Path, names: &[&str]) {
    let mut registry = SkillRegistry::new();
    for name in names {
        registry.insert(skill(name));
    }
    registry.save(path).expect("a row registry is written");
}

/// The skill names in the file at `path`, read from its JSON, not through the registry's own load.
fn names_on_disk(path: &Path) -> Vec<String> {
    let bytes = std::fs::read(path).expect("the registry file");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("registry JSON");
    value["skills"]
        .as_object()
        .map(|skills| skills.keys().cloned().collect())
        .unwrap_or_default()
}

/// Hold the sidecar at `lock` as another writer would, with no wait.
fn hold(lock: &Path) -> crate::fs_lock::ExclusiveFileLock {
    lock_file_blocking(lock, "a row's other writer", Instant::now())
        .expect("the row takes the lock")
}

/// K2: what another writer saved just as this one got the lock is in the file afterwards.
#[test]
fn k2_the_edit_loads_under_the_lock() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &[]);
    let other = path.clone();
    observe(Some(Box::new(move |point| {
        if point == Point::AfterLock {
            holding(&other, &["a"]);
        }
    })));
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        Edit::Save(registry.insert(skill("b")))
    });
    observe(None);
    result.expect("the edit is saved");
    assert_eq!(
        names_on_disk(&path),
        ["a", "b"],
        "the load ran after the lock: both skills are kept"
    );
}

/// K3: at the save the lock is still held: a try of the sidecar from inside the hold is busy.
#[test]
fn k3_the_lock_is_still_held_at_the_save() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    let lock = sidecar(&folder);
    let seen: Rc<RefCell<Option<bool>>> = Rc::default();
    let record = Rc::clone(&seen);
    observe(Some(Box::new(move |point| {
        if point == Point::BeforeSave {
            let busy = matches!(
                lock_file_blocking(&lock, "the row", Instant::now()),
                Err(NotLocked::Busy)
            );
            *record.borrow_mut() = Some(busy);
        }
    })));
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        Edit::Save(registry.insert(skill("a")))
    });
    observe(None);
    result.expect("the edit is saved");
    assert_eq!(
        *seen.borrow(),
        Some(true),
        "just before the save, the sidecar is busy"
    );
    assert_eq!(names_on_disk(&path), ["a"]);
}

/// K4: while another writer holds the sidecar, the edit never runs and nothing is written; released, it runs.
#[test]
fn k4_a_held_sidecar_keeps_a_second_writer_out() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &["a"]);
    let before = std::fs::read(&path).expect("bytes");
    let held = hold(&sidecar(&folder));
    let mut ran = false;
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        ran = true;
        Edit::Save(registry.insert(skill("b")))
    });
    assert!(
        matches!(result, Err(NotEdited::Locked(NotLocked::Busy))),
        "busy: {result:?}"
    );
    assert!(!ran, "the edit never ran");
    assert_eq!(
        std::fs::read(&path).expect("bytes"),
        before,
        "nothing written"
    );
    drop(held);
    SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        Edit::Save(registry.insert(skill("b")))
    })
    .expect("released, the same write goes through");
    assert_eq!(names_on_disk(&path), ["a", "b"]);
}

/// K5: an edit that says LEAVE writes nothing: same bytes, same modification time, no save reached; the sidecar
/// the lock needed stays behind.
#[test]
fn k5_leave_writes_nothing() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &["a"]);
    let before = std::fs::read(&path).expect("bytes");
    let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .expect("open")
        .set_modified(past)
        .expect("set the time");
    let saving: Rc<RefCell<bool>> = Rc::default();
    let record = Rc::clone(&saving);
    observe(Some(Box::new(move |point| {
        if point == Point::BeforeSave {
            *record.borrow_mut() = true;
        }
    })));
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        match registry.remove("zzz") {
            Some(_) => Edit::Save(true),
            None => Edit::Leave(false),
        }
    });
    observe(None);
    assert!(!result.expect("a leave is not an error"), "not found");
    assert!(!*saving.borrow(), "no save was reached");
    assert_eq!(std::fs::read(&path).expect("bytes"), before, "same bytes");
    assert_eq!(
        std::fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("time"),
        past,
        "not rewritten"
    );
    assert!(sidecar(&folder).is_file(), "the lock's sidecar stays");
}

/// K6 (i): one folder reached through a linked folder shares the sidecar with its canonical spelling.
#[cfg(unix)]
#[test]
fn k6_two_spellings_of_one_folder_share_the_lock() {
    let (_dir, folder) = folder();
    let real = folder.join("real");
    std::fs::create_dir(&real).expect("real folder");
    let linked = folder.join("linked");
    std::os::unix::fs::symlink(&real, &linked).expect("a linked folder");
    let held = hold(&sidecar(&real));
    let result = SkillRegistry::edit_locked(&linked.join("skills.json"), Instant::now(), |_| {
        Edit::Save(())
    });
    assert!(
        matches!(result, Err(NotEdited::Locked(NotLocked::Busy))),
        "the linked spelling meets the same lock: {result:?}"
    );
    drop(held);
}

/// K6 (ii): a registry file that is a link is locked beside the LINK, before and after its first save replaces
/// the link with a plain file, and never beside the link's target.
#[cfg(unix)]
#[test]
fn k6_a_linked_registry_is_locked_beside_the_link() {
    let (_dir, folder) = folder();
    let here = folder.join("here");
    let there = folder.join("there");
    std::fs::create_dir(&here).expect("here");
    std::fs::create_dir(&there).expect("there");
    let target = there.join("target.json");
    holding(&target, &["a"]);
    let path = here.join("skills.json");
    std::os::unix::fs::symlink(&target, &path).expect("a linked registry");
    let add = |registry: &mut SkillRegistry| Edit::Save(registry.insert(skill("b")));

    let held = hold(&sidecar(&here));
    let first = SkillRegistry::edit_locked(&path, Instant::now(), add);
    assert!(
        matches!(first, Err(NotEdited::Locked(NotLocked::Busy))),
        "locked beside the link: {first:?}"
    );
    drop(held);
    SkillRegistry::edit_locked(&path, Instant::now(), add).expect("released, it saves");
    let held = hold(&sidecar(&here));
    let again = SkillRegistry::edit_locked(&path, Instant::now(), add);
    assert!(
        matches!(again, Err(NotEdited::Locked(NotLocked::Busy))),
        "the same sidecar after the save: {again:?}"
    );
    drop(held);
    for name in [".skills.json.lock", ".target.json.lock"] {
        assert!(
            !there.join(name).exists(),
            "no sidecar beside the target: {name}"
        );
    }
}

/// K6 (iii): a linked folder re-pointed while the writer holds the lock does not move its load
/// or save: both stay in the folder whose sidecar it locked, and the new target is untouched.
#[cfg(unix)]
#[test]
fn k6_a_re_pointed_folder_does_not_move_the_write() {
    let (_dir, folder) = folder();
    let first = folder.join("first");
    let second = folder.join("second");
    std::fs::create_dir(&first).expect("first");
    std::fs::create_dir(&second).expect("second");
    holding(&first.join("skills.json"), &["a"]);
    holding(&second.join("skills.json"), &["z"]);
    let other_before = std::fs::read(second.join("skills.json")).expect("bytes");
    let linked = folder.join("linked");
    std::os::unix::fs::symlink(&first, &linked).expect("a linked folder");
    let (link, target) = (linked.clone(), second.clone());
    observe(Some(Box::new(move |point| {
        if point == Point::AfterLock {
            std::fs::remove_file(&link).expect("the link removed");
            std::os::unix::fs::symlink(&target, &link).expect("the link re-pointed");
        }
    })));
    let result =
        SkillRegistry::edit_locked(&linked.join("skills.json"), Instant::now(), |registry| {
            Edit::Save(registry.insert(skill("b")))
        });
    observe(None);
    result.expect("saved");
    assert_eq!(
        names_on_disk(&first.join("skills.json")),
        ["a", "b"],
        "the locked folder's registry got the edit"
    );
    assert_eq!(
        std::fs::read(second.join("skills.json")).expect("bytes"),
        other_before,
        "the re-pointed target is untouched"
    );
}

/// A registry path that names no file (`--registry .`, a path ending in `..`) is refused before
/// anything is created or locked; it is never read as `skills.json` in some folder.
#[test]
fn a_path_naming_no_file_is_refused() {
    let (_dir, folder) = folder();
    let mut ran = false;
    let result = SkillRegistry::edit_locked(&folder.join(".."), Instant::now(), |_| {
        ran = true;
        Edit::Save(())
    });
    assert!(
        matches!(result, Err(NotEdited::Unreadable(_))),
        "refused as a path that names no registry file: {result:?}"
    );
    assert!(!ran, "the edit never ran");
    // `X/..` has `X` as its parent folder: that is where a fallback name would have written.
    assert!(!sidecar(&folder).exists(), "no lock file was made");
    assert!(
        !folder.join("skills.json").exists(),
        "no registry was written"
    );
}

/// A path that ends in a separator or in `/.` names a folder, not `skills.json`: refused, and
/// the file of that name is left as it was.
#[test]
fn a_path_ending_in_a_separator_is_refused() {
    let (_dir, folder) = folder();
    let file = folder.join("skills.json");
    holding(&file, &["a"]);
    let before = std::fs::read(&file).expect("bytes");
    for spelling in [
        format!("{}/", file.display()),
        format!("{}/.", file.display()),
    ] {
        let result = SkillRegistry::edit_locked(Path::new(&spelling), Instant::now(), |registry| {
            Edit::Save(registry.insert(skill("b")))
        });
        assert!(
            matches!(result, Err(NotEdited::Unreadable(_))),
            "{spelling}: {result:?}"
        );
    }
    assert_eq!(
        std::fs::read(&file).expect("bytes"),
        before,
        "the file is untouched"
    );
}

/// A registry that is a link to a missing file is refused, never replaced by a fresh registry
/// (the config writers refuse the same dangling link).
#[cfg(unix)]
#[test]
fn a_dangling_registry_link_is_refused() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    std::os::unix::fs::symlink(folder.join("gone.json"), &path).expect("a dangling link");
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        Edit::Save(registry.insert(skill("b")))
    });
    assert!(
        matches!(result, Err(NotEdited::Unreadable(_))),
        "refused: {result:?}"
    );
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("still there")
            .file_type()
            .is_symlink(),
        "the link is not replaced"
    );
}

/// A registry path that is a fifo is refused unread: a read would wait for a writer while the
/// lock is held, so the hold would have no end.
#[cfg(unix)]
#[test]
fn a_fifo_registry_is_refused_unread() {
    use std::os::unix::fs::FileTypeExt;
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    crate::test_fifo::make_fifo(&path);
    let (tx, rx) = std::sync::mpsc::channel();
    let target = path.clone();
    std::thread::spawn(move || {
        let result = SkillRegistry::edit_locked(&target, Instant::now(), |registry| {
            Edit::Save(registry.insert(skill("b")))
        });
        let _ = tx.send(format!("{result:?}"));
    });
    let result = match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(result) => result,
        // A reader blocked on the pipe is freed by a writer opening it and closing it. The open does
        // not block: with no reader yet (the worker is stuck before its open) it fails at once.
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            use std::os::unix::fs::OpenOptionsExt;
            let nonblock = i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).expect("a flag");
            drop(
                std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nonblock)
                    .open(&path),
            );
            panic!("edit_locked did not return within 10 s on a fifo registry");
        }
        // A writer thread that died opened no pipe: opening the write end would wait forever.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the writer thread died"),
    };
    assert!(
        result.starts_with("Err(Unreadable(") && result.contains("is not a regular file"),
        "refused: {result}"
    );
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("still there")
            .file_type()
            .is_fifo(),
        "the fifo is not replaced"
    );
}

/// A registry path naming an existing folder, with no trailing separator, is refused as no
/// regular file before it is read.
#[test]
fn a_registry_path_naming_a_folder_is_refused() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    std::fs::create_dir(&path).expect("a folder with the registry's name");
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        Edit::Save(registry.insert(skill("b")))
    });
    let text = format!("{result:?}");
    assert!(
        matches!(result, Err(NotEdited::Unreadable(_))) && text.contains("is not a regular file"),
        "refused: {text}"
    );
    assert!(path.is_dir(), "the folder is left as it was");
}

/// K7: a sidecar that cannot be taken (a folder has its name) refuses the write; the edit never runs.
#[test]
fn k7_a_sidecar_that_cannot_be_taken_refuses_the_write() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &["a"]);
    let before = std::fs::read(&path).expect("bytes");
    std::fs::create_dir(sidecar(&folder)).expect("a folder where the sidecar goes");
    let mut ran = false;
    let result = SkillRegistry::edit_locked(&path, Instant::now(), |_| {
        ran = true;
        Edit::Save(())
    });
    assert!(
        matches!(result, Err(NotEdited::Locked(NotLocked::Failed(_)))),
        "cannot lock: {result:?}"
    );
    assert!(!ran, "the edit never ran");
    assert_eq!(
        std::fs::read(&path).expect("bytes"),
        before,
        "nothing written"
    );
}

/// K8: the save keeps an owner-only registry owner-only.
#[cfg(unix)]
#[test]
fn k8_the_mode_is_kept() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &["a"]);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("0600");
    SkillRegistry::edit_locked(&path, Instant::now(), |registry| {
        Edit::Save(registry.insert(skill("b")))
    })
    .expect("saved");
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "still owner-only");
}
