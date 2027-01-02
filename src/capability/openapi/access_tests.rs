// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two changes to one folder at the same time, and one file seen twice.

use std::sync::mpsc;
use std::time::Duration;

use super::access::Folder;

const TOOL: &str = "name: good\nmetadata:\n  read_only: true\n  import: {name: pets, address: 'https://own.test'}\n";

/// Each looks first and writes then: what it saw has to stay true.
#[test]
fn a_second_change_to_a_folder_waits_for_the_first() {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path().to_path_buf();
    // One folder that is given twice is no reason to wait for oneself.
    let first = Folder::held(&[&dir]);
    waits_for(first, move || Folder::held(&[&dir, &dir]));
}

/// A change reads the folders below the named one too.
#[test]
fn a_change_waits_for_one_in_a_folder_below() {
    let root = tempfile::tempdir().unwrap();
    let below = root.path().join("a/b");
    std::fs::create_dir_all(&below).unwrap();
    let first = Folder::held(&[&below]);
    let named = root.path().to_path_buf();
    waits_for(first, move || Folder::held(&[named]));
}

/// A folder that is not there cannot be locked, so an import makes it first.
#[test]
fn two_first_imports_into_a_new_folder_wait_for_each_other() {
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("new/caps");
    let first = Folder::held_to_write(&[&new], &new);
    waits_for(first, move || Folder::held_to_write(&[&new], &new));
}

/// A folder that another import makes meanwhile is locked as well.
#[test]
fn a_folder_made_during_the_wait_is_waited_for_too() {
    let root = tempfile::tempdir().unwrap();
    let (named, new) = (root.path().to_path_buf(), root.path().join("new"));
    let first = Folder::held(&[&named]);
    let (tell, told) = mpsc::channel();
    let waiting = std::thread::spawn(move || {
        tell.send("asks").unwrap();
        let _second = Folder::held(&[named]);
        tell.send("has it").unwrap();
    });
    assert_eq!(told.recv(), Ok("asks"));
    let made = Folder::held_to_write(&[&new], &new);
    drop(first);
    let early = told.recv_timeout(Duration::from_secs(1));
    assert!(early.is_err(), "the new folder was read without its lock");
    drop(made);
    assert_eq!(told.recv_timeout(Duration::from_secs(20)), Ok("has it"));
    waiting.join().unwrap();
}

/// A name that was mistyped for a switch makes no folder.
#[test]
fn only_an_import_makes_its_folder() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    drop(Folder::held(&[&missing]));
    assert!(!missing.exists());
}

fn waits_for(first: Folder, second: impl FnOnce() -> Folder + Send + 'static) {
    let (tell, told) = mpsc::channel();
    let waiting = std::thread::spawn(move || {
        tell.send("asks").unwrap();
        let _second = second();
        tell.send("has it").unwrap();
    });
    assert_eq!(told.recv(), Ok("asks"));
    let early = told.recv_timeout(Duration::from_secs(1));
    assert!(early.is_err(), "the second did not wait");
    drop(first);
    assert_eq!(told.recv_timeout(Duration::from_secs(20)), Ok("has it"));
    waiting.join().unwrap();
}

#[test]
fn a_file_below_two_of_the_folders_counts_once() {
    let root = tempfile::tempdir().unwrap();
    let below = root.path().join("below");
    std::fs::create_dir(&below).unwrap();
    std::fs::write(below.join("good.yaml"), TOOL).unwrap();
    let listed = Folder::read(&[root.path(), below.as_path()]).imports();
    assert_eq!((listed.len(), listed[0].on), (1, 1));
}
