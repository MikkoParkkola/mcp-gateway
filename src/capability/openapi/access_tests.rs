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
    let dirs = [folder.path().to_path_buf()];
    let first = Folder::held(&dirs);
    let (began, second) = mpsc::channel();
    let waiting = std::thread::spawn(move || {
        began.send("asks").unwrap();
        // One folder that is given twice is no reason to wait for oneself.
        let _second = Folder::held(&[&dirs[0], &dirs[0]]);
        began.send("has it").unwrap();
    });
    assert_eq!(second.recv(), Ok("asks"));
    let early = second.recv_timeout(Duration::from_millis(300));
    assert!(early.is_err(), "the second did not wait");
    drop(first);
    assert_eq!(second.recv_timeout(Duration::from_secs(20)), Ok("has it"));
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
