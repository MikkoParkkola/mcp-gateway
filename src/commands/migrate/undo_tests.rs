// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::*;
use crate::config_persistence::write_atomic;

fn in_dir(before: Option<&str>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.yaml");
    if let Some(text) = before {
        write_atomic(&path, text.as_bytes(), FileMode::Private, Symlink::Replace).unwrap();
    }
    (dir, path)
}

fn do_move(path: &Path, after: &str) {
    crate::config_persistence::edit_config_text(path, |now| {
        Record::new(Product::Kong, now, after).save(path)?;
        Ok(Some(after.to_owned()))
    })
    .unwrap();
}

const ODD: &str = "# r\u{e9}sum\u{e9}\r\nserver:\r\n  port: 39401\r\n\r\n#end";

#[test]
fn two_moves_go_back_one_at_a_time_to_the_same_bytes() {
    let (_dir, path) = in_dir(Some(ODD));
    do_move(&path, "server:\n  port: 39402\n");
    do_move(&path, "server:\n  port: 39403\n");
    let _ = run(&path, true);
    assert_eq!(std::fs::read(&path).unwrap(), b"server:\n  port: 39402\n");
    let _ = run(&path, true);
    assert_eq!(std::fs::read(&path).unwrap(), ODD.as_bytes());
    assert!(!path_of(&path).exists());
}

#[test]
fn a_config_that_was_not_there_is_gone_again() {
    let (_dir, path) = in_dir(None);
    do_move(&path, "server:\n  port: 39402\n");
    let _ = run(&path, true);
    assert!(!path.exists() && !path_of(&path).exists());
}

#[test]
fn a_hand_edit_after_the_move_is_kept() {
    let (_dir, path) = in_dir(Some(ODD));
    do_move(&path, "server:\n  port: 39402\n");
    std::fs::write(&path, "server:\n  port: 39402\n# mine\n").unwrap();
    let _ = run(&path, true);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"server:\n  port: 39402\n# mine\n"
    );
    assert!(path_of(&path).exists());
}

#[test]
fn a_crash_before_the_config_changed_leaves_nothing_to_take_back() {
    let (_dir, path) = in_dir(Some(ODD));
    Record::new(Product::Kong, Some(ODD), "server:\n  port: 1\n")
        .save(&path)
        .unwrap();
    let mut moves = load(&path).unwrap();
    assert_eq!(look(&mut moves, Some(ODD)), Found::Nothing);
    // The next move replaces the stale record.
    do_move(&path, "server:\n  port: 39402\n");
    assert_eq!(load(&path).unwrap().len(), 1);
    let _ = run(&path, true);
    assert_eq!(std::fs::read(&path).unwrap(), ODD.as_bytes());
}
