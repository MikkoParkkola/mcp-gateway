// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The snapshot's own rows: files that do not parse, one name in two roots,
//! and the bound on what it holds.

use super::*;

/// A minimal capability file of this name.
fn capability(name: &str) -> String {
    [
        format!("name: {name}"),
        "description: d".to_owned(),
        "providers:".to_owned(),
        "  primary:".to_owned(),
        "    service: rest".to_owned(),
        "    config:".to_owned(),
        "      base_url: https://api.invalid".to_owned(),
        "      path: /k".to_owned(),
    ]
    .join("\n")
        + "\n"
}

/// Roots holding the files given, as `(root index, path, text)`.
fn roots_with(files: &[(usize, &str, String)]) -> (Vec<tempfile::TempDir>, Vec<String>) {
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    for (root, path, text) in files {
        std::fs::write(dirs[*root].path().join(path), text).unwrap();
    }
    let names = dirs
        .iter()
        .map(|dir| dir.path().to_string_lossy().into_owned())
        .collect();
    (dirs, names)
}

fn found<'a>(snapshot: &'a Snapshot, root: &str, path: &str) -> &'a Candidate {
    snapshot
        .files
        .iter()
        .find(|file| file.root == root && file.path == path)
        .expect("the file is listed")
}

/// A file that does not parse is listed with its reason, and cannot be chosen.
#[test]
fn a_file_that_does_not_parse_is_listed_unselectable() {
    let (_dirs, roots) = roots_with(&[(0, "bad.yaml", "name: [unclosed".to_owned())]);
    let snapshot = take(&roots);
    let shown = found(&snapshot, &roots[0], "bad.yaml");
    assert!(
        shown.name.is_none() && shown.unselectable.is_some(),
        "{shown:?}"
    );
    let answer = shown.to_json();
    assert_eq!(answer["selectable"], serde_json::json!(false), "{answer}");
}

/// One name in two roots: both files are listed and none is chosen for the
/// operator; the choice is theirs.
#[test]
fn one_name_in_two_roots_lists_both() {
    let (_dirs, roots) = roots_with(&[
        (0, "a.yaml", capability("same")),
        (1, "b.yaml", capability("same")),
    ]);
    let snapshot = take(&roots);
    assert_eq!(snapshot.files.len(), 2, "{snapshot:?}");
    assert_eq!(
        found(&snapshot, &roots[0], "a.yaml").name.as_deref(),
        Some("same")
    );
    assert_eq!(
        found(&snapshot, &roots[1], "b.yaml").name.as_deref(),
        Some("same")
    );
    assert!(
        snapshot
            .files
            .iter()
            .all(|file| !file.to_json()["selected"].as_bool().unwrap())
    );
}

/// The snapshot stops at its bound, says it is partial, and keeps what fits.
#[test]
fn a_snapshot_over_its_bound_is_partial() {
    let (_dirs, roots) = roots_with(&[
        (0, "a.yaml", capability("one")),
        (0, "b.yaml", capability("two")),
    ]);
    let whole = take(&roots);
    assert!(!whole.partial && whole.files.len() == 2);
    let size = whole.files[0].to_json().to_string().len();
    let cut = take_within(&roots, size + 1);
    assert!(cut.partial, "{cut:?}");
    assert_eq!(cut.files.len(), 1, "{cut:?}");
}

/// The digest parts change with any one file's bytes, with a file added, and
/// with the partial flag alone; a snapshot the bound cut differs from the whole.
#[test]
fn the_digest_parts_cover_every_file_and_partial() {
    let (_dirs, roots) = roots_with(&[
        (0, "a.yaml", capability("one")),
        (0, "b.yaml", capability("two")),
    ]);
    let whole = take(&roots);
    let before = whole.digest_parts();
    let mut flagged = whole.clone();
    flagged.partial = true;
    assert_ne!(flagged.digest_parts(), before, "partial alone");
    let size = whole.files[0].to_json().to_string().len();
    assert_ne!(take_within(&roots, size + 1).digest_parts(), before, "cut");
    let root = std::path::Path::new(&roots[0]);
    std::fs::write(root.join("b.yaml"), capability("three")).unwrap();
    assert_ne!(take(&roots).digest_parts(), before, "the second file");
    std::fs::write(root.join("b.yaml"), capability("two")).unwrap();
    assert_eq!(take(&roots).digest_parts(), before, "restored");
    std::fs::write(root.join("c.yaml"), capability("four")).unwrap();
    assert_ne!(take(&roots).digest_parts(), before, "a file added");
}
