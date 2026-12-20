// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The preview home root and the under-root invariant: the root is made
//! owner-only and refused when it is not a private real directory; a home is
//! accepted only strictly below the root, after canonicalization; a preview
//! directory is made only directly in a gateway directory in the root.
//! Runs on every unix system.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::{PreviewDir, PreviewHome, Root, under_root};

/// A fresh temporary base, the root made under it, and the root's path.
fn made_root() -> (tempfile::TempDir, Root, PathBuf) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root is made");
    let path = root.path().to_path_buf();
    (temp, root, path)
}

/// A private gateway directory directly in the root.
fn gateway(root: &Path) -> PathBuf {
    let dir = root.join("g");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("a gateway directory");
    dir
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

#[test]
fn the_root_is_made_owner_only_under_the_canonical_temp_dir() {
    let (temp, root, path) = made_root();
    let canonical = std::fs::canonicalize(temp.path()).expect("canonical base");
    assert_eq!(path, canonical.join("mcp-gateway-previews"));
    assert_eq!(mode(&path), 0o700, "the root is owner-only");
    assert!(root.check().is_ok(), "a later use accepts it");
    let again = Root::open(temp.path()).expect("found again");
    assert_eq!(again.path(), path, "the same root is found on a second use");
}

#[test]
fn a_root_that_is_a_link_or_not_exactly_owner_only_is_refused() {
    let temp = tempfile::tempdir().expect("a temporary base");
    let elsewhere = temp.path().join("elsewhere");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&elsewhere)
        .expect("a private target");
    std::os::unix::fs::symlink(&elsewhere, temp.path().join("mcp-gateway-previews"))
        .expect("plant a link at the root");
    assert!(
        Root::open(temp.path()).is_err(),
        "a planted link at the root"
    );

    for bad in [0o755, 0o1700] {
        let base = tempfile::tempdir().expect("another base");
        let dir = base.path().join("mcp-gateway-previews");
        std::fs::create_dir(&dir).expect("a root");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bad)).expect("chmod");
        assert!(Root::open(base.path()).is_err(), "a root with mode {bad:o}");
    }

    let (_temp, root, path) = made_root();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).expect("chmod");
    assert!(
        root.check().is_err(),
        "a root opened later is checked again"
    );
}

#[test]
fn only_a_path_strictly_below_the_root_is_a_home() {
    let (temp, root, path) = made_root();
    let inside = path.join("g").join("p");
    std::fs::create_dir_all(&inside).expect("a directory inside");
    assert_eq!(
        under_root(&root, &inside).expect("inside is accepted"),
        inside,
        "positive control"
    );
    let dotted = path.join("g").join("..").join("g").join("p");
    assert_eq!(
        under_root(&root, &dotted).expect("a dotted path inside"),
        inside,
        "accepted as its canonical form"
    );

    let sibling = temp.path().join("mcp-gateway-previews-evil").join("x");
    std::fs::create_dir_all(&sibling).expect("a sibling with the root's name as prefix");
    let link_out = path.join("out");
    std::os::unix::fs::symlink(temp.path(), &link_out).expect("a link leading out");
    let climbing = path.join("g").join("..").join("..");
    let refused = [
        Path::new("/"),
        Path::new("/tmp"),
        Path::new("/Volumes"),
        Path::new("/private/var/folders"),
        Path::new("/private/etc"),
        Path::new("/private/var/root"),
        Path::new("/System/Volumes/Data"),
        Path::new("/Users"),
        Path::new("/home"),
        Path::new("/root"),
        path.as_path(),
        sibling.as_path(),
        link_out.as_path(),
        climbing.as_path(),
    ];
    for candidate in refused {
        assert!(
            under_root(&root, candidate).is_err(),
            "{} must not be a preview home",
            candidate.display()
        );
    }
    let Err(refusal) = under_root(&root, Path::new("/tmp")) else {
        panic!("/tmp must be refused");
    };
    let text = refusal.to_string();
    assert!(!text.contains("/tmp"), "the refusal names no path: {text}");
}

#[test]
fn a_preview_directory_is_a_fresh_private_leaf_in_a_gateway_directory() {
    let (temp, root, path) = made_root();
    let gateway = gateway(&path);
    let dir = PreviewDir::make(&root, &gateway, "p1").expect("a preview directory");
    assert_eq!(dir.path(), gateway.join("p1"));
    assert_eq!(mode(dir.path()), 0o700, "owner-only");
    let home = PreviewHome::fresh(&dir).expect("the plain home");
    assert_eq!(
        home.path(),
        dir.path(),
        "the plain home is the directory itself"
    );

    assert!(
        PreviewDir::make(&root, &gateway, "p1").is_err(),
        "an existing directory is never reused"
    );
    let deep = gateway.join("deeper");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&deep)
        .expect("a deeper directory");
    assert!(
        PreviewDir::make(&root, &deep, "p2").is_err(),
        "only directly in a gateway directory"
    );
    assert!(
        PreviewDir::make(&root, &path, "p3").is_err(),
        "never directly in the root"
    );
    let outside = temp.path().join("outside");
    std::fs::create_dir(&outside).expect("a directory outside the root");
    assert!(PreviewDir::make(&root, &outside, "p4").is_err());
    let made = std::fs::read_dir(&outside).expect("read outside").count();
    assert_eq!(made, 0, "nothing is made outside the root");
}

#[test]
fn a_plain_directory_is_not_a_mounted_home() {
    let (_temp, root, path) = made_root();
    let dir = PreviewDir::make(&root, &gateway(&path), "p").expect("a preview directory");
    let mount = dir.path().join("home");
    std::fs::create_dir(&mount).expect("an unmounted mount point");
    assert!(
        PreviewHome::mounted(&dir, &mount).is_err(),
        "a directory with nothing mounted on it is refused"
    );
}

#[test]
fn a_preview_directory_name_is_one_plain_component() {
    let (_temp, root, path) = made_root();
    let gateway = gateway(&path);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(gateway.join("other"))
        .expect("another preview's directory");
    for bad in ["..", ".", "", "other/inner", "../g2", "/abs", "a\0b"] {
        assert!(
            PreviewDir::make(&root, &gateway, bad).is_err(),
            "{bad:?} is refused"
        );
    }
    assert!(
        std::fs::read_dir(gateway.join("other"))
            .expect("read")
            .next()
            .is_none(),
        "nothing is made inside another preview"
    );
}

#[test]
fn removal_goes_through_the_held_directory_never_the_path() {
    let (_temp, root, path) = made_root();
    let gateway = gateway(&path);
    let dir = PreviewDir::make(&root, &gateway, "p").expect("a preview directory");
    std::fs::create_dir(dir.path().join("sub")).expect("a subdirectory");
    std::fs::write(dir.path().join("sub").join("f"), b"x").expect("a file");
    let outside = path.join("victim");
    std::fs::create_dir(&outside).expect("a directory a link points at");
    std::fs::write(outside.join("keep"), b"x").expect("a file to keep");
    std::os::unix::fs::symlink(&outside, dir.path().join("link")).expect("a link inside");
    assert!(dir.remove(), "positive control: the made directory goes");
    assert!(!dir.path().exists());
    assert!(
        outside.join("keep").exists(),
        "a link is unlinked, never followed"
    );

    // The leaf is swapped: the held directory moves away, another takes its name.
    let dir = PreviewDir::make(&root, &gateway, "q").expect("a preview directory");
    let moved = gateway.join("moved");
    std::fs::rename(dir.path(), &moved).expect("move the made directory away");
    std::fs::create_dir(dir.path()).expect("a stranger at the name");
    std::fs::write(dir.path().join("theirs"), b"x").expect("the stranger's file");
    assert!(
        PreviewHome::fresh(&dir).is_err(),
        "a swapped leaf is not a home"
    );
    assert!(!dir.remove(), "the swapped name is not removed");
    assert!(
        dir.path().join("theirs").exists(),
        "the stranger is untouched"
    );
}
