// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The preview home root and the under-root invariant: the root is made
//! owner-only and refused when it is not a private real directory; a home is
//! accepted only strictly below the root, after canonicalization; a preview
//! directory is made only directly in a gateway directory in the root; the
//! mount point is made with no permission; teardown removes one regular file
//! and two empty directories, each step repeatable, and never a tree.
//! Runs on every unix system.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::{ImageDisk, PreviewDir, PreviewHome, Root, Unheld, under_root};
use crate::preview_sandbox::macos::home_info::{Attached, Binding};

/// Evidence for a directory no attach was ever tried in.
fn unheld(dir: &PreviewDir) -> Unheld {
    Unheld::never_attached(dir).expect("no attach was tried")
}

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
fn a_root_another_user_made_first_is_refused() {
    // In a shared temporary folder such as /tmp, another user can make the
    // root's name first; a test cannot make a folder another user owns, so
    // the rule is checked on its own.
    let me = 501;
    assert!(super::is_private(true, me, 0o40700, me), "positive control");
    assert!(!super::is_private(true, 0, 0o40700, me), "owned by root");
    assert!(
        !super::is_private(true, 502, 0o40700, me),
        "owned by another user"
    );
    assert!(
        !super::is_private(false, me, 0o120_700, me),
        "a link is not a directory"
    );
    assert!(!super::is_private(true, me, 0o40777, me), "open to others");
    assert!(!super::is_private(true, me, 0o41700, me), "a special bit");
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
    let mount = dir.make_mount_point().expect("an unmounted mount point");
    assert!(
        PreviewHome::from_snapshot(&dir, &dir.mount()).is_err(),
        "a directory with nothing mounted on it is refused"
    );
    reopen(&mount);
}

impl ImageDisk {
    /// A disk whose node is a file a row can make and remove.
    pub(crate) fn for_row(node: PathBuf) -> Self {
        Self(node)
    }
}

/// Give a bare mode-0000 mount point its owner's access back, so the
/// temporary tree can be removed after the row.
fn reopen(mount: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(mount, std::fs::Permissions::from_mode(0o700)).expect("chmod");
}

#[test]
fn evidence_needs_its_fact_and_its_own_directory() {
    let (_temp, root, path) = made_root();
    let gateway = gateway(&path);
    let dir = PreviewDir::make(&root, &gateway, "p").expect("a preview directory");
    let other = PreviewDir::make(&root, &gateway, "q").expect("another preview directory");
    assert!(Unheld::never_attached(&dir).is_some(), "positive control");
    dir.attaching();
    assert!(
        Unheld::never_attached(&dir).is_none(),
        "once an attach is tried, there is no never-attached evidence"
    );
    // A disk can only be named as our attach printed it.
    let missing = ImageDisk::from_attach_output(b"/dev/disk987654\tGUID\n").expect("a disk");
    let nowhere = Binding::Entries(Vec::new());
    #[cfg(target_os = "macos")]
    {
        let present = ImageDisk::from_attach_output(b"/dev/disk0\tGUID\n").expect("a disk");
        assert!(
            Unheld::device_gone(&dir, &present, &nowhere).is_none(),
            "an existing node is not gone"
        );
    }
    // A missing node alone is not enough: the binding must list the image
    // nowhere, and a read that could not be trusted lists nothing.
    assert!(Unheld::device_gone(&dir, &missing, &Binding::Unknown).is_none());
    let listed = Binding::Entries(vec![Attached {
        disk: PathBuf::from("/dev/disk987654"),
        disks: vec![PathBuf::from("/dev/disk987654")],
        mounts: Vec::new(),
    }]);
    assert!(Unheld::device_gone(&dir, &missing, &listed).is_none());
    let gone =
        Unheld::device_gone(&dir, &missing, &nowhere).expect("a missing node, listed nowhere");
    // Evidence gathered for one preview is refused by another's teardown.
    assert_eq!(other.teardown(&gone), Err(super::Left::Image));
    assert!(other.path().is_dir(), "the other preview is untouched");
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
    // The leaf is swapped: the held directory moves away, a stranger takes its name.
    let dir = PreviewDir::make(&root, &gateway, "q").expect("a preview directory");
    std::fs::rename(dir.path(), gateway.join("moved")).expect("move the made directory away");
    std::fs::create_dir(dir.path()).expect("a stranger at the name");
    assert!(
        dir.teardown(&unheld(&dir)).is_err(),
        "the swapped name is not removed"
    );
    assert!(dir.path().is_dir(), "the stranger is untouched");

    // Moved away with nothing at the name: not gone, so not done.
    let dir = PreviewDir::make(&root, &gateway, "r").expect("a preview directory");
    std::fs::rename(dir.path(), gateway.join("moved-r")).expect("move it away");
    assert_eq!(
        dir.teardown(&unheld(&dir)),
        Err(super::Left::Directory),
        "a renamed directory still exists"
    );

    // Removed by someone else (it was empty). Linux shows a held directory
    // with no link left, so teardown counts it as done; APFS keeps a link
    // count on it, so on macOS it cannot be told from a renamed one and is
    // reported instead, which removes nothing either way.
    let dir = PreviewDir::make(&root, &gateway, "s").expect("a preview directory");
    std::fs::remove_dir(dir.path()).expect("removed from outside");
    let expected = if cfg!(target_os = "macos") {
        Err(super::Left::Directory)
    } else {
        Ok(())
    };
    assert_eq!(dir.teardown(&unheld(&dir)), expected, "a removed directory");
}

#[test]
fn a_bare_mount_point_is_a_directory_of_ours_with_no_mode_bit() {
    use rustix::fs::{FileType, Mode};
    let uid = 501;
    assert!(super::bare_mount_point(
        FileType::Directory,
        Mode::empty(),
        uid,
        uid
    ));
    for bits in [0o700, 0o001, 0o1000, 0o4000] {
        assert!(
            !super::bare_mount_point(FileType::Directory, Mode::from_raw_mode(bits), uid, uid),
            "{bits:o}"
        );
    }
    assert!(!super::bare_mount_point(
        FileType::RegularFile,
        Mode::empty(),
        uid,
        uid
    ));
    assert!(!super::bare_mount_point(
        FileType::Symlink,
        Mode::empty(),
        uid,
        uid
    ));
    assert!(
        !super::bare_mount_point(FileType::Directory, Mode::empty(), 0, uid),
        "not ours"
    );
}

#[test]
fn a_disk_or_its_slice_names_the_whole_disk() {
    use crate::preview_sandbox::macos::home_info::whole_disk;
    for (name, whole) in [
        ("/dev/disk5s1", "/dev/disk5"),
        ("/dev/disk12s3", "/dev/disk12"),
        ("/dev/disk5", "/dev/disk5"),
    ] {
        assert_eq!(whole_disk(name), Some(PathBuf::from(whole)), "{name}");
    }
    for other in [
        "/dev/disk5s",
        "/dev/disks1",
        "/dev/rdisk5s1",
        "devfs",
        "/dev/disk5s1x",
        "",
    ] {
        assert_eq!(whole_disk(other), None, "{other:?}");
    }
}

#[test]
fn a_fifo_at_the_image_name_is_refused_without_blocking() {
    let (_temp, root, path) = made_root();
    let dir = PreviewDir::make(&root, &gateway(&path), "p").expect("a preview directory");
    let made = std::process::Command::new("mkfifo")
        .arg(dir.image_path())
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "a fifo at the image name");
    // Opening a fifo for reading would wait for a writer: this returns.
    assert!(dir.restrict_image().is_err(), "a fifo is not an image");
}

/// A preview directory as an image leaves it after a detach: the image
/// file and the empty mount point.
fn after_detach(root: &Root, gateway: &Path, name: &str) -> PreviewDir {
    let dir = PreviewDir::make(root, gateway, name).expect("a preview directory");
    dir.make_mount_point().expect("the mount point");
    std::fs::write(dir.image_path(), b"image").expect("an image file");
    dir
}

#[test]
fn the_mount_point_is_made_with_no_permission_and_refuses_writes() {
    let (_temp, root, path) = made_root();
    let dir = PreviewDir::make(&root, &gateway(&path), "p").expect("a preview directory");
    let mount = dir.make_mount_point().expect("the mount point");
    assert_eq!(mount, dir.path().join("home"));
    assert_eq!(mode(&mount), 0, "mode 0000 before any attach");
    assert!(
        std::fs::write(mount.join("x"), b"x").is_err(),
        "nothing can be written into the bare mount point"
    );
    reopen(&mount);
}

#[test]
fn teardown_removes_one_regular_file_and_two_empty_directories() {
    let (_temp, root, path) = made_root();
    let gateway = gateway(&path);
    let dir = after_detach(&root, &gateway, "p");
    assert_eq!(dir.teardown(&unheld(&dir)), Ok(()), "positive control");
    assert!(!dir.path().exists(), "the preview directory is gone");
    assert_eq!(
        dir.teardown(&unheld(&dir)),
        Ok(()),
        "a second teardown: all already gone"
    );

    // Each step alone already done: the image gone, then the mount point too.
    let dir = after_detach(&root, &gateway, "q");
    std::fs::remove_file(dir.image_path()).expect("image gone first");
    assert_eq!(
        dir.teardown(&unheld(&dir)),
        Ok(()),
        "a missing image counts as done"
    );
    let dir = after_detach(&root, &gateway, "r");
    std::fs::remove_dir(dir.mount_path()).expect("mount point gone first");
    assert_eq!(
        dir.teardown(&unheld(&dir)),
        Ok(()),
        "a missing mount point counts as done"
    );
}

#[test]
fn teardown_never_removes_a_tree() {
    let (_temp, root, path) = made_root();
    let gateway = gateway(&path);
    // Something was written into the mount point: rmdir refuses, and the
    // image stays so the volume can still be found and detached.
    let dir = after_detach(&root, &gateway, "p");
    let mount = dir.mount_path();
    std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::write(mount.join("left"), b"x").expect("a leftover");
    assert!(dir.teardown(&unheld(&dir)).is_err());
    assert!(mount.join("left").exists(), "the leftover stays");
    assert!(dir.image_path().exists(), "the image stays");

    // The image name is not a regular file: a link is never followed or
    // unlinked, a directory is never entered.
    let target = path.join("victim");
    std::fs::write(&target, b"keep").expect("a link target");
    let dir = PreviewDir::make(&root, &gateway, "q").expect("a preview directory");
    std::os::unix::fs::symlink(&target, dir.image_path()).expect("a link");
    assert!(dir.teardown(&unheld(&dir)).is_err());
    assert!(target.exists(), "the link's target is untouched");
    let dir = PreviewDir::make(&root, &gateway, "r").expect("a preview directory");
    std::fs::create_dir(dir.image_path()).expect("a directory at the image name");
    std::fs::write(dir.image_path().join("f"), b"x").expect("a file in it");
    assert!(dir.teardown(&unheld(&dir)).is_err());
    assert!(dir.image_path().join("f").exists(), "never entered");

    // An unexpected entry beside the image: the last rmdir refuses.
    let dir = after_detach(&root, &gateway, "s");
    std::fs::write(dir.path().join("extra"), b"x").expect("an unexpected entry");
    assert!(dir.teardown(&unheld(&dir)).is_err());
    assert!(dir.path().join("extra").exists());
}
