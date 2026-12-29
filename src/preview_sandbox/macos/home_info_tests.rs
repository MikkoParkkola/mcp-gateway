// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The binding read, anywhere, from written plist text. No listing could be
//! captured with an image attached (attaching is not allowed where this was
//! written); the macOS live row checks the reader against a real attach.

use std::path::{Path, PathBuf};

use super::{Binding, binding};

/// A listing with no image attached.
const NONE_ATTACHED: &str = "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>images</key><array/></dict></plist>\n";

/// One entity of an image entry: a disk and, when given, its mount point.
fn entity(dev: &str, mount: Option<&str>) -> String {
    let mount = mount.map_or(String::new(), |m| {
        format!("<key>mount-point</key><string>{m}</string>")
    });
    format!(
        "<dict><key>dev-entry</key><string>{dev}</string>{mount}<key>potentially-mountable</key><true/></dict>"
    )
}

/// An image entry for `path` with `entities`.
fn image(path: &str, entities: &[String]) -> String {
    format!(
        "<dict><key>image-path</key><string>{path}</string><key>writeable</key><true/>\
         <key>system-entities</key><array>{}</array></dict>",
        entities.concat()
    )
}

/// A whole listing of `images`.
fn listing(images: &[String]) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>framework</key><string>1</string>\
         <key>images</key><array>{}</array></dict></plist>\n",
        images.concat()
    )
}

/// A real image file (the reader resolves paths) and its mount path.
fn ours() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let file = temp.path().join("home.sparseimage");
    std::fs::write(&file, b"image").expect("an image file");
    let file = std::fs::canonicalize(file).expect("resolve");
    let mount = file.with_file_name("home");
    (temp, file, mount)
}

/// Ours (an APFS image: a scheme, a partition, a container and its
/// mounted volume) beside another image.
fn ours_and_another(file: &Path, mount: &Path) -> String {
    listing(&[
        image(
            "/Users/x/other.dmg",
            &[
                entity("/dev/disk4", None),
                entity("/dev/disk4s1", Some("/Volumes/Other")),
            ],
        ),
        image(
            &file.display().to_string(),
            &[
                entity("/dev/disk6", None),
                entity("/dev/disk6s1", None),
                entity("/dev/disk7", None),
                entity("/dev/disk7s1", Some(&mount.display().to_string())),
            ],
        ),
    ])
}

#[test]
fn a_listing_with_nothing_attached_binds_nothing() {
    let (_temp, file, mount) = ours();
    let read = binding(NONE_ATTACHED.as_bytes(), &file);
    assert_eq!(read, Binding::Entries(Vec::new()));
    assert!(read.none(), "a complete read with no entry");
    assert!(!read.ties(Path::new("/dev/disk6")));
    assert!(read.only_at(&mount).is_none());
}

#[test]
fn our_entry_has_its_first_disk_every_whole_disk_and_its_mount() {
    let (_temp, file, mount) = ours();
    let read = binding(ours_and_another(&file, &mount).as_bytes(), &file);
    let one = read
        .only_at(&mount)
        .expect("our one entry, at our mount point");
    assert_eq!(
        one.disk,
        Path::new("/dev/disk6"),
        "the first entity's whole disk"
    );
    assert_eq!(
        one.disks,
        [PathBuf::from("/dev/disk6"), PathBuf::from("/dev/disk7")]
    );
    assert!(read.ties(Path::new("/dev/disk6")) && read.ties(Path::new("/dev/disk7")));
    assert!(!read.ties(Path::new("/dev/disk4")), "another image's disk");
    assert!(
        read.only_at(Path::new("/Volumes/Other")).is_none(),
        "not at our mount"
    );
}

#[test]
fn our_mount_point_must_be_the_entrys_only_mount() {
    let (_temp, file, mount) = ours();
    let path = file.display().to_string();
    let ours_here = mount.display().to_string();
    let twice = listing(&[image(
        &path,
        &[
            entity("/dev/disk6", Some(&ours_here)),
            entity("/dev/disk6s1", Some("/Volumes/x")),
        ],
    )]);
    let read = binding(twice.as_bytes(), &file);
    assert!(
        read.only_at(&mount).is_none(),
        "also mounted elsewhere: {read:?}"
    );
    assert!(read.ours_here_or_unmounted(&mount).is_none());
    // Attached with no mount at all (an attach cut short): ours to detach,
    // though not a mounted home.
    let bare = listing(&[image(
        &path,
        &[entity("/dev/disk6", None), entity("/dev/disk6s1", None)],
    )]);
    let read = binding(bare.as_bytes(), &file);
    assert!(read.only_at(&mount).is_none());
    assert!(read.ours_here_or_unmounted(&mount).is_some(), "{read:?}");
}

/// A failed create removes our file and can leave its disk attached, so the
/// entry is still found by our exact path. An alias of that path can no longer
/// be resolved: then the read is unknown, never "not attached".
#[test]
fn our_entry_is_found_after_our_file_is_gone() {
    let (_temp, file, mount) = ours();
    let text = ours_and_another(&file, &mount);
    std::fs::remove_file(&file).expect("the file goes");
    let read = binding(text.as_bytes(), &file);
    assert!(read.ties(Path::new("/dev/disk6")), "{read:?}");
    assert!(!read.ties(Path::new("/dev/disk4")), "another image's disk");
    assert!(binding(NONE_ATTACHED.as_bytes(), &file).none());
    let folder = file.parent().and_then(Path::file_name).expect("a folder");
    let alias = Path::new("/elsewhere")
        .join(folder)
        .join("home.sparseimage");
    let aliased = listing(&[image(
        &alias.display().to_string(),
        &[entity("/dev/disk6", None)],
    )]);
    assert_eq!(binding(aliased.as_bytes(), &file), Binding::Unknown);
}

#[test]
fn two_entries_for_our_image_are_not_one() {
    let (_temp, file, mount) = ours();
    let path = file.display().to_string();
    let text = listing(&[
        image(
            &path,
            &[
                entity("/dev/disk6", None),
                entity("/dev/disk6s1", Some(&mount.display().to_string())),
            ],
        ),
        image(&path, &[entity("/dev/disk8", None)]),
    ]);
    let read = binding(text.as_bytes(), &file);
    assert!(read.only_at(&mount).is_none(), "two entries: {read:?}");
    assert!(!read.none());
}

#[test]
fn a_path_with_an_ampersand_is_compared_unescaped() {
    let temp = tempfile::tempdir().expect("a temporary base");
    let dir = temp.path().join("a&b");
    std::fs::create_dir(&dir).expect("a folder with an ampersand");
    let file = std::fs::canonicalize(dir)
        .expect("resolve")
        .join("home.sparseimage");
    std::fs::write(&file, b"image").expect("an image file");
    let escaped = file.display().to_string().replace('&', "&amp;");
    let text = listing(&[image(&escaped, &[entity("/dev/disk6", None)])]);
    assert!(binding(text.as_bytes(), &file).ties(Path::new("/dev/disk6")));
}

#[test]
fn an_aliased_root_names_the_same_image() {
    let (temp, file, _mount) = ours();
    // A link to the folder stands in for an alias such as /tmp for /private/tmp.
    let alias = temp.path().join("alias");
    std::os::unix::fs::symlink(file.parent().expect("a parent"), &alias).expect("an alias");
    let text = listing(&[image(
        &alias.join("home.sparseimage").display().to_string(),
        &[entity("/dev/disk6", None)],
    )]);
    assert!(binding(text.as_bytes(), &file).ties(Path::new("/dev/disk6")));
    // An entry whose path resolves nowhere is another image, not ours.
    let gone = listing(&[image(
        "/no/such/folder/home.sparseimage",
        &[entity("/dev/disk6", None)],
    )]);
    assert!(binding(gone.as_bytes(), &file).none());
    // One that resolves nowhere but ends in our folder's name and our file
    // name could be ours: the read is untrusted.
    let folder = file
        .parent()
        .and_then(Path::file_name)
        .expect("a folder name")
        .to_string_lossy()
        .into_owned();
    let lookalike = listing(&[image(
        &format!("/no/such/{folder}/home.sparseimage"),
        &[entity("/dev/disk6", None)],
    )]);
    assert_eq!(binding(lookalike.as_bytes(), &file), Binding::Unknown);
}

/// Kills "one half-attached image anywhere makes every read unknown". The
/// shapes are the ones `hdiutil info` printed on macOS 26.7.3 while other
/// images were being attached or detached: a container not yet given a disk,
/// or no entities at all. Such an entry is skipped when it is clearly another
/// image, and leaves the read unknown when it is ours or names no image.
#[test]
fn a_half_attached_neighbour_does_not_hide_our_entry() {
    let (_temp, file, mount) = ours();
    let path = file.display().to_string();
    let no_disk = "<dict><key>content-hint</key><string>container</string></dict>".to_owned();
    let halves = [
        vec![
            entity("/dev/disk8", None),
            entity("/dev/disk8s1", None),
            no_disk,
        ],
        Vec::new(),
    ];
    for half in halves {
        let neighbour = image("/Users/x/other.dmg", &half);
        let ours = image(
            &path,
            &[
                entity("/dev/disk6", None),
                entity("/dev/disk6s1", Some(&mount.display().to_string())),
            ],
        );
        let read = binding(
            listing(&[neighbour.clone(), ours.clone()]).as_bytes(),
            &file,
        );
        assert!(read.only_at(&mount).is_some(), "ours is read: {read:?}");
        let alone = binding(listing(std::slice::from_ref(&neighbour)).as_bytes(), &file);
        assert!(alone.none(), "and ours is listed nowhere: {alone:?}");
        let own_half = listing(&[image(&path, &half)]);
        assert_eq!(
            binding(own_half.as_bytes(), &file),
            Binding::Unknown,
            "our own half-attached entry"
        );
        for nameless in [
            neighbour.replace("<key>image-path</key>", "<key>path</key>"),
            neighbour.replace("/Users/x/other.dmg", ""),
        ] {
            assert_eq!(
                binding(listing(&[nameless, ours.clone()]).as_bytes(), &file),
                Binding::Unknown,
                "an entry that names no image could be ours"
            );
        }
    }
}

#[test]
fn anything_unexpected_is_unknown_never_empty() {
    let (_temp, file, mount) = ours();
    let good = ours_and_another(&file, &mount);
    let cases: Vec<(&str, String)> = vec![
        ("no output", String::new()),
        ("truncated", good[..good.len() / 2].to_owned()),
        ("not a plist", "hdiutil: info: failed".to_owned()),
        (
            "no images list",
            good.replace("<key>images</key>", "<key>volumes</key>"),
        ),
        (
            "images is not a list",
            NONE_ATTACHED.replace("<array/>", "<string>x</string>"),
        ),
        (
            "an entry with no path",
            good.replace("<key>image-path</key>", "<key>path</key>"),
        ),
        (
            "an entity with no disk",
            good.replace("<key>dev-entry</key>", "<key>dev</key>"),
        ),
        (
            "a disk that is not a disk",
            good.replace("/dev/disk7s1", "/dev/rdisk7s1"),
        ),
        (
            "an unknown entity",
            good.replace("/Users/x/other.dmg", "/Users/&nbsp;.dmg"),
        ),
        (
            "a key with no value",
            NONE_ATTACHED.replace("<array/>", "<array/><key>dangling</key>"),
        ),
        (
            "a key given twice",
            NONE_ATTACHED.replace("<array/>", "<array/><key>images</key><array/>"),
        ),
        (
            "no envelope",
            good.replace("<plist version=\"1.0\">", "")
                .replace("</plist>", ""),
        ),
        ("an unclosed envelope", good.replace("</plist>", "")),
        ("a second envelope", format!("{good}{good}")),
        ("a value after the envelope", format!("{good}<dict/>")),
        (
            "a declaration after the envelope",
            format!("{good}<?xml version=\"1.0\"?>"),
        ),
    ];
    for (what, text) in cases {
        assert_eq!(binding(text.as_bytes(), &file), Binding::Unknown, "{what}");
    }
    let nowhere = file.with_file_name("gone").join("home.sparseimage");
    assert_eq!(
        binding(good.as_bytes(), &nowhere),
        Binding::Unknown,
        "our own folder does not resolve"
    );
    assert!(!Binding::Unknown.none(), "unknown is never 'not attached'");
    assert!(
        !Binding::Unknown.ties(Path::new("/dev/disk6")),
        "nor permission to detach"
    );
}
