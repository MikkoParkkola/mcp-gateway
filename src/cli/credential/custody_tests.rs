// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The second round of custody rows: which names the file store takes, how a
//! missing root comes into being, and how the root's spelling is read. Kept
//! apart from `store_tests` so neither file passes the size ceiling.

use std::path::Path;

use super::test_vault::private_tempdir;
use super::{Backend, CredentialError, Profile, read_secret, write_profile, write_secret};
use crate::secret_store::StoreKind;

/// The refusal for a name with a byte outside the allowlist (the user reads it).
const NAME_RULE: &str = "a name may hold only lowercase letters, digits, '.', '_' and '-'";

fn on_disk(root: &Path) -> Backend<'_> {
    Backend::Files { root }
}

fn some_profile() -> Profile {
    Profile {
        origin: "https://gw.test:39400".to_owned(),
        entry: "e".to_owned(),
        backend: StoreKind::Files,
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::symlink_metadata(path).expect("stat");
    meta.permissions().mode() & 0o777
}

/// A folder at exactly `mode`; folders made above it on the way are 0700.
#[cfg(unix)]
fn folder(path: &Path, mode: u32) {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path).expect("mkdir");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// S31: names are refused for keys and profiles alike, on every platform, and
/// a refused name creates nothing. Upper case is refused too: on a
/// case-insensitive disk `Work` and `work` would be one file (B1 F4).
#[test]
fn file_store_names_outside_the_allowlist_are_refused() {
    // Classes, in order: device stems in lower case (each of the four plain
    // stems and both numbered families, 0 and 9 included); device stems in
    // other cases; a device stem with an extension; a separator of each kind;
    // the parent name; a leading and a trailing dot; a trailing space; other
    // bytes outside the allowlist (colon, inner space, non-ASCII, shell
    // characters); upper case alone; the empty name.
    let bad = [
        "prn", "aux", "nul", "con", "com0", "lpt9", //
        "PRN", "Aux", "Com3", "lPt5", //
        "aux.log", "com1.cfg.json", //
        "x/y", "x\\y", //
        "..", //
        ".hidden", "trail.", //
        "trail ", //
        "x:y", "x y", "\u{f1}", "x#y", "x?y", //
        "Profile", "Q", //
        "",
    ];
    for name in bad {
        let root = private_tempdir().unwrap();
        let as_key = write_secret(on_disk(root.path()), name, b"k");
        assert!(
            matches!(as_key, Err(CredentialError::Refused(_))),
            "S31: key {name:?}: {as_key:?}"
        );
        let as_profile = write_profile(root.path(), name, &some_profile());
        assert!(
            matches!(as_profile, Err(CredentialError::Refused(_))),
            "S31: profile {name:?}: {as_profile:?}"
        );
        let made = std::fs::read_dir(root.path()).unwrap().count();
        assert_eq!(made, 0, "S31: {name:?} left {made} entries behind");
    }
    // Safe names, including ones that only start like a device stem.
    for name in ["k", "x.y_z-9", "mcp-gateway.p.7.0a1b", "auxiliary", "com12", "lpt", "nuls.x"] {
        let root = private_tempdir().unwrap();
        let got = write_secret(on_disk(root.path()), name, b"k");
        assert_eq!(got, Ok(()), "S31: {name:?} is an ordinary name");
    }
}

/// S35 (B1 F4): a mixed-case name is refused with the plain rule, word for
/// word, so the user learns what a name may hold.
#[test]
fn a_mixed_case_name_is_refused_with_the_plain_rule() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_profile(root.path(), "Work", &some_profile()),
        Err(CredentialError::Refused(NAME_RULE)),
        "S35: profile"
    );
    assert_eq!(
        write_secret(on_disk(root.path()), "Key-1", b"k"),
        Err(CredentialError::Refused(NAME_RULE)),
        "S35: key"
    );
}

/// S32: a link planted at the missing root's path, between the check that
/// found nothing there and the create, is refused; the folder the link names
/// keeps its mode and gets nothing written into it.
#[cfg(unix)]
#[test]
fn unix_root_planted_as_a_link_before_create_is_refused_untouched() {
    struct Unplant;
    impl Drop for Unplant {
        fn drop(&mut self) {
            super::BEFORE_ROOT_CREATE_FOR_TEST.set(None);
        }
    }
    let base = private_tempdir().unwrap();
    let victim = base.path().join("victim");
    folder(&victim, 0o755);
    let root = base.path().join("root");
    let _unplant = Unplant;
    let (link, aim) = (root.clone(), victim.clone());
    super::BEFORE_ROOT_CREATE_FOR_TEST.set(Some(Box::new(move || {
        std::os::unix::fs::symlink(&aim, &link).unwrap();
    })));
    let got = write_secret(on_disk(&root), "e", b"k");
    assert!(got.is_err(), "S32: refused, got {got:?}");
    assert_eq!(mode_of(&victim), 0o755, "S32: the victim's mode is untouched");
    let inside = std::fs::read_dir(&victim).unwrap().count();
    assert_eq!(inside, 0, "S32: nothing written into the victim");
}

/// S33: a missing root under missing parents is made, and every folder the
/// store made on the way is 0700.
#[cfg(unix)]
#[test]
fn unix_missing_root_and_its_parents_are_made_owner_only() {
    let base = private_tempdir().unwrap();
    let (a, b) = (base.path().join("a"), base.path().join("a").join("b"));
    let root = b.join("root");
    assert_eq!(write_secret(on_disk(&root), "e", b"k"), Ok(()), "S33: write");
    for (made, what) in [(&a, "a"), (&b, "a/b"), (&root, "root")] {
        assert_eq!(mode_of(made), 0o700, "S33: {what} is 0700");
    }
    let back = read_secret(on_disk(&root), "e").map(|k| k.expose_bytes().to_vec());
    assert_eq!(back, Ok(b"k".to_vec()), "S33: reads back");
}

/// S36 (B1 F2): a root spelled with a trailing `/` or `/.` through a link is
/// judged as the link it names, so it is refused like the bare spelling, and
/// the link's target is left as it was.
#[cfg(unix)]
#[test]
fn unix_root_spelled_with_a_trailing_separator_is_still_judged_as_a_link() {
    let base = private_tempdir().unwrap();
    let target = base.path().join("target");
    folder(&target, 0o700);
    std::os::unix::fs::symlink(&target, base.path().join("lnk")).unwrap();
    for spelling in ["lnk", "lnk/", "lnk/."] {
        let root = base.path().join(spelling);
        let got = write_secret(on_disk(&root), "e", b"k");
        assert_eq!(
            got,
            Err(CredentialError::Refused("not a plain directory")),
            "S36: {spelling:?}, the bare spelling being the control"
        );
    }
    let inside = std::fs::read_dir(&target).unwrap().count();
    assert_eq!(inside, 0, "S36: nothing written through the link");
}
