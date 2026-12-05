// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The second round of custody rows: which names the file store takes, how a
//! missing root comes into being, and how the root's spelling is read. Kept
//! apart from `store_tests` so neither file passes the size ceiling.

use std::path::Path;

use super::test_vault::private_tempdir;
use super::{Backend, CredentialError, Profile, write_profile, write_secret};
use crate::secret_store::StoreKind;

#[cfg(unix)]
use super::read_secret;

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
        "prn",
        "aux",
        "nul",
        "con",
        "com0",
        "lpt9",
        "PRN",
        "Aux",
        "Com3",
        "lPt5",
        "aux.log",
        "com1.cfg.json",
        "x/y",
        "x\\y",
        "..",
        ".hidden",
        "trail.",
        "trail ",
        "x:y",
        "x y",
        "\u{f1}",
        "x#y",
        "x?y",
        "Profile",
        "Q",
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
    for name in [
        "k",
        "x.y_z-9",
        "mcp-gateway.p.7.0a1b",
        "auxiliary",
        "com12",
        "lpt",
        "nuls.x",
    ] {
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
    assert_eq!(
        mode_of(&victim),
        0o755,
        "S32: the victim's mode is untouched"
    );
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
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Ok(()),
        "S33: write"
    );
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

/// Names the root S34's child writes under; unset, the child does nothing.
#[cfg(unix)]
const S34_ROOT_VAR: &str = "MCP_GATEWAY_S34_ROOT";

/// The line S34's child prints once its write returned Ok.
#[cfg(unix)]
const S34_DONE: &str = "S34 child: one key written";

/// S34: a root the store makes is 0700 even when the process umask strips
/// the owner's write bit, so the store sets the mode itself instead of
/// trusting the umask. The umask is process-wide, so the write runs in a
/// child copy of this test binary and this process keeps its own umask.
#[cfg(unix)]
#[test]
fn unix_new_root_is_0700_under_an_owner_stripping_umask() {
    let base = private_tempdir().unwrap();
    let root = base.path().join("root");
    let child = crate::test_home::test_binary()
        .args([
            "--exact",
            "cli::credential::custody_tests::umask_helper_writes_one_key",
            "--ignored",
            "--nocapture",
        ])
        .env(S34_ROOT_VAR, &root)
        .output()
        .expect("S34: run the child");
    let stdout = String::from_utf8_lossy(&child.stdout);
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(
        child.status.success(),
        "S34: child failed\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains(S34_DONE),
        "S34: the child ran the write\n{stdout}"
    );
    assert_eq!(mode_of(&root), 0o700, "S34: the new root is exactly 0700");
    let back = read_secret(on_disk(&root), "e").map(|k| k.expose_bytes().to_vec());
    assert_eq!(back, Ok(b"k".to_vec()), "S34: reads back");
}

/// S34's child: sets an umask that strips the owner's write bit, then saves
/// one key under the root the parent named. Run only by S34.
#[cfg(unix)]
#[test]
#[ignore = "run by S34 in a child process, with the root it names"]
fn umask_helper_writes_one_key() {
    let Some(root) = std::env::var_os(S34_ROOT_VAR) else {
        return;
    };
    let _previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o277));
    let root = std::path::PathBuf::from(root);
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Ok(()),
        "S34 child: write"
    );
    println!("{S34_DONE}");
}

/// S39: a link in the root's path that another account owns could be
/// repointed by that account, so the root is refused, naming the link, before
/// anything is made or written through it. A real foreign link needs a second
/// account, so the row marks this one as foreign through the owner stand-in;
/// the same link owned by the user is the control (S29 writes through one).
#[cfg(unix)]
#[test]
fn unix_root_through_a_link_another_account_owns_is_refused() {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            super::FOREIGN_FOR_TEST.with(|foreign| *foreign.borrow_mut() = None);
        }
    }
    let base = private_tempdir().unwrap();
    // Resolved, so the stand-in names the path the walk reaches (macOS /var is a link).
    let base = std::fs::canonicalize(base.path())
        .map(|real| (base, real))
        .unwrap();
    let target = base.1.join("target");
    folder(&target, 0o700);
    let link = base.1.join("lnk");
    std::os::unix::fs::symlink("target", &link).unwrap();
    let root = link.join("root");
    let _restore = Restore;
    super::FOREIGN_FOR_TEST.with(|foreign| *foreign.borrow_mut() = Some(link.clone()));
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Err(CredentialError::Ancestry {
            path: link.clone(),
            why: "a link owned by another account",
        }),
        "S39: refused, naming the link"
    );
    let inside = std::fs::read_dir(&target).unwrap().count();
    assert_eq!(inside, 0, "S39: nothing made behind the link");
}

/// Clears the foreign-owner stand-in when a row ends, pass or fail.
#[cfg(unix)]
struct ForeignReset;

#[cfg(unix)]
impl Drop for ForeignReset {
    fn drop(&mut self) {
        super::FOREIGN_FOR_TEST.with(|foreign| *foreign.borrow_mut() = None);
    }
}

/// S40a: a link the user owns whose target runs through a link another
/// account owns is refused, naming the foreign link: every hop of the
/// resolution is judged, not only the components of the path as given.
#[cfg(unix)]
#[test]
fn unix_root_whose_link_target_runs_through_a_foreign_link_is_refused() {
    let base = private_tempdir().unwrap();
    // Resolved, so the stand-in names the path the walk reaches (macOS /var is a link).
    let base = std::fs::canonicalize(base.path())
        .map(|real| (base, real))
        .unwrap();
    let elsewhere = base.1.join("z");
    folder(&elsewhere, 0o700);
    folder(&base.1.join("x"), 0o700);
    let foreign = base.1.join("x").join("y");
    std::os::unix::fs::symlink("../z", &foreign).unwrap();
    std::os::unix::fs::symlink("x/y", base.1.join("a")).unwrap();
    let root = base.1.join("a").join("root");
    let _reset = ForeignReset;
    super::FOREIGN_FOR_TEST.with(|f| *f.borrow_mut() = Some(foreign.clone()));
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Err(CredentialError::Ancestry {
            path: foreign.clone(),
            why: "a link owned by another account",
        }),
        "S40a: refused, naming the foreign hop"
    );
    let inside = std::fs::read_dir(&elsewhere).unwrap().count();
    assert_eq!(inside, 0, "S40a: nothing made behind the foreign hop");
}

/// S40b: a relative link target continues from the link's own folder, never
/// from the working folder.
#[cfg(unix)]
#[test]
fn unix_relative_link_target_is_spliced_onto_the_links_folder() {
    let base = private_tempdir().unwrap();
    folder(&base.path().join("sub"), 0o700);
    folder(&base.path().join("t"), 0o700);
    std::os::unix::fs::symlink("../t", base.path().join("sub").join("l")).unwrap();
    let root = base.path().join("sub").join("l").join("root");
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Ok(()),
        "S40b: write"
    );
    let landed = base
        .path()
        .join("t")
        .join("root")
        .join("credentials")
        .join("e");
    assert_eq!(
        std::fs::read(landed).ok(),
        Some(b"k".to_vec()),
        "S40b: in t"
    );
}

/// S40c: `..` after a link steps back from where the link led, not from the
/// link's spelling.
#[cfg(unix)]
#[test]
fn unix_parent_step_after_a_link_follows_the_resolved_path() {
    let base = private_tempdir().unwrap();
    folder(&base.path().join("deep").join("inner"), 0o700);
    std::os::unix::fs::symlink("deep/inner", base.path().join("l")).unwrap();
    let root = base.path().join("l").join("..").join("r");
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Ok(()),
        "S40c: write"
    );
    let landed = base
        .path()
        .join("deep")
        .join("r")
        .join("credentials")
        .join("e");
    assert_eq!(
        std::fs::read(landed).ok(),
        Some(b"k".to_vec()),
        "S40c: in deep/r"
    );
    assert!(!base.path().join("r").exists(), "S40c: not beside the link");
}

/// S40d: a link loop is refused by the hop limit, by name.
#[cfg(unix)]
#[test]
fn unix_link_loop_in_the_root_path_is_refused_by_the_hop_limit() {
    let base = private_tempdir().unwrap();
    std::os::unix::fs::symlink("l2", base.path().join("l1")).unwrap();
    std::os::unix::fs::symlink("l1", base.path().join("l2")).unwrap();
    let root = base.path().join("l1").join("root");
    assert_eq!(
        write_secret(on_disk(&root), "e", b"k"),
        Err(CredentialError::Refused(
            "too many links in the root's path"
        )),
        "S40d"
    );
}

/// S43: a link the user owns, but in a folder others may write and that is
/// not sticky, could be swapped between its check and its use, so the folder
/// holding it is refused, by name, before the link is read.
#[cfg(unix)]
#[test]
fn unix_link_in_a_folder_others_may_write_is_refused() {
    let base = private_tempdir().unwrap();
    let real = std::fs::canonicalize(base.path()).unwrap();
    folder(&real.join("t"), 0o700);
    let open = real.join("w");
    folder(&open, 0o777);
    std::os::unix::fs::symlink("../t", open.join("l")).unwrap();
    let root = open.join("l").join("root");
    let got = write_secret(on_disk(&root), "e", b"k");
    assert_eq!(
        got,
        Err(CredentialError::Ancestry {
            path: open.clone(),
            why: "writable by others and not sticky",
        }),
        "S43"
    );
    let inside = std::fs::read_dir(real.join("t")).unwrap().count();
    assert_eq!(inside, 0, "S43: nothing made behind the link");
}

/// The folders the last save synced, cleared before and after a row.
#[cfg(unix)]
fn synced_by(save: impl FnOnce()) -> Vec<std::path::PathBuf> {
    super::SYNCED_FOR_TEST.with(|synced| synced.borrow_mut().clear());
    save();
    super::SYNCED_FOR_TEST.with(|synced| std::mem::take(&mut *synced.borrow_mut()))
}

/// S41: a save over folders an earlier, interrupted init made (they exist,
/// their entries maybe never synced) syncs every one of them.
#[cfg(unix)]
#[test]
fn unix_a_save_after_an_interrupted_init_syncs_the_folders_it_made() {
    let base = private_tempdir().unwrap();
    let root = base.path().join("a").join("b").join("root");
    folder(&root, 0o700);
    let real = |p: &Path| std::fs::canonicalize(p).unwrap();
    let synced = synced_by(|| {
        assert_eq!(
            write_secret(on_disk(&root), "e", b"k"),
            Ok(()),
            "S41: write"
        );
    });
    for made in [
        base.path().join("a"),
        base.path().join("a").join("b"),
        root.clone(),
    ] {
        assert!(
            synced.contains(&real(&made)),
            "S41: {made:?} synced, got {synced:?}"
        );
    }
}

/// A folder read as root-owned for one row; on drop the stand-in is cleared
/// and the folder made 0700 again, so the temporary tree can be removed.
#[cfg(unix)]
struct RootOwned(std::path::PathBuf);

#[cfg(unix)]
impl RootOwned {
    fn mark(path: &Path, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let real = std::fs::canonicalize(path).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode)).unwrap();
        super::ROOT_OWNED_FOR_TEST.with(|owned| *owned.borrow_mut() = Some(real.clone()));
        Self(real)
    }
}

#[cfg(unix)]
impl Drop for RootOwned {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        super::ROOT_OWNED_FOR_TEST.with(|owned| *owned.borrow_mut() = None);
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// S42: the first folder the user does not own may refuse to be opened (as
/// `/home` at 0711): the save still succeeds, that folder is not synced, and
/// nothing above it is opened.
#[cfg(unix)]
#[test]
fn unix_a_parent_the_user_may_not_open_ends_the_sync_walk() {
    let base = private_tempdir().unwrap();
    let parent = base.path().join("p");
    let root = parent.join("root");
    folder(&root, 0o700);
    let marked = RootOwned::mark(&parent, 0o311);
    let synced = synced_by(|| {
        assert_eq!(
            write_secret(on_disk(&root), "e", b"k"),
            Ok(()),
            "S42: write"
        );
    });
    assert!(
        synced.iter().all(|f| !marked.0.starts_with(f)),
        "S42: nothing at or above the unopenable parent synced, got {synced:?}"
    );
    assert!(
        synced.contains(&marked.0.join("root")),
        "S42: the root itself synced"
    );
}

/// S44: a root the store made directly in a folder the user does not own (as
/// a root under `/tmp`) has its entry there synced on every save; the walk
/// then stops, and nothing above that folder is opened.
#[cfg(unix)]
#[test]
fn unix_the_first_folder_the_user_does_not_own_is_synced_too() {
    let base = private_tempdir().unwrap();
    let parent = base.path().join("p");
    let root = parent.join("root");
    folder(&root, 0o700);
    let marked = RootOwned::mark(&parent, 0o700);
    let synced = synced_by(|| {
        assert_eq!(
            write_secret(on_disk(&root), "e", b"k"),
            Ok(()),
            "S44: write"
        );
    });
    assert!(
        synced.contains(&marked.0),
        "S44: the parent synced, got {synced:?}"
    );
    let above = marked.0.parent().unwrap();
    assert!(
        synced.iter().all(|f| !above.starts_with(f)),
        "S44: nothing above the parent synced, got {synced:?}"
    );
}

/// S37: the shared reader refuses a file that holds more than the length it
/// reported when checked. A `/proc` file reports length 0 and still reads.
#[cfg(target_os = "linux")]
#[test]
fn linux_a_file_longer_than_its_checked_length_is_refused() {
    let got = crate::private_read::read_bounded(Path::new("/proc/self/environ"), 4096);
    assert_eq!(got, Err(crate::private_read::Refused), "S37");
}

/// S38: the shared reader refuses a file whose read fails. Reading
/// `/proc/self/mem` at offset 0 fails: that address is never mapped.
#[cfg(target_os = "linux")]
#[test]
fn linux_a_file_whose_read_fails_is_refused() {
    let got = crate::private_read::read_bounded(Path::new("/proc/self/mem"), 4096);
    assert_eq!(got, Err(crate::private_read::Refused), "S38");
}

/// S45: an empty key is refused before any store is touched.
#[test]
fn an_empty_key_is_refused() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(on_disk(root.path()), "e", b""),
        Err(CredentialError::Store(
            crate::secret_store::StoreError::Empty
        )),
        "S45"
    );
    let made = std::fs::read_dir(root.path()).unwrap().count();
    assert_eq!(made, 0, "S45: nothing made");
}

/// S46: a profile file naming a store kind the CLI does not know is an error,
/// never read as a profile.
#[test]
fn a_profile_naming_an_unknown_store_is_refused() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_profile(root.path(), "p", &some_profile()),
        Ok(()),
        "S46: control"
    );
    let path = root.path().join("profiles").join("p.json");
    std::fs::write(
        &path,
        br#"{"origin":"https://gw.test","entry":"e","backend":"files"}"#,
    )
    .unwrap();
    assert!(
        matches!(super::read_profile(root.path(), "p"), Ok(Some(_))),
        "S46: the same fixture with a known kind reads"
    );
    std::fs::write(
        &path,
        br#"{"origin":"https://gw.test","entry":"e","backend":"cloud"}"#,
    )
    .unwrap();
    assert_eq!(
        super::read_profile(root.path(), "p"),
        Err(CredentialError::Refused("not a profile")),
        "S46"
    );
}

/// S47: a delete whose remove fails (the entry is a folder) reports the
/// operating system's error, naming the step.
#[cfg(unix)]
#[test]
fn a_delete_whose_remove_fails_reports_the_os_error() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(on_disk(root.path()), "e", b"k"),
        Ok(()),
        "S47: control"
    );
    let entry = root.path().join("credentials").join("e");
    std::fs::remove_file(&entry).unwrap();
    folder(&entry, 0o700);
    let got = super::delete_secret(on_disk(root.path()), "e");
    let Err(CredentialError::Failed(why)) = &got else {
        panic!("S47: {got:?}");
    };
    assert!(why.starts_with("remove the key file"), "S47: {why}");
}

/// S48: a root whose path runs through a plain file reports the operating
/// system's error from the walk, naming the step.
#[cfg(unix)]
#[test]
fn a_root_path_through_a_plain_file_reports_the_os_error() {
    let base = private_tempdir().unwrap();
    let file = base.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let got = write_secret(on_disk(&file.join("root")), "e", b"k");
    let Err(CredentialError::Failed(why)) = &got else {
        panic!("S48: {got:?}");
    };
    assert!(
        why.starts_with("inspect a folder in the store root's path"),
        "S48: {why}"
    );
}
