// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The reader's bounds, with shrunk bounds so no row builds 10 000 files.

use std::path::Path;

use tempfile::TempDir;

use super::{Bound, Bounds, walk};

fn write(dir: &Path, rel: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "name: x\n").unwrap();
}

fn tight() -> Bounds {
    Bounds {
        depth: 2,
        files: 3,
        file_bytes: 64,
        entries: 100,
        dirs: 10,
        hops: 4,
        hops_per_path: 2,
        staging_bytes: 1024,
    }
}

/// The seam changes nothing by itself: a fault naming no directory in the root
/// walks as the plain walk does.
#[cfg(unix)]
#[test]
fn a_fault_naming_nothing_walks_as_the_plain_walk() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "sub/x.yaml");
    write(dir.path(), "top.yaml");
    let fault = super::sys::Fault::OpenDir("absent".into());

    let faulted = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();
    let plain = walk(dir.path(), &tight()).unwrap();

    assert_eq!(faulted.files.len(), plain.files.len());
    assert_eq!(faulted.coverage.unlisted, plain.coverage.unlisted);
}

/// MIK-11350.READ.3 (T35): the depth bound stops a branch and the rest loads.
#[test]
fn the_depth_bound_stops_a_branch() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "a/b/c/deep.yaml");
    write(dir.path(), "top.yaml");

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.files.len(), 1, "only top.yaml");
    assert_eq!(walked.coverage.bounds, [Bound::Depth]);
    assert!(walked.coverage.not_examined_at_least >= 1);
}

/// A directory past the depth bound is never opened: one there that cannot
/// be opened is a bound hit (a partial walk), never an unlisted directory
/// that fails the root.
#[cfg(unix)]
#[test]
fn a_locked_directory_past_the_depth_bound_is_a_bound_not_a_failure() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        // Root opens a mode-000 directory; the row needs a refused open.
        return;
    }
    let dir = TempDir::new().unwrap();
    write(dir.path(), "top.yaml");
    let locked = dir.path().join("a/b/c");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let walked = walk(dir.path(), &tight());
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();

    let walked = walked.unwrap();
    assert_eq!(walked.coverage.unlisted, 0, "past the bound, never opened");
    assert_eq!(walked.coverage.bounds, [Bound::Depth]);
    assert_eq!(walked.files.len(), 1);
}

/// MIK-11350.READ.3 (T35, T45): the file bound stops the walk, and coverage
/// is a lower bound.
#[test]
fn the_file_bound_stops_the_walk_with_a_lower_bound() {
    let dir = TempDir::new().unwrap();
    for n in 0..5 {
        write(dir.path(), &format!("f{n}.yaml"));
    }

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.files.len(), 3);
    assert!(!walked.coverage.complete());
    assert_eq!(walked.coverage.bounds, [Bound::Files]);
    assert!(walked.coverage.not_examined_at_least >= 1);
}

/// MIK-11350.READ.3 (T45): directory entries are charged, files or not.
#[test]
fn every_listed_entry_is_charged() {
    let dir = TempDir::new().unwrap();
    for n in 0..5 {
        std::fs::write(dir.path().join(format!("n{n}.txt")), "").unwrap();
    }
    let bounds = Bounds {
        entries: 3,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    assert_eq!(walked.coverage.bounds, [Bound::Entries]);
    assert_eq!(
        walked.coverage.not_examined_at_least, 1,
        "a lower bound: the entry over the budget; the rest were never listed"
    );
}

/// MIK-11350.READ.3 (T45): directories opened are charged.
#[test]
fn directories_opened_are_charged() {
    let dir = TempDir::new().unwrap();
    for n in 0..4 {
        write(dir.path(), &format!("d{n}/x.yaml"));
    }
    let bounds = Bounds {
        dirs: 2,
        files: 100,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    assert_eq!(walked.files.len(), 2);
    assert_eq!(walked.coverage.bounds, [Bound::Dirs]);
}

/// MIK-11350.READ.5 (T44): content kept at once is capped.
#[test]
fn staging_memory_is_capped() {
    let dir = TempDir::new().unwrap();
    for n in 0..3 {
        std::fs::write(dir.path().join(format!("f{n}.yaml")), "x".repeat(60)).unwrap();
    }
    let bounds = Bounds {
        staging_bytes: 100,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    let kept: usize = walked.files.iter().map(|f| f.bytes.len()).sum();
    assert!(kept <= 100, "kept {kept}");
    assert_eq!(walked.coverage.bounds, [Bound::Staging]);
}

/// MIK-11350.READ.3: a file over the size bound is unread, as a finding.
#[test]
fn a_file_over_the_size_bound_is_too_large() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("big.yaml"), "x".repeat(65)).unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert!(walked.files.is_empty());
    assert_eq!(walked.unread[0].why, super::Why::TooLarge);
    assert!(!walked.unread[0].why.unjudged());
}

/// MIK-11350.READ.6 (T51): two in-root paths to one subtree are both walked
/// and both charged; a real cycle stops.
#[cfg(unix)]
#[test]
fn aliases_are_charged_and_a_cycle_stops() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "real/x.yaml");
    std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("alias")).unwrap();
    std::os::unix::fs::symlink("..", dir.path().join("real/up")).unwrap();
    let bounds = Bounds {
        depth: 16,
        files: 100,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    assert_eq!(walked.files.len(), 2, "alias/x.yaml and real/x.yaml");
    assert!(walked.coverage.bounds.contains(&Bound::Cycle));
}

/// MIK-11350.READ.6 (T52): a chain of links longer than the per-path hop
/// limit is not followed.
#[cfg(unix)]
#[test]
fn a_link_chain_past_the_hop_limit_is_not_followed() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".store/x.yaml");
    std::os::unix::fs::symlink(".store/x.yaml", dir.path().join("l1")).unwrap();
    std::os::unix::fs::symlink("l1", dir.path().join("l2")).unwrap();
    std::os::unix::fs::symlink("l2", dir.path().join("chain.yaml")).unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert!(walked.files.is_empty());
    // Not examined at the hop bound: not a confinement finding.
    assert_eq!(walked.unread[0].why, super::Why::Bounded(Bound::Hops));
    assert!(walked.unread[0].why.unjudged());
    assert!(walked.coverage.bounds.contains(&Bound::Hops));
}

/// `..` after a link applies to the directory the link reached, as the kernel
/// resolves it, not to the text before it.
#[cfg(unix)]
#[test]
fn dot_dot_after_a_link_applies_to_where_the_link_went() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("deep/inner")).unwrap();
    std::fs::write(dir.path().join("deep/x.yaml"), "name: deep\n").unwrap();
    std::fs::write(dir.path().join("x.yaml"), "name: top\n").unwrap();
    std::os::unix::fs::symlink("deep/inner", dir.path().join("sub")).unwrap();
    std::os::unix::fs::symlink("sub/../x.yaml", dir.path().join("l.yaml")).unwrap();

    let bytes = super::read_in(dir.path(), Path::new("l.yaml"), &tight()).unwrap();

    assert_eq!(bytes, b"name: deep\n", "what the kernel itself would open");
    let kernel = std::fs::read(dir.path().join("l.yaml")).unwrap();
    assert_eq!(bytes, kernel);
}

/// A recorded file re-read is confined to its root: a link that now leads
/// out of the root is not followed.
#[cfg(unix)]
#[test]
fn a_confined_reread_does_not_follow_a_link_out() {
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("secret.yaml"), "name: secret\n").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.yaml"),
        dir.path().join("x.yaml"),
    )
    .unwrap();

    let read = super::read_in(dir.path(), Path::new("x.yaml"), &tight());

    assert_eq!(read, Err(super::Why::OutsideRoot));
}

/// The root a recorded path came from, and the path below it.
#[test]
fn a_recorded_path_splits_at_its_configured_root() {
    let roots = vec!["/caps".to_string(), "/caps-other/".to_string()];
    assert_eq!(
        super::split_root(&roots, "/caps/a/x.yaml"),
        Some(("/caps", "a/x.yaml"))
    );
    assert_eq!(
        super::split_root(&roots, "/caps-other/x.yaml"),
        Some(("/caps-other/", "x.yaml"))
    );
    assert_eq!(super::split_root(&roots, "/elsewhere/x.yaml"), None);
    // Nested roots: the innermost wins, whatever the configured order, so the
    // re-read is never looser than the walk that found the file.
    let nested = vec!["/caps".to_string(), "/caps/team".to_string()];
    assert_eq!(
        super::split_root(&nested, "/caps/team/x.yaml"),
        Some(("/caps/team", "x.yaml"))
    );
    assert_eq!(
        super::split_root(&nested, "/caps/other/x.yaml"),
        Some(("/caps", "other/x.yaml"))
    );
}

/// MIK-11350.READ.1 (T24, Windows): a junction inside a root is refused, even
/// one pointing back inside it: Windows follows no reparse point.
#[cfg(windows)]
#[test]
fn a_junction_inside_a_root_is_refused() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "real/x.yaml");
    let made = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(dir.path().join("alias"))
        .arg(dir.path().join("real"))
        .status()
        .unwrap();
    assert!(made.success(), "mklink /J");
    let bounds = Bounds {
        depth: 16,
        files: 100,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    assert_eq!(
        walked.files.len(),
        1,
        "only real/x.yaml, never alias/x.yaml"
    );
}

/// MIK-11350.READ.1 (T24): a relative link climbing out of the root is not
/// read.
#[cfg(unix)]
#[test]
fn a_relative_link_climbing_out_is_not_read() {
    let parent = TempDir::new().unwrap();
    write(parent.path(), "secret.yaml");
    std::fs::create_dir(parent.path().join("root")).unwrap();
    std::os::unix::fs::symlink("../secret.yaml", parent.path().join("root/x.yaml")).unwrap();

    let walked = walk(&parent.path().join("root"), &tight()).unwrap();

    assert!(walked.files.is_empty());
    assert_eq!(walked.unread[0].why, super::Why::OutsideRoot);
}

/// The first unlisted directory is kept, a later one does not replace it, and
/// a name that is not valid UTF-8 is written escaped, never lossily.
#[cfg(unix)]
#[test]
fn the_first_unlisted_directory_is_kept_and_a_non_utf8_name_is_escaped() {
    use std::os::unix::ffi::OsStrExt as _;
    let mut coverage = super::Coverage::default();
    let odd = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"d\xFF"));
    let denied = super::Why::Failed(std::io::ErrorKind::PermissionDenied);

    coverage.unlist(odd, "open", denied);
    coverage.unlist("second".into(), "list", denied);

    assert_eq!(coverage.unlisted, 2);
    assert_eq!(
        coverage.first_unlisted_detail().as_deref(),
        Some(r#"first in walk order: "d\xff": open: Failed(PermissionDenied)"#)
    );
}

/// The same on Windows: an unpaired surrogate is written escaped.
#[cfg(windows)]
#[test]
fn a_name_with_an_unpaired_surrogate_is_escaped_in_the_detail() {
    let mut coverage = super::Coverage::default();

    coverage.unlist(
        std::path::PathBuf::from(unpaired("d")),
        "name",
        super::Why::Failed(std::io::ErrorKind::InvalidData),
    );

    assert_eq!(
        coverage.first_unlisted_detail().as_deref(),
        Some(r#"first in walk order: "d\xed\xa0\x80": name: Failed(InvalidData)"#)
    );
}

/// A directory whose metadata lookup fails is a known directory (the listing
/// gave its type) that was not read: it is unlisted, not skipped silently.
#[cfg(unix)]
#[test]
fn a_directory_whose_metadata_lookup_fails_is_unlisted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "sub/x.yaml");
    let fault = super::sys::Fault::Stat(vec!["sub".into()]);

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 1);
    assert!(!walked.coverage.complete());
}

/// Preservation: a failed lookup for an entry that is not a directory says
/// nothing about one, so it is not unlisted.
#[cfg(unix)]
#[test]
fn a_file_whose_metadata_lookup_fails_is_not_unlisted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "top.yaml");
    std::fs::write(dir.path().join("note.txt"), "x").unwrap();
    let fault = super::sys::Fault::Stat(vec!["note.txt".into()]);

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert!(walked.coverage.complete());
}

/// A directory the walk would never have entered is not unlisted: a link alias
/// whose target directory cannot be opened, met past the depth limit, is a
/// bound hit like any directory there.
#[cfg(unix)]
#[test]
fn a_link_alias_past_the_depth_limit_is_a_bound_not_a_failure() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".store/x.yaml");
    std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
    std::os::unix::fs::symlink("../../.store", dir.path().join("a/b/alias")).unwrap();
    let fault = super::sys::Fault::OpenDir(".store".into());

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 0, "past the bound, never entered");
    assert_eq!(walked.coverage.bounds, [Bound::Depth]);
}

/// A directory the walk would never have entered is not unlisted, whatever
/// bound keeps it out: with the directory-open budget spent, a directory whose
/// metadata lookup fails is a bound hit, and the rest of the root still loads.
#[cfg(unix)]
#[test]
fn a_metadata_failed_directory_past_the_directory_budget_is_a_bound() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "a/x.yaml");
    std::fs::create_dir(dir.path().join("b")).unwrap();
    let bounds = Bounds {
        dirs: 1,
        files: 100,
        ..tight()
    };
    let fault = super::sys::Fault::Stat(vec!["b".into()]);

    let walked = super::walk_with_fault(dir.path(), &bounds, fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 0, "never to be entered");
    assert_eq!(walked.coverage.bounds, [Bound::Dirs]);
    assert_eq!(walked.files.len(), 1, "a/x.yaml still loads");
}

/// A directory the walk would enter takes its slot even when its metadata
/// lookup fails, so with one slot the first failing directory is unlisted and
/// the second is a bound hit, exactly as for two readable directories.
#[cfg(unix)]
#[test]
fn two_metadata_failed_directories_share_one_slot() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("a")).unwrap();
    std::fs::create_dir(dir.path().join("b")).unwrap();
    let bounds = Bounds {
        dirs: 1,
        files: 100,
        ..tight()
    };
    let fault = super::sys::Fault::Stat(vec!["a".into(), "b".into()]);

    let walked = super::walk_with_fault(dir.path(), &bounds, fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 1, "only the first took a slot");
    assert_eq!(walked.coverage.bounds, [Bound::Dirs]);
}

/// A normal directory and a faulted one at the same position give the same
/// bounds: the walk's own bound decision does not depend on how the entry
/// fails.
#[cfg(unix)]
#[test]
fn a_faulted_directory_and_a_normal_one_meet_the_same_bounds() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "a/x.yaml");
    std::fs::create_dir(dir.path().join("b")).unwrap();
    let bounds = Bounds {
        dirs: 1,
        files: 100,
        ..tight()
    };
    let fault = super::sys::Fault::Stat(vec!["b".into()]);

    let normal = walk(dir.path(), &bounds).unwrap();
    let faulted = super::walk_with_fault(dir.path(), &bounds, fault).unwrap();

    assert_eq!(normal.coverage.bounds, [Bound::Dirs]);
    assert_eq!(faulted.coverage.bounds, normal.coverage.bounds);
    assert_eq!(faulted.coverage.unlisted, 0);
    assert_eq!(faulted.unread.len(), normal.unread.len());
}

/// A link alias the walk would never have entered (past the depth limit) does
/// not take a directory-open slot: the in-depth subtree read after it still
/// loads. The alias resolves from the root, so its path components cost slots;
/// its terminal directory does not.
#[cfg(unix)]
#[test]
fn a_depth_excluded_alias_does_not_take_a_directory_slot() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".store/y.yaml");
    write(dir.path(), "z/x.yaml");
    std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
    std::os::unix::fs::symlink("../../.store", dir.path().join("a/b/alias")).unwrap();
    let bounds = Bounds {
        dirs: 5,
        files: 100,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    assert_eq!(walked.coverage.bounds, [Bound::Depth]);
    assert!(
        walked
            .files
            .iter()
            .any(|file| file.path.ends_with("z/x.yaml")),
        "the later in-depth subtree loads"
    );
}

/// The first failure names its operation as well as its error kind.
#[cfg(unix)]
#[test]
fn an_identity_failure_names_the_operation() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "sub/x.yaml");
    let fault = super::sys::Fault::Identity("sub".into());

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    let detail = walked.coverage.first_unlisted_detail().unwrap();
    assert!(detail.contains("identity check"), "{detail}");
}

/// A link alias to an in-root directory that cannot be opened leaves what is
/// below it unknown: it is unlisted, and the root is not complete. Branch:
/// the terminal directory of a resolved link, failing at the open.
#[cfg(unix)]
#[test]
fn a_link_alias_to_a_directory_that_cannot_be_opened_is_unlisted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".store/x.yaml");
    std::os::unix::fs::symlink(".store", dir.path().join("alias")).unwrap();
    let fault = super::sys::Fault::OpenDir(".store".into());

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 1);
    assert!(!walked.coverage.complete());
}

/// A directory handle whose identity check fails cannot be told from a cycle
/// or checked for one, and what is below it is unread: it is unlisted. Branch:
/// the identity check at entering a directory.
#[cfg(unix)]
#[test]
fn a_directory_whose_identity_check_fails_is_unlisted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "sub/x.yaml");
    let fault = super::sys::Fault::Identity("sub".into());

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 1);
    assert!(walked.files.is_empty());
}

/// Preservation: a link that goes nowhere is not known to be a directory, so
/// it is not unlisted.
#[cfg(unix)]
#[test]
fn a_dangling_link_is_not_unlisted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "top.yaml");
    std::os::unix::fs::symlink("nowhere", dir.path().join("gone")).unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert_eq!(walked.files.len(), 1);
}

/// Preservation: a failure on an intermediate component of a link's target is
/// reported as that link unread, as before; it is not counted unlisted.
#[cfg(unix)]
#[test]
fn a_failure_on_an_intermediate_component_stays_an_unread_link() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".store/inner/x.yaml");
    std::os::unix::fs::symlink(".store/inner", dir.path().join("deep")).unwrap();
    let fault = super::sys::Fault::OpenDir(".store".into());

    let walked = super::walk_with_fault(dir.path(), &tight(), fault).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert!(
        walked
            .unread
            .iter()
            .any(|unread| unread.path.ends_with("deep"))
    );
}

/// A name that is not valid UTF-16 is read in as a lone surrogate.
#[cfg(windows)]
fn unpaired(prefix: &str) -> std::ffi::OsString {
    use std::os::windows::ffi::OsStringExt as _;
    let mut units: Vec<u16> = prefix.encode_utf16().collect();
    units.push(0xD800);
    std::ffi::OsString::from_wide(&units)
}

/// A directory whose name is not valid UTF-16 is never traversed, so what is
/// below it is unknown: it is unlisted.
#[cfg(windows)]
#[test]
fn a_directory_named_with_an_unpaired_surrogate_is_unlisted() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "top.yaml");
    std::fs::create_dir(dir.path().join(unpaired("d"))).unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.coverage.unlisted, 1);
}

/// Preservation: an ordinary file with such a name is reported unread and does
/// not fail the root.
#[cfg(windows)]
#[test]
fn a_file_named_with_an_unpaired_surrogate_does_not_fail_the_root() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "top.yaml");
    std::fs::write(dir.path().join(unpaired("f")), "x").unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert_eq!(walked.files.len(), 1);
}

/// A directory the walk would never have entered is not unlisted: one named
/// with an unpaired surrogate past the depth limit is a bound hit.
#[cfg(windows)]
#[test]
fn a_directory_named_with_an_unpaired_surrogate_past_the_depth_limit_is_a_bound() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("a").join("b")).unwrap();
    std::fs::create_dir(dir.path().join("a").join("b").join(unpaired("d"))).unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert_eq!(walked.coverage.bounds, [Bound::Depth]);
}

/// With the directory-open budget spent, a directory named with an unpaired
/// surrogate is a bound hit, not unlisted, and the rest of the root loads.
#[cfg(windows)]
#[test]
fn a_directory_named_with_an_unpaired_surrogate_past_the_directory_budget_is_a_bound() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "a/x.yaml");
    std::fs::create_dir(dir.path().join(unpaired("b"))).unwrap();
    let bounds = Bounds {
        dirs: 1,
        files: 100,
        ..tight()
    };

    let walked = walk(dir.path(), &bounds).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert_eq!(walked.coverage.bounds, [Bound::Dirs]);
    assert_eq!(walked.files.len(), 1);
}

/// A hidden directory is never walked, whatever its name: a dot-prefixed one
/// with an unpaired surrogate is ignored, and the root stays complete.
#[cfg(windows)]
#[test]
fn a_hidden_directory_named_with_an_unpaired_surrogate_is_ignored() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "top.yaml");
    std::fs::create_dir(dir.path().join(unpaired("."))).unwrap();

    let walked = walk(dir.path(), &tight()).unwrap();

    assert_eq!(walked.coverage.unlisted, 0);
    assert!(walked.coverage.complete());
}
