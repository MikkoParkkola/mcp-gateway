// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Misplaced locks and the projection-swap retry. Rows T31, T31b, T39, T39b,
//! T49 (unix: links).

#[cfg(unix)]
use std::cell::Cell;

use tempfile::TempDir;

use super::lock_place::{Misplaced, Observed, lock_path, observe};
#[cfg(unix)]
use super::lock_place::{Unreadable, observe_with};
use super::lock_place_tests::{config_dir, lock_text, present_paths};
#[cfg(unix)]
use super::lock_place_tests::{project, swap_data};

/// T31 (LOCK.4): the config directory is inside a capability root, so the
/// lock's path runs through it and is never enforced.
#[test]
fn a_lock_inside_a_capability_root_is_misplaced() {
    let (dir, config) = config_dir();
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    let root = dir.path().to_str().unwrap().to_owned();
    assert_eq!(
        observe(&config, &[root]),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
}

/// T31: a sibling root leaves the lock alone; an ancestor root, written with
/// a trailing separator, catches it.
#[test]
fn a_root_beside_the_config_dir_does_not_misplace_it() {
    let (dir, config) = config_dir();
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    let sibling = dir.path().join("caps");
    std::fs::create_dir(&sibling).unwrap();
    let roots = [sibling.to_str().unwrap().to_owned()];
    assert_eq!(present_paths(&observe(&config, &roots)), ["a.yaml"]);
    let parent = format!("{}/", dir.path().parent().unwrap().display());
    assert_eq!(
        observe(&config, &[parent]),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
}

/// T31: `..data` aimed at a directory under a root is refused, while an
/// honest projection is read under the very same root list.
#[cfg(unix)]
#[test]
fn a_projection_through_a_root_is_misplaced_and_the_honest_one_is_not() {
    let (dir, config) = config_dir();
    let root = TempDir::new().unwrap();
    let hostile = root.path().join("..2026_x");
    std::fs::create_dir(&hostile).unwrap();
    std::fs::write(
        hostile.join("capabilities.lock"),
        lock_text("evil.yaml", "evil"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&hostile, dir.path().join("..data")).unwrap();
    std::os::unix::fs::symlink("..data/capabilities.lock", lock_path(&config)).unwrap();
    let roots = [root.path().to_str().unwrap().to_owned()];
    assert!(matches!(
        observe(&config, &roots),
        Observed::Misplaced(Misplaced::ThroughRoot | Misplaced::OutsideDir)
    ));
    let (other, other_config) = config_dir();
    project(other.path(), "..2026_a", &lock_text("a.yaml", "a"));
    assert_eq!(present_paths(&observe(&other_config, &roots)), ["a.yaml"]);
}

/// T31: a chain that starts and ends in the config directory but hops through
/// a link inside a root still passes through the root.
#[cfg(unix)]
#[test]
fn a_link_chain_through_a_root_is_misplaced_though_it_ends_outside_it() {
    let (dir, config) = config_dir();
    let root = dir.path().join("caps");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(dir.path().join("real.lock"), lock_text("a.yaml", "a")).unwrap();
    std::os::unix::fs::symlink("../real.lock", root.join("hop")).unwrap();
    std::os::unix::fs::symlink("caps/hop", lock_path(&config)).unwrap();
    let roots = [root.to_str().unwrap().to_owned()];
    assert_eq!(
        observe(&config, &roots),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
    // Control: with no root registered, the same chain is read.
    assert_eq!(present_paths(&observe(&config, &[])), ["a.yaml"]);
}

/// T31: a config reached through a link that sits inside a root is misplaced
/// even though its directory resolves outside the root.
#[cfg(unix)]
#[test]
fn a_config_path_through_a_link_in_a_root_is_misplaced() {
    let (dir, _config) = config_dir();
    std::fs::write(
        dir.path().join("capabilities.lock"),
        lock_text("a.yaml", "a"),
    )
    .unwrap();
    let root = TempDir::new().unwrap();
    std::os::unix::fs::symlink(dir.path(), root.path().join("cfg")).unwrap();
    let via = root.path().join("cfg").join("gateway.yaml");
    let roots = [root.path().to_str().unwrap().to_owned()];
    assert_eq!(
        observe(&via, &roots),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
    assert_eq!(present_paths(&observe(&via, &[])), ["a.yaml"]);
}

/// T31, T50: an oversized lock inside a root is misplaced, not merely unreadable.
#[test]
fn an_oversized_lock_inside_a_root_is_misplaced() {
    let (dir, config) = config_dir();
    std::fs::write(lock_path(&config), vec![b'#'; 4_194_305]).unwrap();
    let roots = [dir.path().to_str().unwrap().to_owned()];
    assert_eq!(
        observe(&config, &roots),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
}

/// T31b: a root given as a link is compared by what it resolves to.
#[cfg(unix)]
#[test]
fn a_root_given_as_a_link_is_compared_canonically() {
    let (dir, config) = config_dir();
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    let holder = TempDir::new().unwrap();
    let via = holder.path().join("root-link");
    std::os::unix::fs::symlink(dir.path(), &via).unwrap();
    assert_eq!(
        observe(&config, &[via.to_str().unwrap().to_owned()]),
        Observed::Misplaced(Misplaced::ThroughRoot)
    );
}

/// T39 (LOCK.4): the lock is a link to the active config. On Windows the
/// reader opens a reparse point as itself and refuses it, so the refusal there
/// is `OutsideDir`; the lock is refused either way. Where the runner may not
/// create symlinks, the row says so and stops.
#[test]
fn a_lock_linked_to_the_config_is_misplaced_and_the_config_is_untouched() {
    let (_dir, config) = config_dir();
    let before = std::fs::read(&config).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&config, lock_path(&config)).unwrap();
    #[cfg(windows)]
    if let Err(error) = std::os::windows::fs::symlink_file(&config, lock_path(&config)) {
        // ERROR_PRIVILEGE_NOT_HELD: the runner may not create symlinks.
        assert_eq!(error.raw_os_error(), Some(1314), "{error}");
        crate::test_wait::skip_or_fail("a runner that may create symlinks");
        return;
    }
    let seen = observe(&config, &[]);
    #[cfg(unix)]
    assert_eq!(seen, Observed::Misplaced(Misplaced::AliasesConfig));
    // Deterministic: the reader opens the link itself and refuses its
    // reparse attribute before any identity is compared.
    #[cfg(windows)]
    assert_eq!(seen, Observed::Misplaced(Misplaced::OutsideDir));
    assert_eq!(std::fs::read(&config).unwrap(), before);
}

/// T39: a hard link of the config is the same file, by (dev, ino) on unix and
/// by (volume serial, file id) on Windows.
#[test]
fn a_lock_hard_linked_to_the_config_is_misplaced() {
    let (_dir, config) = config_dir();
    let before = std::fs::read(&config).unwrap();
    std::fs::hard_link(&config, lock_path(&config)).unwrap();
    assert_eq!(
        observe(&config, &[]),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
    assert_eq!(std::fs::read(&config).unwrap(), before);
}

/// T39 (WINID.1): a hard link of a config larger than the lock's size bound is
/// still the config: the alias verdict wins over `TooLarge`, whatever the size.
#[test]
fn a_lock_hard_linked_to_an_oversized_config_is_misplaced() {
    let (_dir, config) = config_dir();
    std::fs::write(&config, vec![b'#'; 4_194_305]).unwrap();
    std::fs::hard_link(&config, lock_path(&config)).unwrap();
    assert_eq!(
        observe(&config, &[]),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
}

/// T39 (WINID.2): an honest lock beside the config is a different file, so
/// identity does not refuse it: it is enforced on every platform.
#[test]
fn an_honest_lock_beside_the_config_is_enforced() {
    let (_dir, config) = config_dir();
    std::fs::write(lock_path(&config), lock_text("a.yaml", "a")).unwrap();
    assert_eq!(present_paths(&observe(&config, &[])), ["a.yaml"]);
}

/// T39b (WINID.3): a config that does not exist yet has no file identity to
/// compare, so only the lexical same-path check refuses it for being named
/// like the lock.
#[test]
fn an_absent_config_named_like_the_lock_is_misplaced_by_name_alone() {
    let dir = TempDir::new().unwrap();
    let config = dir.path().canonicalize().unwrap().join("capabilities.lock");
    assert_eq!(
        observe(&config, &[]),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
}

/// T39b: a config file that is itself named like the lock is that lock.
#[test]
fn a_config_named_like_the_lock_is_misplaced() {
    let dir = TempDir::new().unwrap();
    let config = dir.path().join("capabilities.lock");
    std::fs::write(&config, lock_text("a.yaml", "a")).unwrap();
    assert_eq!(
        observe(&config, &[]),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
}

/// T39, two spellings: the config directory is configured through a link (as
/// macOS spells `/private/var` as `/var`), and the lock links to the config by
/// that configured spelling. It is still the config.
#[cfg(unix)]
#[test]
fn a_lock_linked_to_the_config_by_its_configured_spelling_is_misplaced() {
    let (dir, _config) = config_dir();
    let holder = TempDir::new().unwrap();
    let via = holder.path().join("via");
    std::os::unix::fs::symlink(dir.path(), &via).unwrap();
    let config = via.join("gateway.yaml");
    std::os::unix::fs::symlink(&config, via.join("capabilities.lock")).unwrap();
    assert_eq!(
        observe(&config, &[]),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
}

/// T39b, Windows: a config reached through a `.` step and in another case is
/// still the lock.
#[cfg(windows)]
#[test]
fn a_config_reached_by_another_spelling_is_the_lock() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("capabilities.lock");
    std::fs::write(&real, lock_text("a.yaml", "a")).unwrap();
    let spelled = dir.path().join(".").join("CAPABILITIES.LOCK");
    assert_eq!(
        observe(&spelled, &[]),
        Observed::Misplaced(Misplaced::AliasesConfig)
    );
}

/// T49 (LOCK.2): `..data` moves once the walk has resolved a step or two of
/// the old generation, which is then removed. The walk starts over and reads
/// the new, valid lock; the swap alone never makes the lock Missing.
#[cfg(unix)]
#[test]
fn a_swap_during_resolution_retries() {
    let (dir, config) = config_dir();
    project(dir.path(), "..2026_a", &lock_text("old.yaml", "old"));
    let second = dir.path().join("..2026_b");
    std::fs::create_dir(&second).unwrap();
    std::fs::write(
        second.join("capabilities.lock"),
        lock_text("new.yaml", "new"),
    )
    .unwrap();
    let fired = Cell::new(false);
    let seen = observe_with(&config, &[], &|step| {
        // After the first link is followed, `..data` is already resolved.
        if step >= 2 && !fired.replace(true) {
            swap_data(dir.path(), "..2026_b");
            std::fs::remove_dir_all(dir.path().join("..2026_a")).unwrap();
        }
    });
    assert!(fired.get(), "the seam fired mid-walk");
    assert_eq!(present_paths(&seen), ["new.yaml"]);
}

/// T49: a path that keeps moving through every retry, each generation a
/// valid lock, is Unreadable, never Missing.
#[cfg(unix)]
#[test]
fn a_swap_that_never_settles_is_not_missing() {
    let (dir, config) = config_dir();
    project(dir.path(), "..g0", &lock_text("a.yaml", "a"));
    let n = Cell::new(0_u32);
    let seen = observe_with(&config, &[], &|step| {
        if step < 2 {
            return;
        }
        let next = n.get() + 1;
        n.set(next);
        let name = format!("..g{next}");
        let gen_dir = dir.path().join(&name);
        std::fs::create_dir_all(&gen_dir).unwrap();
        std::fs::write(gen_dir.join("capabilities.lock"), lock_text("a.yaml", "a")).unwrap();
        swap_data(dir.path(), &name);
        // The generation the walk was in is retired.
        let _ = std::fs::remove_dir_all(dir.path().join(format!("..g{}", next - 1)));
    });
    assert_eq!(seen, Observed::Unreadable(Unreadable::Swapping));
}
