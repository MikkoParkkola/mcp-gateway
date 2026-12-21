// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row R8 (design W7): two logins on one profile, and a login beside a logout,
//! run at once. The profile lock orders them; whichever order they take, no
//! entry is left that the profile does not name, and the profile names a key
//! that can be read. Two real threads start together at a barrier; no sleeps.
//! The barrier does not force the two to contend (either may finish before the
//! other starts): that the lock makes a second caller wait is proven by the
//! two-process row in `login_tests` (a held lock, a waiting login). These rows
//! prove the outcome is whole in whichever order the threads land.

use std::sync::Barrier;

use super::login::login;
use super::login_tests::{NAME, ORIGIN, listed, login_as, soon};
use super::logout::{Logged, logout};
use super::test_vault::private_tempdir;
use super::{Backend, read_profile, read_secret};

/// The store after the calls: exactly the entries the profile names (none when
/// there is no profile), no intent, and a key that reads back.
fn whole(root: &std::path::Path, case: &str) -> Option<Vec<u8>> {
    let files = Backend::Files { root };
    let held = listed(root, "credentials");
    let profile = read_profile(root, NAME).unwrap();
    assert_eq!(
        held.len(),
        usize::from(profile.is_some()),
        "{case}: entries {held:?}"
    );
    assert!(
        listed(root, "intents").is_empty(),
        "{case}: an intent is left"
    );
    let profile = profile?;
    assert_eq!(
        held,
        vec![profile.entry.clone()],
        "{case}: the entry is not the profile's"
    );
    let key = read_secret(files, &profile.entry).unwrap();
    Some(key.expose_bytes().to_vec())
}

/// R8a: two logins over an existing profile: both succeed, one key remains.
#[test]
fn two_overlapping_logins_leave_one_whole_key() {
    for round in 0..8 {
        let case = format!("two logins, round {round}");
        let root = private_tempdir().unwrap();
        let files = Backend::Files { root: root.path() };
        assert!(
            login_as(root.path(), files, NAME, b"key-a").is_ok(),
            "{case}: setup"
        );
        let barrier = Barrier::new(2);
        let said = case.as_str();
        std::thread::scope(|scope| {
            for key in [&b"key-b"[..], &b"key-c"[..]] {
                let (barrier, root) = (&barrier, root.path());
                scope.spawn(move || {
                    barrier.wait();
                    let got = login(root, Backend::Files { root }, NAME, ORIGIN, key, soon());
                    assert!(got.is_ok(), "{said}: {got:?}");
                });
            }
        });
        let key = whole(root.path(), &case);
        assert!(
            matches!(key.as_deref(), Some(b"key-b" | b"key-c")),
            "{case}: {key:?}"
        );
    }
}

/// R8b: a login beside a logout: either order leaves a whole store.
#[test]
fn a_login_beside_a_logout_leaves_a_whole_store() {
    for round in 0..8 {
        let case = format!("login and logout, round {round}");
        let root = private_tempdir().unwrap();
        let files = Backend::Files { root: root.path() };
        assert!(
            login_as(root.path(), files, NAME, b"key-a").is_ok(),
            "{case}: setup"
        );
        let barrier = Barrier::new(2);
        let said = case.as_str();
        std::thread::scope(|scope| {
            let (barrier, root) = (&barrier, root.path());
            scope.spawn(move || {
                barrier.wait();
                let got = login(
                    root,
                    Backend::Files { root },
                    NAME,
                    ORIGIN,
                    b"key-b",
                    soon(),
                );
                assert!(got.is_ok(), "{said}: login {got:?}");
            });
            scope.spawn(move || {
                barrier.wait();
                let got = logout(root, None, NAME, soon());
                // The profile exists from setup and a login only replaces it,
                // so a logout always finds it to remove.
                assert_eq!(got, Ok(Logged::Removed), "{said}: logout");
            });
        });
        let key = whole(root.path(), &case);
        assert!(
            matches!(key.as_deref(), None | Some(b"key-b")),
            "{case}: {key:?}"
        );
    }
}
