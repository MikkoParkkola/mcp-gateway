// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows that run under the real Seatbelt profile (macOS only): the trust
//! folder inside the home takes no write from inside the profile, while the
//! same writes succeed under the same profile without its rule.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{ProfileInputs, Reach, build};

/// Whether `script` succeeds under `profile`.
fn succeeds_under(profile: &str, script: &str) -> bool {
    Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(profile)
        .arg("/bin/sh")
        .arg("-c")
        .arg(script)
        .status()
        .expect("start sandbox-exec")
        .success()
}

/// The fetch profile for `home`, with `trust` as its trust folder or none.
fn fetch_profile(home: &Path, trust: Option<&Path>) -> String {
    build(&ProfileInputs {
        home,
        protected: &[],
        reach: Reach::Proxy { port: 9 },
        trust,
        node: None,
    })
    .expect("the fetch profile")
    .text
}

/// The trust folder as the gateway leaves it: `ca.pem` alone, mode 0644,
/// and nothing left of an earlier case.
fn fresh(home: &Path, trust: &Path) {
    for leftover in [trust.to_owned(), home.join("moved")] {
        if leftover.exists() {
            std::fs::remove_dir_all(&leftover).expect("clear");
        }
    }
    std::fs::create_dir_all(trust).expect("the trust folder");
    std::fs::write(trust.join("ca.pem"), "bundle").expect("ca.pem");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o644);
    std::fs::set_permissions(trust.join("ca.pem"), mode).expect("mode");
}

/// `ca.pem` is still the gateway's: its bytes, its mode, and no file beside.
fn untouched(trust: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let ca = trust.join("ca.pem");
    std::fs::read_to_string(&ca).is_ok_and(|text| text == "bundle")
        && std::fs::metadata(&ca).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o644)
        && std::fs::read_dir(trust).is_ok_and(|entries| entries.count() == 1)
}

/// Kills "the trust folder can be changed from inside": under the rule each
/// case fails and leaves the folder untouched (overwrite, unlink and chmod
/// of `ca.pem`, a second file, a rename of the folder), while the rest of
/// the home stays writable and the home itself cannot be renamed away;
/// without the rule every case succeeds (the control).
#[test]
fn a_change_to_the_trust_folder_is_refused_only_by_its_rule() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let root: PathBuf = dir.path().canonicalize().expect("resolved");
    let home = root.join("home");
    let trust = home.join(".trust");
    let ca = trust.join("ca.pem");
    let cases = [
        format!("echo x > '{}'", ca.display()),
        format!("/bin/rm '{}'", ca.display()),
        format!("/bin/chmod 600 '{}'", ca.display()),
        format!("echo x > '{}'", trust.join("second.pem").display()),
        format!(
            "/bin/mv '{}' '{}'",
            trust.display(),
            home.join("moved").display()
        ),
    ];
    let guarded = fetch_profile(&home, Some(&trust));
    let open = fetch_profile(&home, None);
    for case in &cases {
        fresh(&home, &trust);
        assert!(!succeeds_under(&guarded, case), "allowed: {case}");
        assert!(untouched(&trust), "changed by: {case}");
        fresh(&home, &trust);
        assert!(succeeds_under(&open, case), "control refused: {case}");
    }
    fresh(&home, &trust);
    let elsewhere = format!("echo x > '{}'", home.join("other.txt").display());
    assert!(
        succeeds_under(&guarded, &elsewhere),
        "the home stays writable"
    );
    let home_away = format!(
        "/bin/mv '{}' '{}'",
        home.display(),
        root.join("away").display()
    );
    assert!(
        !succeeds_under(&guarded, &home_away),
        "the home itself was renamed"
    );
    assert!(untouched(&trust));
}
