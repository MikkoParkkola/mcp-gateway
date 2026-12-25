// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The keychain (M3) and the home lock (M4) rows.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::process::Command;

use super::super::{MARK, MARK_VALUE, denied_with, err, helper, lines, plan, required, rig};

/// The refusal the keychain search gets under the profile (measured on
/// macOS 27.2): the search itself is refused before any item is looked up.
const SEARCH_REFUSED: &str = "SecKeychainSearchCreateFromAttributes";

/// M3: a keychain lookup inside fails because the sandbox refused the
/// keychain search. The row only reads, under a service name that cannot
/// exist, so it never writes to any keychain: outside, with the same `HOME`
/// and environment, the same lookup reaches the search and finds nothing;
/// inside, the search itself is refused.
#[test]
fn m3_a_keychain_lookup_is_refused_by_the_sandbox() {
    let rig = rig();
    let service = format!(
        "mcp-gateway-preview-row-{}-no-such-item-{}",
        std::process::id(),
        MARK_VALUE
    );
    let service = service.as_str();
    let user_home = std::env::var("HOME").expect("HOME");
    let user_home = user_home.as_str();
    let lookup = ["/usr/bin/security", "find-generic-password", "-s", service];

    // The same environment the helper gives the target, marker included,
    // so the sandbox is the only difference.
    let home_var = format!("HOME={user_home}");
    let mark_var = format!("{MARK}={MARK_VALUE}");
    let outside = Command::new("/usr/bin/env")
        .args(["-i", "PATH=/usr/bin:/bin", &home_var, &mark_var])
        .args(lookup)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&outside.stderr);
    assert_eq!(outside.status.code(), Some(44), "control: {stderr}");
    assert!(stderr.contains("could not be found"), "control: {stderr}");
    assert!(!stderr.contains(SEARCH_REFUSED), "control: {stderr}");

    let inside = helper(&plan(&rig, &lookup, &[("HOME", user_home)], 30), None);
    let stderr = String::from_utf8_lossy(&inside.stderr);
    assert!(!inside.status.success(), "{stderr}");
    assert!(stderr.contains(SEARCH_REFUSED), "{stderr}");
}

/// M4: from inside, the raw ACL call on the home's own entry (the bare
/// mount point when no image is attached), with the qualifier already in
/// hand, is refused, as are its mode, flag and group changes, and so is the
/// same ACL call on the home's parent (the preview root); the same ACL call
/// on a file inside the home works, outside neither entry has an ACL, and
/// outside the group change works.
#[test]
fn m4_the_home_entry_keeps_its_acl_mode_flags_and_owner() {
    let rig = rig();
    let fixture = rig.public.join("acl_fixture");
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/acl_fixture.c");
    let built = Command::new("/usr/bin/cc")
        .args(["-o", fixture.to_str().unwrap(), source])
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let user = rustix::process::getuid().as_raw().to_string();
    let uuid = Command::new("/usr/bin/dsmemberutil")
        .args(["getuuid", "-u", &user])
        .output()
        .unwrap();
    let uuid = String::from_utf8(uuid.stdout).unwrap().trim().to_owned();
    assert_eq!(uuid.len(), 36, "{uuid:?}");
    let home = rig.home.to_str().unwrap();
    let inner = rig.public.join("inner");
    fs::write(&inner, b"").unwrap();
    let mode = fs::metadata(&rig.home).unwrap().permissions().mode();
    let run = |target: &[&str]| helper(&plan(&rig, target, &[], 30), None);

    let (fixture, uuid) = (fixture.to_str().unwrap(), uuid.as_str());
    let out = run(&[fixture, home, uuid]);
    assert_eq!(
        lines(&out),
        ["errno=1"],
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&[fixture, inner.to_str().unwrap(), uuid]);
    assert_eq!(
        lines(&out),
        ["set"],
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The home's parent stands in for the preview root: outside the home
    // allow, so the default deny refuses its ACL change.
    let root = rig.home.parent().unwrap().to_str().unwrap();
    let out = run(&[fixture, root, uuid]);
    let root_listed = Command::new("/bin/ls").args(["-led", root]).output();
    assert_eq!(lines(&out), ["errno=1"], "the root: {}", err(&out));
    assert_eq!(lines(&root_listed.unwrap()).len(), 1, "an ACL on the root");
    for target in [
        ["/bin/chmod", "700", home],
        ["/usr/bin/chflags", "nodump", home],
    ] {
        let out = run(&target);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{target:?}");
        assert!(
            stderr.contains("Operation not permitted"),
            "{target:?}: {stderr}"
        );
    }

    assert_eq!(fs::metadata(&rig.home).unwrap().permissions().mode(), mode);
    let listed = Command::new("/bin/ls")
        .args(["-led", home])
        .output()
        .unwrap();
    assert_eq!(
        lines(&listed).len(),
        1,
        "an ACL entry: {:?}",
        lines(&listed)
    );

    // The group, by number (a name lookup is itself refused inside): another
    // of the user's groups. Inside, the change works on a file in the home,
    // which shows the user is in that group; on the home entry it is denied
    // in chgrp's own words (BSD chgrp reports EPERM as "not a member").
    // Outside, the same call on the home works.
    let gid = fs::metadata(&rig.home).unwrap().gid();
    let groups = rustix::process::getgroups().unwrap();
    let Some(other) = groups.iter().map(|g| g.as_raw()).find(|g| *g != gid) else {
        required::skip_or_fail("a second group for this user (M4's group case)");
        return;
    };
    let other = other.to_string();
    let within = run(&["/usr/bin/chgrp", &other, inner.to_str().unwrap()]);
    assert!(
        within.status.success(),
        "chgrp inside the home: {}",
        err(&within)
    );
    let said = denied_with(&rig, &["/usr/bin/chgrp", &other, home], "chgrp", &[&other]);
    let denied = said.contains(&format!("not a member of group {other}"));
    assert!(denied, "not chgrp's denial: {said}");
    assert_eq!(
        fs::metadata(&rig.home).unwrap().gid(),
        gid,
        "the group moved"
    );
    let outside = Command::new("/usr/bin/chgrp")
        .args([other.as_str(), home])
        .output()
        .unwrap();
    assert!(outside.status.success(), "chgrp outside: {}", err(&outside));
}
