// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! New files, approved files with no in-file pin, shadowing and name rules.
//! Rows V5, V6, V7, V10, V15, V16, V19.

use super::verify::{Admission, Verdict};
use super::verify_fixture::{Fx, cap_yaml, finding, names, process_gate_open, served};

/// V5: a new, uniquely named file is served, `Unpinned`, with a finding;
/// once the lock lists it with its name it is `Verified` and the process
/// gate opens.
#[tokio::test]
async fn a_new_file_is_served_unpinned_until_approved() {
    let fx = Fx::new(1);
    let old = cap_yaml("old", "approved");
    fx.write(0, "old.yaml", &old);
    fx.lock(&[(0, "old.yaml", &old, "old")]);
    let fresh = cap_yaml("fresh", "new");
    fx.write(0, "fresh.yaml", &fresh);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["fresh", "old"]);
    let cap = served(&backend, "fresh").unwrap();
    assert!(!process_gate_open(&cap), "unpinned: no process provider");
    let found = finding(&backend, "fresh.yaml").unwrap();
    assert_eq!(found.verdict, Verdict::Unapproved);
    assert_eq!(found.admission, Admission::Admitted);

    fx.lock(&[(0, "old.yaml", &old, "old"), (0, "fresh.yaml", &fresh, "fresh")]);
    backend.reload().await.unwrap();
    assert!(process_gate_open(&served(&backend, "fresh").unwrap()));
    assert_eq!(
        finding(&backend, "fresh.yaml").map(|f| f.verdict),
        Some(Verdict::Approved)
    );
}

/// V6: an approved file with no in-file pin passes the process gate.
#[tokio::test]
async fn an_approved_file_without_a_pin_opens_the_process_gate() {
    let fx = Fx::new(1);
    let text = cap_yaml("foo", "approved, no pin line");
    fx.write(0, "a.yaml", &text);
    fx.lock(&[(0, "a.yaml", &text, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert!(process_gate_open(&served(&backend, "foo").unwrap()));
}

/// V7 (T11, T55): a new file reusing an approved name, in an EARLIER root, is
/// refused as Shadowing; the approved file keeps serving; so after a restart.
#[tokio::test]
async fn a_new_file_with_an_approved_name_is_shadowing() {
    let fx = Fx::new(2);
    let approved = cap_yaml("foo", "approved");
    fx.write(1, "foo.yaml", &approved);
    fx.lock(&[(1, "foo.yaml", &approved, "foo")]);
    fx.write(0, "evil.yaml", &cap_yaml("foo", "an earlier root's imposter"));
    for backend in [fx.backend(), fx.backend()] {
        backend.reload().await.unwrap();
        assert_eq!(names(&backend), ["foo"]);
        let cap = served(&backend, "foo").unwrap();
        assert_eq!(cap.description, "approved", "the approved file serves");
        let found = finding(&backend, "evil.yaml").unwrap();
        assert_eq!(found.verdict, Verdict::Shadowing);
        assert!(matches!(found.admission, Admission::Rejected(_)));
    }
}

/// V7 variant: the approved file is first edited (Mismatch), then a new file
/// with its name appears: still Shadowing, because the name is the lock's.
#[tokio::test]
async fn the_reserved_name_outlives_the_approved_file() {
    let fx = Fx::new(2);
    let approved = cap_yaml("foo", "approved");
    fx.write(1, "foo.yaml", &approved);
    fx.lock(&[(1, "foo.yaml", &approved, "foo")]);
    fx.write(1, "foo.yaml", &cap_yaml("foo", "edited"));
    fx.write(0, "evil.yaml", &cap_yaml("foo", "imposter"));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    assert_eq!(
        finding(&backend, "evil.yaml").map(|f| f.verdict),
        Some(Verdict::Shadowing)
    );
    // V16: the approved file deleted; the name stays reserved.
    fx.remove(1, "foo.yaml");
    backend.reload().await.unwrap();
    assert_eq!(
        finding(&backend, "evil.yaml").map(|f| f.verdict),
        Some(Verdict::Shadowing)
    );
}

/// V15: the lock's entry names `foo`, the approved bytes parse as `bar`: not
/// served, with a reason, and `bar` is not reserved by it.
#[tokio::test]
async fn a_name_that_differs_from_the_lock_is_not_served() {
    let fx = Fx::new(1);
    let text = cap_yaml("bar", "approved under another name");
    fx.write(0, "a.yaml", &text);
    fx.lock(&[(0, "a.yaml", &text, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    let found = finding(&backend, "a.yaml").unwrap();
    assert_eq!(found.verdict, Verdict::Approved);
    assert!(matches!(found.admission, Admission::Rejected(_)));
}

/// V19: an unlisted file that is structurally invalid is not served.
#[tokio::test]
async fn an_unlisted_invalid_file_is_not_served() {
    let fx = Fx::new(1);
    let old = cap_yaml("old", "approved");
    fx.write(0, "old.yaml", &old);
    fx.lock(&[(0, "old.yaml", &old, "old")]);
    fx.write(
        0,
        "bad.yaml",
        "name: bad name!\ndescription: a name the loader refuses\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n",
    );
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["old"]);
}
