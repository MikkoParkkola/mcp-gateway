// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the heartbeat's `install_date` (D1-D11), the body with and
//! without it (B1-B3), the official-build gate (G1-G3) and its rule (O1-O7,
//! F1). Every "left out" row carries its own positive control.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use chrono::NaiveDate;

use super::fixtures::*;
use super::*;

#[cfg(test)]
#[allow(
    dead_code,
    reason = "the rows use the rule, not the build script's printer"
)]
#[path = "../scripts/dev/official-build.rs"]
mod official_build;

/// The check date most rows use.
fn dec6() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 6).expect("a date")
}

/// The day a row's data dir is first set up on.
fn nov18_date() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, 18).expect("a date")
}

fn date_file(data: &Path) -> PathBuf {
    data.join("heartbeat").join("install-date")
}

/// A data dir the code set up itself on 2026-11-18 (its own private dir, id
/// and date file, so no other rule decides on any OS), and its id.
fn set_up() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("dir");
    let (id, _) = prepare(dir.path(), nov18_date()).expect("a first check");
    (dir, id)
}

/// Overwrite the code's own date file (which keeps its private mode or ACL).
fn plant(data: &Path, bytes: &[u8]) {
    let path = date_file(data);
    assert!(
        path.is_file(),
        "the code wrote no install-date to plant over"
    );
    std::fs::write(&path, bytes).expect("plant");
}

/// The control every "left out" row shares: a fresh dir gets today's date.
fn assert_control() {
    let dir = tempfile::tempdir().expect("dir");
    let (_, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(date.as_deref(), Some("2026-12-06"), "control");
}

/// D1. A fresh dir: the id and the date file are written; the date file
/// holds `<id> <check date>` and is owner-only.
#[test]
fn a_fresh_dir_writes_the_install_date() {
    let dir = tempfile::tempdir().expect("dir");
    let (id, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(id, read_id(dir.path()));
    assert_eq!(date.as_deref(), Some("2026-12-06"));
    let written = std::fs::read_to_string(date_file(dir.path())).expect("an install-date");
    assert_eq!(written, format!("{id} 2026-12-06"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(date_file(dir.path()))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// D2. A matching date file is used as it is and left unchanged.
#[test]
fn a_matching_date_file_is_kept() {
    let (dir, id) = set_up();
    let planted = format!("{id} 2026-01-02");
    plant(dir.path(), planted.as_bytes());
    let (got_id, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(got_id, id);
    assert_eq!(date.as_deref(), Some("2026-01-02"));
    assert_eq!(
        std::fs::read_to_string(date_file(dir.path())).expect("read"),
        planted
    );
}

/// D3. An id without a date file (an older install): backfilled with the
/// check date, privately.
#[test]
fn a_missing_date_file_is_backfilled() {
    let (dir, id) = set_up();
    let _ = std::fs::remove_file(date_file(dir.path()));
    let (_, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(date.as_deref(), Some("2026-12-06"));
    assert_eq!(
        std::fs::read_to_string(date_file(dir.path())).expect("an install-date"),
        format!("{id} 2026-12-06")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(date_file(dir.path()))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// D4. A private date file for another id (the id was reset): replaced.
#[test]
fn a_date_file_for_another_id_is_replaced() {
    let (dir, id) = set_up();
    let other = "0123456789abcdef0123456789abcdef";
    assert_ne!(id, other);
    plant(dir.path(), format!("{other} 2026-01-02").as_bytes());
    let (_, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(date.as_deref(), Some("2026-12-06"));
    assert_eq!(
        std::fs::read_to_string(date_file(dir.path())).expect("read"),
        format!("{id} 2026-12-06")
    );
}

/// D5. The date file is a symlink: no date, the link and its target are
/// untouched, and the check still claims the day and returns the id.
#[cfg(unix)]
#[test]
fn a_symlinked_date_file_is_left_alone() {
    let (dir, id) = set_up();
    let path = date_file(dir.path());
    let _ = std::fs::remove_file(&path);
    let target = dir.path().join("target");
    let planted = format!("{id} 2026-01-02");
    std::fs::write(&target, &planted).expect("target");
    std::os::unix::fs::symlink(&target, &path).expect("link");
    let (got_id, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(got_id, id);
    assert_eq!(date, None);
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("meta")
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_link(&path).expect("link"), target);
    assert_eq!(std::fs::read_to_string(&target).expect("read"), planted);
    assert!(
        dir.path()
            .join("heartbeat")
            .join("day-2026-12-06")
            .is_file()
    );
    assert_control();
}

/// D6. The date file is a directory: no date, left as it is.
#[test]
fn a_directory_date_file_is_left_alone() {
    let (dir, id) = set_up();
    let path = date_file(dir.path());
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir(&path).expect("dir");
    let (got_id, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(got_id, id);
    assert_eq!(date, None);
    assert!(path.is_dir());
    assert_control();
}

/// D7. A date file others can read: no date, mode and contents untouched.
#[cfg(unix)]
#[test]
fn a_readable_by_others_date_file_is_left_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, id) = set_up();
    let path = date_file(dir.path());
    let planted = format!("{id} 2026-01-02");
    plant(dir.path(), planted.as_bytes());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
    let (_, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(date, None);
    let meta = std::fs::metadata(&path).expect("meta");
    assert_eq!(meta.permissions().mode() & 0o777, 0o644);
    assert_eq!(std::fs::read_to_string(&path).expect("read"), planted);
    assert_control();
}

/// One bad-contents case: its name and the bytes it plants for an id.
type ContentCase = (&'static str, fn(&str) -> Vec<u8>);

/// D8. Contents that are not exactly `<id> <date>` with a real calendar day:
/// no date, never rewritten.
#[test]
fn bad_date_file_contents_are_left_alone() {
    let cases: [ContentCase; 8] = [
        ("wrong id length", |id| {
            format!("{} 2026-01-02", &id[..31]).into_bytes()
        }),
        ("missing space", |id| format!("{id}2026-01-02").into_bytes()),
        ("short fields", |id| format!("{id} 2026-1-5").into_bytes()),
        ("trailing newline", |id| {
            format!("{id} 2026-01-02\n").into_bytes()
        }),
        ("leading space", |id| {
            format!(" {id} 2026-01-02").into_bytes()
        }),
        ("month 13", |id| format!("{id} 2026-13-01").into_bytes()),
        ("February 30", |id| format!("{id} 2026-02-30").into_bytes()),
        ("not UTF-8", |id| {
            let mut b = format!("{id} 2026-01-0").into_bytes();
            b.push(0xFF);
            b
        }),
    ];
    for (name, make) in cases {
        let (dir, id) = set_up();
        let planted = make(&id);
        plant(dir.path(), &planted);
        let (got_id, date) = prepare(dir.path(), dec6()).expect("a check");
        assert_eq!(got_id, id, "{name}");
        assert_eq!(date, None, "{name}");
        assert_eq!(
            std::fs::read(date_file(dir.path())).expect("read"),
            planted,
            "{name}: rewritten"
        );
    }
    assert_control();
}

/// D9. An unreadable date file: no date, and the id is still returned.
#[cfg(unix)]
#[test]
fn an_unreadable_date_file_is_left_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    // Root reads a 0000 file, so the row would prove nothing.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (dir, id) = set_up();
    let path = date_file(dir.path());
    plant(dir.path(), format!("{id} 2026-01-02").as_bytes());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("mode");
    let checked = prepare(dir.path(), dec6());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let (got_id, date) = checked.expect("a check");
    assert_eq!(got_id, id);
    assert_eq!(date, None);
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format!("{id} 2026-01-02")
    );
    assert_control();
}

/// D10. Two checks race on a fresh dir (on different days, so both claim):
/// one id and one date, and both return that pair.
#[test]
fn racing_checks_share_one_id_and_date() {
    let dir = tempfile::tempdir().expect("dir");
    let barrier = std::sync::Barrier::new(2);
    let days = [
        dec6(),
        NaiveDate::from_ymd_opt(2026, 12, 7).expect("a date"),
    ];
    let got: Vec<_> = std::thread::scope(|s| {
        let joins: Vec<_> = days
            .iter()
            .map(|day| {
                let (barrier, path) = (&barrier, dir.path());
                s.spawn(move || {
                    barrier.wait();
                    prepare(path, *day)
                })
            })
            .collect();
        joins
            .into_iter()
            .map(|j| j.join().expect("thread").expect("a check"))
            .collect()
    });
    let id = read_id(dir.path());
    let written = std::fs::read_to_string(date_file(dir.path())).expect("an install-date");
    let (file_id, file_date) = written.split_once(' ').expect("`<id> <date>`");
    assert_eq!(file_id, id);
    for (got_id, got_date) in &got {
        assert_eq!(*got_id, id, "{got:?}");
        assert_eq!(got_date.as_deref(), Some(file_date), "{got:?}");
    }
}

/// The body's keys, as a set.
fn keys(body: &str) -> BTreeSet<String> {
    let map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(body).expect("a JSON object");
    map.keys().cloned().collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

const FIVE: [&str; 5] = ["event", "install_id", "project", "runtime", "version"];
const SIX: [&str; 6] = [
    "event",
    "install_date",
    "install_id",
    "project",
    "runtime",
    "version",
];

/// D11. A date problem never changes the outcome: the check sends, with the
/// five old keys; a clean dir sends six (control).
#[tokio::test]
async fn a_date_problem_still_sends_the_five_fields() {
    let rx = Listener::start(Answer::NoContent).await;
    let dir = tempfile::tempdir().expect("dir");
    assert_eq!(
        heartbeat_once(&release(), dir.path(), &test_client(), &rx.url(), nov18).await,
        Outcome::Sent
    );
    let path = date_file(dir.path());
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir(&path).expect("dir");
    assert_eq!(
        heartbeat_once(&release(), dir.path(), &test_client(), &rx.url(), nov19).await,
        Outcome::Sent
    );
    let seen = rx.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(keys(&seen[1].body), set(&FIVE));
    let clean = tempfile::tempdir().expect("dir");
    assert_eq!(
        heartbeat_once(&release(), clean.path(), &test_client(), &rx.url(), nov19).await,
        Outcome::Sent
    );
    assert_eq!(keys(&rx.requests()[2].body), set(&SIX), "control");
}

/// B1. A send with a date: exactly the six keys, `install_date` the file's.
#[tokio::test]
async fn a_send_with_a_date_has_six_keys() {
    let rx = Listener::start(Answer::NoContent).await;
    let dir = tempfile::tempdir().expect("dir");
    assert_eq!(
        heartbeat_once(&release(), dir.path(), &test_client(), &rx.url(), nov19).await,
        Outcome::Sent
    );
    let body: serde_json::Value =
        serde_json::from_str(&rx.requests()[0].body).expect("a JSON object");
    assert_eq!(keys(&rx.requests()[0].body), set(&SIX));
    let written = std::fs::read_to_string(date_file(dir.path())).expect("an install-date");
    assert_eq!(
        body["install_date"].as_str(),
        written.split_once(' ').map(|(_, d)| d)
    );
    assert_eq!(body["install_date"], "2026-11-19");
}

/// B2. A send without a date: the five old keys, no `install_date` (not
/// null); with one, six (control).
#[tokio::test]
async fn a_send_without_a_date_has_the_five_keys() {
    let rx = Listener::start(Answer::NoContent).await;
    let id = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        send(&test_client(), &rx.url(), id, None).await,
        Outcome::Sent
    );
    assert_eq!(keys(&rx.requests()[0].body), set(&FIVE));
    assert!(!rx.requests()[0].body.contains("install_date"));
    assert_eq!(
        send(&test_client(), &rx.url(), id, Some("2026-12-06")).await,
        Outcome::Sent
    );
    let body: serde_json::Value =
        serde_json::from_str(&rx.requests()[1].body).expect("a JSON object");
    assert_eq!(keys(&rx.requests()[1].body), set(&SIX), "control");
    assert_eq!(body["install_date"], "2026-12-06");
}

/// B3. Every key a send carries is one the receiver accepts (its list,
/// written out here).
#[tokio::test]
async fn every_sent_key_is_one_the_receiver_accepts() {
    let accepted = set(&[
        "project",
        "event",
        "version",
        "runtime",
        "install_id",
        "install_date",
        "machine_id",
    ]);
    let rx = Listener::start(Answer::NoContent).await;
    let dir = tempfile::tempdir().expect("dir");
    assert_eq!(
        heartbeat_once(&release(), dir.path(), &test_client(), &rx.url(), nov19).await,
        Outcome::Sent
    );
    let sent = keys(&rx.requests()[0].body);
    assert!(sent.is_subset(&accepted), "{sent:?}");
    assert!(sent.contains("install_date"), "{sent:?}");
}

/// G1. A release profile without the official mark is a development build.
#[test]
fn an_unmarked_release_is_a_dev_build() {
    let build = Build::gate(Build::Release, Origin::Unmarked);
    assert_eq!(build, Build::Dev);
    let mut s = release();
    s.build = build;
    assert_eq!(decide(&s), Err(Skip::DevBuild));
}

/// G2. An official release build sends with nothing set.
#[test]
fn an_official_release_sends() {
    let build = Build::gate(Build::Release, Origin::Official);
    assert_eq!(build, Build::Release);
    let mut s = release();
    s.build = build;
    assert!(s.env.is_empty());
    assert_eq!(decide(&s), Ok(()));
}

/// G3. A development profile is a development build whatever its origin;
/// an unmarked release is too (control).
#[test]
fn a_dev_profile_is_always_dev() {
    for origin in [Origin::Official, Origin::Unmarked] {
        assert_eq!(Build::gate(Build::Dev, origin), Build::Dev, "{origin:?}");
    }
    assert_eq!(
        Build::gate(Build::Release, Origin::Unmarked),
        Build::Dev,
        "control"
    );
}

/// G4. A release build without the official mark sends, and reports its
/// version with `+source`.
#[test]
fn an_unmarked_release_sends_a_source_version() {
    assert_eq!(
        reported_version(Origin::Unmarked),
        format!("{}+source", env!("CARGO_PKG_VERSION"))
    );
    let mut s = release();
    s.build = Build::classify(false, false);
    assert_eq!(decide(&s), Ok(()));
}

/// G5. An official build reports the crate version as published; an
/// unmarked one does not (control).
#[test]
fn an_official_build_sends_the_plain_version() {
    assert_eq!(
        reported_version(Origin::Official),
        env!("CARGO_PKG_VERSION")
    );
    assert_ne!(
        reported_version(Origin::Unmarked),
        env!("CARGO_PKG_VERSION"),
        "control"
    );
}

/// G6. The sent body carries this compile's own version: `+source` exactly
/// when the build script did not mark it official.
#[tokio::test]
async fn the_sent_version_follows_the_mark() {
    let rx = Listener::start(Answer::NoContent).await;
    let dir = tempfile::tempdir().expect("dir");
    assert_eq!(
        heartbeat_once(&release(), dir.path(), &test_client(), &rx.url(), nov19).await,
        Outcome::Sent
    );
    let body: serde_json::Value =
        serde_json::from_str(&rx.requests()[0].body).expect("a JSON object");
    let plain = env!("CARGO_PKG_VERSION");
    let want = if cfg!(mcp_gateway_official) {
        plain.to_owned()
    } else {
        format!("{plain}+source")
    };
    assert_eq!(body["version"], want);
}

/// O1. The marker `1` alone is official.
#[test]
fn the_marker_alone_is_official() {
    let dir = tempfile::tempdir().expect("dir");
    assert!(official_build::is_official(Some("1"), dir.path()));
}

/// O2. Any other marker, in an empty dir, is not; `1` is (control).
#[test]
fn other_markers_are_not_official() {
    let dir = tempfile::tempdir().expect("dir");
    for marker in [None, Some(""), Some("0"), Some("true"), Some(" 1")] {
        assert!(
            !official_build::is_official(marker, dir.path()),
            "{marker:?}"
        );
    }
    assert!(
        official_build::is_official(Some("1"), dir.path()),
        "control"
    );
}

/// A manifest dir holding `.cargo_vcs_info.json`, as an unpacked crate does.
fn packaged() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join(".cargo_vcs_info.json"), "{}").expect("vcs info");
    dir
}

/// O3. A packaged crate outside a git checkout is official.
#[test]
fn a_packaged_crate_is_official() {
    assert!(official_build::is_official(None, packaged().path()));
}

/// O4. A packaged crate with a `.git` directory is not; without, it is.
#[test]
fn a_packaged_crate_in_a_git_dir_is_not_official() {
    let dir = packaged();
    assert!(official_build::is_official(None, dir.path()), "control");
    std::fs::create_dir(dir.path().join(".git")).expect(".git");
    assert!(!official_build::is_official(None, dir.path()));
}

/// O5. A packaged crate with a `.git` file (a worktree) is not.
#[test]
fn a_packaged_crate_in_a_worktree_is_not_official() {
    let dir = packaged();
    assert!(official_build::is_official(None, dir.path()), "control");
    std::fs::write(dir.path().join(".git"), "gitdir: x").expect(".git");
    assert!(!official_build::is_official(None, dir.path()));
}

/// O6. `.cargo_vcs_info.json` as a directory does not count.
#[test]
fn a_vcs_info_directory_is_not_official() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::create_dir(dir.path().join(".cargo_vcs_info.json")).expect("dir");
    assert!(!official_build::is_official(None, dir.path()));
    assert!(
        official_build::is_official(None, packaged().path()),
        "control"
    );
}

/// O7. The marker wins over a `.git`.
#[test]
fn the_marker_wins_over_git() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::create_dir(dir.path().join(".git")).expect(".git");
    assert!(official_build::is_official(Some("1"), dir.path()));
}

/// F1. This compile's cfg is what the rule gives for its own inputs.
#[test]
fn the_cfg_matches_the_rule() {
    assert_eq!(
        cfg!(mcp_gateway_official),
        official_build::is_official(
            option_env!("MCP_GATEWAY_OFFICIAL_RELEASE"),
            Path::new(env!("CARGO_MANIFEST_DIR"))
        )
    );
}

/// O8. Only a `.git` probe that answers "not found" counts as absent; any
/// other error (here, permission denied) keeps the build unofficial.
#[test]
fn an_unanswered_git_probe_is_not_official() {
    use std::io::{Error, ErrorKind};
    assert!(!official_build::git_absent(&Err(Error::from(
        ErrorKind::PermissionDenied
    ))));
    assert!(
        official_build::git_absent(&Err(Error::from(ErrorKind::NotFound))),
        "control"
    );
}

/// D12. A date file longer than any valid line is left alone: no date, never
/// rewritten, even when it starts with a valid line.
#[test]
fn an_oversized_date_file_is_left_alone() {
    let (dir, id) = set_up();
    let planted = format!("{id} 2026-01-02{}", " ".repeat(4096));
    plant(dir.path(), planted.as_bytes());
    let (got_id, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(got_id, id);
    assert_eq!(date, None);
    assert_eq!(
        std::fs::read_to_string(date_file(dir.path())).expect("read"),
        planted
    );
    assert_control();
}

/// D13. An id reset replaces the other id's date file in place (a rename over
/// it, never an unlink first) and leaves no scratch file behind.
#[test]
fn a_reset_replaces_the_date_file_without_leftovers() {
    let (dir, id) = set_up();
    plant(dir.path(), b"0123456789abcdef0123456789abcdef 2026-01-02");
    let (_, date) = prepare(dir.path(), dec6()).expect("a check");
    assert_eq!(date.as_deref(), Some("2026-12-06"));
    assert_eq!(
        std::fs::read_to_string(date_file(dir.path())).expect("read"),
        format!("{id} 2026-12-06")
    );
    let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("heartbeat"))
        .expect("the state dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("scratch-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
