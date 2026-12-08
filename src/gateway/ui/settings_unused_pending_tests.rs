// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An entry whose delete may still be running: a settings save whose config
//! names it is refused (409) until the probe ends the mark, and the listing
//! shows it as pending with its age. Unix: the files store deletes only there.
#![cfg(unix)]

use super::super::test_support::Route;
use super::{listed, named_entry, unnamed_entry};
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Appends a delete's intent line for `name` in the files store, dated 5 s ago.
fn plant_mark(dir: &Path, name: &str) {
    use std::io::Write as _;
    let at = crate::clock::unix_millis().expect("clock") - 5_000;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("secrets-index.jsonl"))
        .expect("index");
    writeln!(
        file,
        r#"{{"name":"{name}","store":"files","op":"deleting","at":{at}}}"#
    )
    .expect("plant a mark");
}

/// `name`'s in-flight lock file, in an owner-only directory as a delete makes it.
fn lock_of(dir: &Path, name: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt as _;
    let suffix = name.rsplit('.').next().expect("suffix");
    let parent = dir.join("secrets-inflight");
    let made = std::fs::DirBuilder::new().mode(0o700).create(&parent);
    assert!(
        made.is_ok() || parent.is_dir(),
        "fixture: lock dir {made:?}"
    );
    parent.join(format!("{suffix}.lock"))
}

/// The lock held on another thread, as a store call that outlived its delete holds it.
struct Held {
    release: mpsc::Sender<()>,
    handle: std::thread::JoinHandle<()>,
}

fn hold(lock: PathBuf) -> Held {
    let (held_tx, held_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let held = crate::config_persistence::lock::lock_file_blocking(
            &lock,
            "the in-flight lock",
            Instant::now() + Duration::from_secs(30),
        )
        .expect("hold the in-flight lock");
        held_tx.send(()).expect("held");
        let _ = release_rx.recv();
        drop(held);
    });
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the lock is held");
    Held { release, handle }
}

impl Held {
    fn release(self) {
        let _ = self.release.send(());
        self.handle.join().expect("lock holder");
    }
}

/// A save of one plain field: its candidate keeps every other line, so it
/// still names whatever the file names.
async fn save_environment(route: &Route) -> (StatusCode, Value) {
    route
        .save(json!([{"field": "environment", "value": {"set": "prod"}}]))
        .await
}

#[tokio::test]
async fn a_save_naming_a_pending_entry_is_refused_until_the_probe_ends_it() {
    const ROW: &str = "a_save_naming_a_pending_entry_is_refused_until_the_probe_ends_it";
    let (route, name) = named_entry(ROW, "pending-canary").await;
    plant_mark(route.dir.path(), &name);
    let held = hold(lock_of(route.dir.path(), &name));
    let before = route.text();
    let (status, body) = save_environment(&route).await;
    assert_eq!(status, StatusCode::CONFLICT, "{ROW}: {body}");
    assert_eq!(body["error"], "entry_pending", "{ROW}: {body}");
    assert_eq!(body["error_class"], Value::Null, "{ROW}: {body}");
    assert_eq!(route.text(), before, "{ROW}: gateway.yaml changed");
    held.release();
    let (status, body) = save_environment(&route).await;
    assert_eq!(status, StatusCode::OK, "{ROW}: after the call ended {body}");
    let index =
        std::fs::read_to_string(route.dir.path().join("secrets-index.jsonl")).expect("index");
    assert!(
        index.contains(r#""op":"delete_ended""#),
        "{ROW}: the writer's probe wrote no end line:\n{index}"
    );
}

#[tokio::test]
async fn the_listing_shows_a_pending_entry_with_its_age() {
    const ROW: &str = "the_listing_shows_a_pending_entry_with_its_age";
    let (route, name) = unnamed_entry(ROW, "listed-canary").await;
    plant_mark(route.dir.path(), &name);
    let held = hold(lock_of(route.dir.path(), &name));
    let body = listed(ROW, &route).await;
    held.release();
    let entries = body["entries"].as_array().cloned().unwrap_or_default();
    let rows: Vec<&Value> = entries
        .iter()
        .filter(|e| e["name"] == name.as_str())
        .collect();
    assert_eq!(rows.len(), 1, "{ROW}: one row for the entry: {body}");
    let row = rows[0];
    assert_eq!(row["pending"], true, "{ROW}: {body}");
    assert_eq!(row["store"], "files", "{ROW}: {body}");
    let age = row["pending_for_ms"].as_u64().unwrap_or(0);
    assert!(age >= 5_000, "{ROW}: the intent's age: {body}");
    assert_eq!(row["error_class"], Value::Null, "{ROW}: {body}");
}
