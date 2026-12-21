// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The documented rollback of a lock migration or repair, followed to the
//! letter: the steps in the committed audit record are read from the record,
//! done by hand on the files, the gateway is started again over the same
//! folders, and what it serves and lists is what it did before the accept.

use super::lock::{Bench, LockFile};
use super::migrate::{
    APPROVER, BROKEN, CORRUPT, MISSING, accept_of, candidates, files, item, lock_path, prior_files,
};
use super::*;
use crate::capability::{CapabilityBackend, CapabilityExecutor};
use crate::control_plane::{
    ApprovalStage, AuditFilter, ControlPlaneAction, ControlPlaneAuditEvent,
};
use crate::decisions::FindingKind;

/// The committed audit event of the one accept the bench has seen.
fn committed_event(bench: &Bench) -> ControlPlaneAuditEvent {
    let store = bench.state.control_plane_store.as_ref().expect("a store");
    store
        .read_audit(&AuditFilter::new(200))
        .expect("the audit reads")
        .events
        .into_iter()
        .find(|event| {
            event.action == ControlPlaneAction::ApproveServer
                && event
                    .capability_approval
                    .as_ref()
                    .is_some_and(|record| record.stage == ApprovalStage::Committed)
        })
        .expect("a committed approval event")
}

/// A gateway started again over the bench's folders: a new backend, which
/// holds no lock until it reads the one on disk.
async fn started_again(bench: &Bench) -> CapabilityBackend {
    let backend = CapabilityBackend::new("locked", Arc::new(CapabilityExecutor::new()))
        .with_config_path(bench.cfg.path().join("gateway.yaml"));
    backend.register_directories(&[bench.root.path().to_str().expect("utf-8 root").to_owned()]);
    backend.reload().await.expect("loads");
    backend
}

/// The capability names a backend serves, in order.
fn served(backend: &CapabilityBackend) -> Vec<String> {
    let mut names: Vec<String> = backend
        .list_capabilities()
        .into_iter()
        .map(|capability| capability.name)
        .collect();
    names.sort();
    names
}

/// The kinds of lock-level finding a backend holds.
fn lock_findings(backend: &CapabilityBackend) -> Vec<FindingKind> {
    backend
        .held_lock_files()
        .into_iter()
        .map(|found| found.kind)
        .filter(|kind| kind.about_the_lock())
        .collect()
}

/// The bytes of every capability file under the bench's root, by path.
fn root_bytes(bench: &Bench) -> Vec<(&'static str, Vec<u8>)> {
    ["a.yaml", "b.yaml", "sub/c.yaml"]
        .into_iter()
        .map(|path| {
            (
                path,
                std::fs::read(bench.file(path)).expect("a capability file"),
            )
        })
        .collect()
}

/// The condition both documented rollbacks open with.
const CONDITION: &str =
    "stop the gateway; if capabilities.lock still has the digest the committed record names, ";

/// The sequence both documented rollbacks close with.
const RESTART: &str =
    ", otherwise it was edited since and is yours to judge; then start the gateway";

/// The lock's bytes still have the digest the committed record names.
fn holds_the_committed_digest(bench: &Bench, event: &ControlPlaneAuditEvent) -> bool {
    let record = event
        .capability_approval
        .as_ref()
        .expect("the typed record");
    let on_disk = std::fs::read(lock_path(bench)).expect("the lock");
    record.committed_lock_digest.as_deref() == Some(crate::hashing::sha256_hex(&on_disk).as_str())
}

/// MIGRATE.4: after a repair, the documented steps (the digest condition, then
/// the kept copy back in place) return the lock to the corrupt bytes, and a
/// gateway started again holds no lock, serves what it served and lists the
/// repair again.
#[tokio::test]
async fn the_documented_repair_rollback_restores_the_corrupt_lock_and_what_is_served() {
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(BROKEN.as_bytes().to_vec())).await;
    let before = served(&bench.backend);
    let files_before = root_bytes(&bench);
    let listed = item(&bench, CORRUPT).await;
    assert!(bench.backend.lock_in_force().is_none(), "no lock in force");
    assert_eq!(
        lock_findings(&bench.backend),
        vec![FindingKind::LockCorrupt]
    );
    let id = listed["id"].as_str().expect("an id");
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let chosen = [("b.yaml", fixture[0].1.as_str())];
    let (status, reply) = bench
        .resolve_as(APPROVER, id, &accept_of(&bench, &listed, &shown, &chosen))
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(bench.backend.lock_in_force().is_some(), "the repaired lock");
    assert!(
        lock_findings(&bench.backend).is_empty(),
        "the repair is done"
    );

    let event = committed_event(&bench);
    let operation = &event
        .capability_approval
        .as_ref()
        .expect("a record")
        .operation_id;
    let kept = format!("capabilities.lock.prior-{operation}");
    let expected = format!("{CONDITION}replace it with the kept copy {kept}{RESTART}");
    assert_eq!(event.rollback.step, expected, "the documented steps");
    assert!(
        holds_the_committed_digest(&bench, &event),
        "the condition holds"
    );
    std::fs::copy(bench.cfg.path().join(&kept), lock_path(&bench)).expect("the kept copy back");

    let again = started_again(&bench).await;
    assert_eq!(
        std::fs::read(lock_path(&bench)).expect("the lock"),
        BROKEN.as_bytes(),
        "the lock is the corrupt lock it was"
    );
    assert_eq!(
        prior_files(&bench),
        vec![kept.clone()],
        "the kept copy stays"
    );
    assert_eq!(
        std::fs::read(bench.cfg.path().join(&kept)).expect("the kept copy"),
        BROKEN.as_bytes(),
        "the kept copy still holds the corrupt bytes"
    );
    assert_eq!(root_bytes(&bench), files_before, "the capability files");
    assert!(again.lock_in_force().is_none(), "no lock in force again");
    assert_eq!(served(&again), before, "the same catalogue is served");
    assert_eq!(lock_findings(&again), vec![FindingKind::LockCorrupt]);
}

/// MIGRATE.4: after a migration, the documented steps (the digest condition,
/// then removing the new lock) return the install to no lock, and a gateway
/// started again holds no lock, serves what it served and lists the upgrade
/// again.
#[tokio::test]
async fn the_documented_migration_rollback_returns_to_no_lock_and_what_is_served() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let before = served(&bench.backend);
    let files_before = root_bytes(&bench);
    let listed = item(&bench, MISSING).await;
    assert!(bench.backend.lock_in_force().is_none(), "no lock in force");
    assert_eq!(
        lock_findings(&bench.backend),
        vec![FindingKind::LockMissing]
    );
    let id = listed["id"].as_str().expect("an id");
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let chosen = [("b.yaml", fixture[0].1.as_str())];
    let (status, reply) = bench
        .resolve_as(APPROVER, id, &accept_of(&bench, &listed, &shown, &chosen))
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(bench.backend.lock_in_force().is_some(), "the new lock");
    assert!(
        lock_findings(&bench.backend).is_empty(),
        "the upgrade is done"
    );

    let event = committed_event(&bench);
    let expected = format!("{CONDITION}remove it to return to no lock{RESTART}");
    assert_eq!(event.rollback.step, expected, "the documented steps");
    assert!(
        holds_the_committed_digest(&bench, &event),
        "the condition holds"
    );
    std::fs::remove_file(lock_path(&bench)).expect("the new lock removed");

    let again = started_again(&bench).await;
    assert!(!lock_path(&bench).exists(), "no lock on disk");
    assert!(prior_files(&bench).is_empty(), "a migration keeps no copy");
    assert_eq!(root_bytes(&bench), files_before, "the capability files");
    assert!(again.lock_in_force().is_none(), "no lock in force again");
    assert_eq!(served(&again), before, "the same catalogue is served");
    assert_eq!(lock_findings(&again), vec![FindingKind::LockMissing]);
}
