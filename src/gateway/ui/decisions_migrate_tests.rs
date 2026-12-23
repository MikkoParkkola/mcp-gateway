// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Migration and repair: a missing or corrupt lock is listed as one item, the
//! candidates the operator may approve are read through their own route, and
//! an accept bound to what was shown creates or replaces the lock.

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request};
use tower::ServiceExt;

use super::super::resolve::Held;
use super::lock::{Bench, LockFile, accept as lock_accept, cap, of_kind};
use super::*;
use crate::control_plane::ApprovalStage;

pub(super) const APPROVER: Held = Held {
    grant: false,
    approve: true,
};
pub(super) const MISSING: &str = "capability_lock_missing";
pub(super) const CORRUPT: &str = "capability_lock_corrupt";

/// Two files to migrate besides the bench's approved `a.yaml`.
pub(super) fn files() -> Vec<(&'static str, String)> {
    vec![
        ("b.yaml", cap("one", "first")),
        ("sub/c.yaml", cap("two", "second")),
    ]
}

pub(super) fn sha(text: &str) -> String {
    crate::hashing::sha256_hex(text.as_bytes())
}

pub(super) fn lock_path(bench: &Bench) -> PathBuf {
    bench.cfg.path().join("capabilities.lock")
}

/// The one listed item of `kind`.
pub(super) async fn item(bench: &Bench, kind: &str) -> Value {
    let body = bench.listed(kind).await;
    let found = of_kind(&body, kind);
    assert_eq!(found.len(), 1, "one {kind} item: {body}");
    found[0].clone()
}

/// The candidates route, through the router as an admin key.
pub(super) async fn candidates(bench: &Bench, id: &str) -> (StatusCode, Value) {
    candidates_as(bench, id, Some("Bearer scoped-key")).await
}

/// The candidates route with the given `authorization` header, if any.
async fn candidates_as(bench: &Bench, id: &str, auth: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(format!("/ui/api/decisions/{id}/candidates"));
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    let request = request.body(Body::empty()).expect("request");
    let response = crate::gateway::router::create_router(Arc::clone(&bench.state))
        .oneshot(request)
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 26)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// MIGRATE.1: no lock lists one upgrade item, and loading wrote no lock.
#[tokio::test]
async fn a_missing_lock_lists_one_upgrade_item_and_loading_writes_none() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    assert_eq!(item["kind"], json!(MISSING), "{item}");
    assert!(!lock_path(&bench).exists(), "loading wrote a lock");
}

/// The list item shows no path, digest or content of any file.
#[tokio::test]
async fn the_upgrade_item_shows_no_path_digest_or_content() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let shown = item(&bench, MISSING).await.to_string();
    let root = bench.root.path().to_str().expect("utf-8 root");
    for hidden in [
        root,
        "b.yaml",
        "sub",
        &sha(&files()[0].1),
        "first",
        "second",
    ] {
        assert!(!shown.contains(hidden), "{hidden} is in {shown}");
    }
}

/// MIGRATE.1: the candidates answer lists every eligible file with its content,
/// and none is preselected.
#[tokio::test]
async fn the_candidates_list_every_eligible_file_with_its_content_and_select_none() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let (status, answer) = candidates(&bench, item["id"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let listed = answer["files"].as_array().expect("a files list");
    assert_eq!(listed.len(), 3, "a.yaml, b.yaml and sub/c.yaml: {answer}");
    let root = bench.root.path().to_str().expect("utf-8 root");
    let mut every = files();
    every.push(("a.yaml", cap("approved", "the approved one")));
    for (path, text) in &every {
        let found = listed
            .iter()
            .find(|file| file["path"] == json!(path))
            .unwrap_or_else(|| panic!("{path} is listed: {answer}"));
        assert_eq!(found["root"], json!(root), "{found}");
        assert_eq!(found["digest"], json!(sha(text)), "{found}");
        assert_eq!(found["content"], json!(text), "{found}");
        assert_eq!(found["selectable"], json!(true), "{found}");
        assert_eq!(found["selected"], json!(false), "preselected: {found}");
        assert!(found["name"].is_string(), "{found}");
        assert!(found.get("pin").is_some(), "the pin status: {found}");
    }
    assert!(answer["snapshot_digest"].is_string(), "{answer}");
    assert_eq!(answer["partial"], json!(false), "{answer}");
}

/// The candidates carry every file's content: a caller with no key, an
/// unknown key, or a key that is not an admin's gets none of it.
#[tokio::test]
async fn the_candidates_are_refused_without_an_admin_key() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let root = bench.root.path().to_str().expect("utf-8 root");
    for auth in [None, Some("Bearer another-key"), Some("Bearer plain-key")] {
        let (status, body) = candidates_as(&bench, id, auth).await;
        assert!(status.is_client_error(), "{auth:?}: {status} {body}");
        let text = body.to_string();
        for hidden in [root, "b.yaml", "first", "second", &sha(&files()[0].1)] {
            assert!(!text.contains(hidden), "{auth:?}: {hidden} in {text}");
        }
    }
}

/// Only the lock's own items have candidates: an unapproved capability's id is
/// not found on this route.
#[tokio::test]
async fn another_kind_of_item_has_no_candidates() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let body = bench.listed("capability_unapproved").await;
    let id = of_kind(&body, "capability_unapproved")[0]["id"]
        .as_str()
        .expect("an id")
        .to_owned();
    let (status, reply) = candidates(&bench, &id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{reply}");
}

/// Files in the config folder that keep a lock's prior state.
pub(super) fn prior_files(bench: &Bench) -> Vec<String> {
    std::fs::read_dir(bench.cfg.path())
        .expect("the config folder")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with("capabilities.lock.prior-"))
        .collect()
}

/// The accept body for `item`, bound to the snapshot `shown` and naming `chosen`.
pub(super) fn accept_of(
    bench: &Bench,
    item: &Value,
    shown: &Value,
    chosen: &[(&str, &str)],
) -> Value {
    let root = bench.root.path().to_str().expect("utf-8 root");
    let files: Vec<Value> = chosen
        .iter()
        .map(|(path, text)| json!({"root": root, "path": path, "digest": sha(text)}))
        .collect();
    json!({
        "action": "accept",
        "reason": "reviewed",
        "scope_digest": item["scope_digest"],
        "snapshot_digest": shown["snapshot_digest"],
        "files": files,
    })
}

/// The typed approval records the governance audit kept, oldest first.
fn approval_records(bench: &Bench) -> Vec<crate::control_plane::CapabilityApprovalRecord> {
    let store = bench.state.control_plane_store.as_ref().expect("a store");
    let mut events: Vec<_> = store
        .read_audit(&crate::control_plane::AuditFilter::new(200))
        .expect("the audit reads")
        .events
        .into_iter()
        .filter(|event| event.action == crate::control_plane::ControlPlaneAction::ApproveServer)
        .filter_map(|event| event.capability_approval)
        .collect();
    events.reverse();
    events
}

/// MIGRATE.2: an accept bound to the shown state creates the lock with exactly
/// the chosen files, and the record says the prior state was `missing`.
#[tokio::test]
async fn a_bound_accept_creates_the_lock_with_exactly_the_chosen_files() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let chosen = [("b.yaml", fixture[0].1.as_str())];
    let (status, reply) = bench
        .resolve_as(APPROVER, id, &accept_of(&bench, &item, &shown, &chosen))
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let text = std::fs::read_to_string(lock_path(&bench)).expect("the lock exists now");
    assert!(
        text.contains("b.yaml") && text.contains(&sha(&fixture[0].1)),
        "{text}"
    );
    assert!(
        !text.contains("sub/c.yaml") && !text.contains("a.yaml"),
        "{text}"
    );
    assert!(prior_files(&bench).is_empty(), "{:?}", prior_files(&bench));
    let records = approval_records(&bench);
    assert_eq!(records.len(), 2, "intent and committed: {records:?}");
    assert_eq!(records[0].stage, ApprovalStage::Intent, "{records:?}");
    assert_eq!(records[1].stage, ApprovalStage::Committed, "{records:?}");
    assert!(records[1].committed_lock_digest.is_some(), "{records:?}");
    assert!(
        records
            .iter()
            .all(|record| record.prior_lock_digest == "missing"),
        "{records:?}"
    );
}

/// MIGRATE.2: no files, or a file the snapshot does not hold, is refused and
/// writes nothing.
#[tokio::test]
async fn an_accept_with_no_files_or_an_unknown_file_is_refused() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let (none, _) = bench
        .resolve_as(APPROVER, id, &accept_of(&bench, &item, &shown, &[]))
        .await;
    let unknown_body = accept_of(&bench, &item, &shown, &[("nope.yaml", "nothing")]);
    let (unknown, _) = bench.resolve_as(APPROVER, id, &unknown_body).await;
    assert!(
        none.is_client_error() && unknown.is_client_error(),
        "{none} {unknown}"
    );
    assert!(!lock_path(&bench).exists());
}

/// MIGRATE.3: any chosen file changed or gone since display refuses the whole
/// accept; no partial lock is left.
#[tokio::test]
async fn a_chosen_file_changed_or_removed_since_display_refuses_the_whole_accept() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let chosen = [
        ("b.yaml", fixture[0].1.as_str()),
        ("sub/c.yaml", fixture[1].1.as_str()),
    ];
    let body = accept_of(&bench, &item, &shown, &chosen);
    std::fs::write(bench.file("b.yaml"), cap("one", "edited since")).expect("edit");
    let (changed, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(changed, StatusCode::CONFLICT, "{reply}");
    std::fs::write(bench.file("b.yaml"), &fixture[0].1).expect("restore");
    std::fs::remove_file(bench.file("sub/c.yaml")).expect("remove");
    let (removed, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(removed, StatusCode::CONFLICT, "{reply}");
    assert!(!lock_path(&bench).exists(), "a partial lock was left");
}

/// MIGRATE.1 and .3: an accept bound to another snapshot than the one the
/// caller was shown is a 409.
#[tokio::test]
async fn an_accept_with_another_snapshot_digest_is_a_conflict() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let mut body = accept_of(&bench, &item, &shown, &[("b.yaml", fixture[0].1.as_str())]);
    body["snapshot_digest"] = json!("0".repeat(64));
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert!(!lock_path(&bench).exists());
}

/// MIGRATE.2: a lock created meanwhile (by hand) gives 409 and stays as it is.
#[tokio::test]
async fn a_concurrent_create_gives_a_conflict_and_the_other_lock_stays() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let body = accept_of(&bench, &item, &shown, &[("b.yaml", fixture[0].1.as_str())]);
    let theirs = "version: 1\nroots: {}\n";
    std::fs::write(lock_path(&bench), theirs).expect("another writer's lock");
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(std::fs::read_to_string(lock_path(&bench)).unwrap(), theirs);
}

/// A retry of a migration is never replayed: another selection under the same
/// scope gets a conflict, not the first one's success; and files named on
/// anything but a migration are refused.
#[tokio::test]
async fn a_migration_retry_is_a_conflict_and_other_items_refuse_files() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let fixture = files();
    let first = accept_of(&bench, &item, &shown, &[("b.yaml", fixture[0].1.as_str())]);
    let (status, reply) = bench.resolve_as(APPROVER, id, &first).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let other = accept_of(
        &bench,
        &item,
        &shown,
        &[("sub/c.yaml", fixture[1].1.as_str())],
    );
    let (status, reply) = bench.resolve_as(APPROVER, id, &other).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    let bare =
        json!({"action": "accept", "reason": "reviewed", "scope_digest": item["scope_digest"]});
    let (status, reply) = bench.resolve_as(APPROVER, id, &bare).await;
    assert_eq!(status, StatusCode::CONFLICT, "no selection: {reply}");
    let plain = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let listed = plain.listed("capability_unapproved").await;
    let unapproved = &of_kind(&listed, "capability_unapproved")[0];
    let mut body = lock_accept(unapproved);
    body["files"] = json!([]);
    let (status, reply) = plain
        .resolve_as(APPROVER, unapproved["id"].as_str().unwrap(), &body)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
}

pub(super) const BROKEN: &str = "version: [this is: not a lock";

/// MIGRATE.2 and .4: a corrupt lock is listed as a repair, replaced only by an
/// accept bound to its bytes, and its bytes are kept in a prior-state file the
/// record names by operation and digest.
#[tokio::test]
async fn a_corrupt_lock_is_repaired_by_a_bound_accept_and_its_bytes_are_kept() {
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(BROKEN.as_bytes().to_vec())).await;
    let item = item(&bench, CORRUPT).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let body = accept_of(&bench, &item, &shown, &[("b.yaml", files()[0].1.as_str())]);
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let text = std::fs::read_to_string(lock_path(&bench)).expect("the lock");
    assert!(
        text.contains("b.yaml") && !text.contains("not a lock"),
        "{text}"
    );
    let kept = prior_files(&bench);
    assert_eq!(kept.len(), 1, "{kept:?}");
    let record = approval_records(&bench).pop().expect("a record");
    assert_eq!(
        kept[0],
        format!("capabilities.lock.prior-{}", record.operation_id)
    );
    assert_eq!(record.prior_lock_digest, sha(BROKEN));
    let bytes = std::fs::read(bench.cfg.path().join(&kept[0])).expect("the prior bytes");
    assert_eq!(bytes, BROKEN.as_bytes());
}

/// The prior-state file is owner-only from its creation (unix modes).
#[cfg(unix)]
#[tokio::test]
async fn the_prior_state_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(BROKEN.as_bytes().to_vec())).await;
    let item = item(&bench, CORRUPT).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let body = accept_of(&bench, &item, &shown, &[("b.yaml", files()[0].1.as_str())]);
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let kept = prior_files(&bench);
    let mode = std::fs::metadata(bench.cfg.path().join(&kept[0]))
        .expect("the prior file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
}

/// MIGRATE.2: a corrupt lock changed since it was shown refuses the accept,
/// and nothing is kept or replaced.
#[tokio::test]
async fn a_corrupt_lock_changed_since_display_is_a_conflict() {
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(BROKEN.as_bytes().to_vec())).await;
    let item = item(&bench, CORRUPT).await;
    let id = item["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let body = accept_of(&bench, &item, &shown, &[("b.yaml", files()[0].1.as_str())]);
    std::fs::write(lock_path(&bench), "version: [edited by hand").expect("a hand edit");
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(
        std::fs::read_to_string(lock_path(&bench)).unwrap(),
        "version: [edited by hand"
    );
    assert!(prior_files(&bench).is_empty());
}

/// MIGRATE.4: the gateway never removes a prior-state file: a second repair
/// leaves the first one.
#[tokio::test]
async fn a_later_accept_leaves_the_prior_state_file() {
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(BROKEN.as_bytes().to_vec())).await;
    for round in 0..2 {
        let item = item(&bench, CORRUPT).await;
        let id = item["id"].as_str().unwrap();
        let (_, shown) = candidates(&bench, id).await;
        let body = accept_of(&bench, &item, &shown, &[("b.yaml", files()[0].1.as_str())]);
        let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
        assert_eq!(status, StatusCode::OK, "round {round}: {reply}");
        std::fs::write(lock_path(&bench), format!("version: [broken again {round}"))
            .expect("break it again");
        bench.backend.refresh_lock().await;
    }
    assert_eq!(prior_files(&bench).len(), 2, "{:?}", prior_files(&bench));
}

/// MIGRATE.4: an oversized lock is not repaired in the app: listed as unusable,
/// its accept refused with guidance, the lock and the folder untouched.
#[tokio::test]
async fn an_oversized_lock_is_refused_with_guidance_and_nothing_is_written() {
    let big = vec![b'x'; (4 << 20) + 1];
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(big.clone())).await;
    let item = item(&bench, "capability_lock_unusable").await;
    let id = item["id"].as_str().unwrap();
    let body =
        json!({"action": "accept", "reason": "reviewed", "scope_digest": item["scope_digest"]});
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    assert!(
        reply["message"]
            .as_str()
            .unwrap_or_default()
            .contains("4 MiB"),
        "{reply}"
    );
    assert_eq!(std::fs::read(lock_path(&bench)).unwrap(), big);
    assert!(prior_files(&bench).is_empty());
}

/// MIGRATE.4 (scope): a misplaced lock (here the config file itself, by a second
/// name) offers relocation only: its accept is refused and names the place the
/// lock must live; nothing is written.
#[cfg(unix)]
#[tokio::test]
async fn a_misplaced_lock_offers_relocation_only() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    std::fs::hard_link(bench.cfg.path().join("gateway.yaml"), lock_path(&bench))
        .expect("the config under the lock's name");
    bench.backend.refresh_lock().await;
    let item = item(&bench, "capability_lock_misplaced").await;
    let id = item["id"].as_str().unwrap();
    let body =
        json!({"action": "accept", "reason": "reviewed", "scope_digest": item["scope_digest"]});
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    assert!(
        reply["message"]
            .as_str()
            .unwrap_or_default()
            .contains("capabilities.lock"),
        "{reply}"
    );
    assert!(prior_files(&bench).is_empty());
}

/// A repair is used once too: after it committed and the corrupt bytes were
/// put back by hand, the repair item reopens under its id, and a delayed copy
/// of the first accept is refused as changed; the restored bytes stay. Fails
/// if `migrate::accept` hands the migration writer no confirmation
/// (`confirmed: None`), so the writer neither checks nor advances the epoch.
#[tokio::test]
async fn a_replayed_repair_after_a_hand_restore_writes_nothing() {
    let bench = Bench::start_with_lock(&files(), LockFile::Bytes(BROKEN.as_bytes().to_vec())).await;
    let first = item(&bench, CORRUPT).await;
    let id = first["id"].as_str().unwrap();
    let (_, shown) = candidates(&bench, id).await;
    let body = accept_of(&bench, &first, &shown, &[("b.yaml", files()[0].1.as_str())]);
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    std::fs::write(lock_path(&bench), BROKEN).expect("the corrupt bytes back");
    bench.backend.refresh_lock().await;
    served_when(&bench.state, |listed| {
        of_kind(listed, CORRUPT)
            .iter()
            .any(|again| again["id"] == first["id"])
    })
    .await;
    let (status, reply) = bench.resolve_as(APPROVER, id, &body).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    let text = std::fs::read_to_string(lock_path(&bench)).expect("the lock");
    assert_eq!(text, BROKEN, "the restored bytes stay");
    assert_eq!(prior_files(&bench).len(), 1, "{:?}", prior_files(&bench));
}
