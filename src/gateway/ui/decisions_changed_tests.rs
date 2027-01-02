// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Accepting a changed, shadowing or not-loadable item: a changed item
//! replaces its entry under the same checks as an add, a shadowing one says
//! what to do, a not-loadable one says why nothing was written.

use super::accept::{APPROVER, approval_events, entries, lock_text};
use super::lock::{
    Bench, CHANGED, LockFile, NEW, NOT_LOADABLE, SHADOWS, accept, cap, first_of, of_kind,
};
use super::*;
use crate::control_plane::{ApprovalStage, CapabilityApprovalRecord};

/// The text `a.yaml` is approved at.
fn approved_text() -> String {
    cap("approved", "the approved one")
}

fn digest(text: &str) -> String {
    crate::hashing::sha256_hex(text.as_bytes())
}

fn id(item: &Value) -> &str {
    item["id"].as_str().expect("an id")
}

/// The changed item of `a.yaml` after it was edited to `text` and scanned.
async fn changed(bench: &Bench, text: &str) -> Value {
    std::fs::write(bench.file("a.yaml"), text).expect("edit");
    bench.backend.detect_rug_pulls().await;
    first_of(&bench.listed(CHANGED).await, CHANGED)
}

/// An accept of `item` by an approver, with the scope digest it was listed at.
pub(super) async fn accepted(bench: &Bench, item: &Value) -> (StatusCode, Value) {
    bench.resolve_as(APPROVER, id(item), &accept(item)).await
}

/// The typed approval records the audit kept, oldest first.
fn typed(bench: &Bench) -> Vec<CapabilityApprovalRecord> {
    approval_events(bench)
        .iter()
        .filter_map(|event| event.capability_approval.clone())
        .collect()
}

/// How many committed approval records the audit holds.
fn committed(bench: &Bench) -> usize {
    typed(bench)
        .iter()
        .filter(|record| record.stage == ApprovalStage::Committed)
        .count()
}

/// ACCEPT.9: accepting a changed item replaces the entry at its key with the
/// digest of the bytes shown: one entry replaced, none added, the audit
/// intent names the prior entry, the next load serves the new bytes and the
/// item is gone from the list read right after the answer.
#[tokio::test]
async fn accepting_a_changed_item_replaces_its_entry() {
    let bench = Bench::start(&[], &[]).await;
    let edited = cap("approved", "reviewed edit");
    let item = changed(&bench, &edited).await;
    let before = entries(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let text = lock_text(&bench);
    assert_eq!(entries(&bench), before, "replaced, not added: {text}");
    // The key kept: the line of `a.yaml` holds the confirmed digest and the
    // old one is nowhere in the lock.
    let line = text
        .lines()
        .find(|line| line.contains("a.yaml"))
        .unwrap_or_default();
    assert!(line.contains(&digest(&edited)), "{text}");
    assert!(!text.contains(&digest(&approved_text())), "{text}");
    assert_eq!(text.matches("a.yaml").count(), 1, "{text}");
    let (_, body) = get(&bench.state, true).await;
    assert!(
        of_kind(&body, CHANGED).is_empty(),
        "no item before the next tick: {body}"
    );
    let records = typed(&bench);
    let intent = records
        .iter()
        .find(|record| record.stage == ApprovalStage::Intent)
        .expect("an intent record");
    assert_eq!(
        intent
            .prior_entry
            .as_ref()
            .map(|entry| entry.sha256.clone()),
        Some(digest(&approved_text())),
        "the intent names the entry replaced"
    );
    assert_eq!(committed(&bench), 1, "one committed record");
    let served = bench
        .backend
        .list_capabilities()
        .into_iter()
        .find(|capability| capability.name == "approved")
        .map(|capability| capability.description);
    assert_eq!(served.as_deref(), Some("reviewed edit"));
}

/// The audit's rollback for a replace restores the prior entry; it does not
/// tell the operator to remove one.
#[tokio::test]
async fn the_rollback_text_of_a_replace_restores_the_prior_entry() {
    let bench = Bench::start(&[], &[]).await;
    let item = changed(&bench, &cap("approved", "reviewed edit")).await;
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let events = approval_events(&bench);
    assert!(
        events
            .iter()
            .any(|event| event.rollback.step.contains("prior entry")),
        "a rollback that restores the prior entry"
    );
    assert!(
        events
            .iter()
            .all(|event| !event.rollback.summary.contains("remove the approved entry")),
        "no rollback that removes the entry"
    );
}

/// The lock moved after the item was listed (a hand edit): a conflict, the
/// edit is kept and nothing is committed.
#[tokio::test]
async fn a_changed_accept_after_the_lock_moved_is_a_conflict() {
    let bench = Bench::start(&[], &[]).await;
    let item = changed(&bench, &cap("approved", "reviewed edit")).await;
    let edited = format!("{}# hand edit\n", lock_text(&bench));
    std::fs::write(bench.cfg.path().join("capabilities.lock"), &edited).expect("edit");
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), edited);
    assert_eq!(committed(&bench), 0);
}

/// The file moved again after the item was listed: a conflict, nothing written.
#[tokio::test]
async fn a_changed_accept_after_the_file_moved_again_is_a_conflict() {
    let bench = Bench::start(&[], &[]).await;
    let item = changed(&bench, &cap("approved", "reviewed edit")).await;
    let kept = lock_text(&bench);
    std::fs::write(bench.file("a.yaml"), cap("approved", "moved again")).expect("edit");
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert_eq!(committed(&bench), 0);
}

/// The edited file declares a name another entry holds: a conflict on the
/// name, nothing written.
#[tokio::test]
async fn a_changed_accept_for_a_name_another_entry_holds_is_a_conflict() {
    let bench = Bench::start(&[("b.yaml", cap("other", "held"))], &[("b.yaml", "other")]).await;
    let item = changed(&bench, &cap("other", "takes the name")).await;
    let kept = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("name_taken")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert_eq!(committed(&bench), 0);
}

/// Changed bytes that do not parse as a capability: the not-loadable answer,
/// nothing written, no committed event.
#[tokio::test]
async fn a_changed_accept_of_unparseable_bytes_writes_nothing() {
    let bench = Bench::start(&[], &[]).await;
    let item = changed(&bench, "name: broken\n  : [unclosed").await;
    let kept = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_loadable")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert_eq!(committed(&bench), 0);
}

/// A shadowing item's accept says what to do: its name is reserved by another
/// file (409 `name_taken`), nothing is written, no event is recorded, and the
/// answer shows no path and no digest.
#[tokio::test]
async fn accepting_a_shadowing_item_says_what_to_do() {
    let impostor = cap("approved", "an impostor");
    let bench = Bench::start(&[("s.yaml", impostor.clone())], &[]).await;
    let item = first_of(&bench.listed(SHADOWS).await, SHADOWS);
    let kept = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("name_taken")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert!(approval_events(&bench).is_empty());
    // The warning stays: the approved file an alias may duplicate is never
    // the one to delete.
    assert!(
        reply["message"]
            .as_str()
            .is_some_and(|text| text.contains("never the approved file")),
        "{reply}"
    );
    let text = reply.to_string();
    for secret in [
        bench.root.path().to_string_lossy().into_owned(),
        "s.yaml".to_owned(),
        digest(&impostor),
    ] {
        assert!(!text.contains(&secret), "{secret} in {text}");
    }
}

/// An approved file the loader rejects is listed as not loadable; its accept
/// names the problem and writes nothing.
#[tokio::test]
async fn accepting_a_not_loadable_item_says_what_to_do() {
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("x.yaml", broken)], &[("x.yaml", "broken")]).await;
    let item = first_of(&bench.listed(NOT_LOADABLE).await, NOT_LOADABLE);
    let kept = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_loadable")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert!(approval_events(&bench).is_empty());
}

/// Bytes that parse but that the loader refuses (a hyphen in the name): the
/// accept commits, the next load lists the file as not loadable, no change
/// item is left, and nothing is served for it, neither the new name nor the
/// old one.
#[tokio::test]
async fn a_replace_of_bytes_the_loader_refuses_commits_and_is_never_served() {
    let bench = Bench::start(&[], &[]).await;
    let refused = cap("bad-name", "parses, does not load");
    let item = changed(&bench, &refused).await;
    let before = entries(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["reloaded"], json!(true), "{reply}");
    let text = lock_text(&bench);
    assert_eq!(entries(&bench), before, "replaced, not added: {text}");
    let line = text
        .lines()
        .find(|line| line.contains("a.yaml"))
        .unwrap_or_default();
    assert!(line.contains(&digest(&refused)), "{text}");
    // The answer's own refresh publishes both changes: read at once.
    let (_, listed) = get(&bench.state, true).await;
    assert_eq!(of_kind(&listed, NOT_LOADABLE).len(), 1, "{listed}");
    assert!(of_kind(&listed, CHANGED).is_empty(), "{listed}");
    assert!(!bench.backend.has_capability("bad-name"));
    assert!(!bench.backend.has_capability("approved"));
}

/// A file the lock does not list that parses but that the loader refuses (a
/// hyphen in the name) is listed as not loadable too; its accept names the
/// problem and writes nothing.
#[tokio::test]
async fn accepting_an_unlisted_file_the_loader_refuses_says_why() {
    let refused = cap("bad-name", "unlisted and refused");
    let bench = Bench::start(&[("y.yaml", refused)], &[]).await;
    let item = first_of(&bench.listed(NOT_LOADABLE).await, NOT_LOADABLE);
    let kept = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_loadable")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert!(approval_events(&bench).is_empty());
}

/// Two files the lock does not list and that do not parse: one item each,
/// told apart by a masked name made from the file, with nothing of the path
/// or the content. Fails if such a file leaves no finding.
#[tokio::test]
async fn unlisted_files_that_do_not_parse_are_each_listed_as_not_loadable() {
    let broken = || "name: sentinel\n  : [unclosed".to_owned();
    let files = [("y.yaml", broken()), ("z.yaml", broken())];
    let bench = Bench::start(&files, &[]).await;
    let body = bench.listed(NOT_LOADABLE).await;
    let items = of_kind(&body, NOT_LOADABLE);
    assert_eq!(items.len(), 2, "{body}");
    assert_ne!(items[0]["tool"], items[1]["tool"], "{body}");
    let text = body.to_string();
    for hidden in ["sentinel", "unclosed", "y.yaml", "z.yaml"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
}

/// The accept of such an item says the file does not load, and writes nothing.
#[tokio::test]
async fn accepting_an_unlisted_file_that_does_not_parse_says_not_loadable() {
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("y.yaml", broken)], &[]).await;
    let item = first_of(&bench.listed(NOT_LOADABLE).await, NOT_LOADABLE);
    let kept = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_loadable")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert!(approval_events(&bench).is_empty());
}

/// A confirmation taken before the lock moved fails after the item was
/// published again: the scope digest names the lock it was judged against.
#[tokio::test]
async fn an_old_changed_confirmation_fails_after_the_lock_entry_moved() {
    let bench = Bench::start(&[], &[]).await;
    let item = changed(&bench, &cap("approved", "reviewed edit")).await;
    let old = item["scope_digest"].as_str().expect("a digest").to_owned();
    let edited = format!("{}# hand edit\n", lock_text(&bench));
    std::fs::write(bench.cfg.path().join("capabilities.lock"), &edited).expect("edit");
    served_when(&bench.state, |body| {
        of_kind(body, CHANGED)
            .first()
            .is_some_and(|item| item["scope_digest"] != old.as_str())
    })
    .await;
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), edited);
}

/// A lock the gateway cannot write: a replace is refused with no line to add
/// (the key exists; a line to add would be wrong).
#[tokio::test]
async fn a_replace_refusal_never_offers_a_line_to_add() {
    let bench = Bench::start(&[], &[]).await;
    let item = changed(&bench, &cap("approved", "reviewed edit")).await;
    let lock = bench.cfg.path().join("capabilities.lock");
    let mut mode = std::fs::metadata(&lock).expect("the lock").permissions();
    mode.set_readonly(true);
    std::fs::set_permissions(&lock, mode.clone()).expect("read-only");
    let (status, reply) = accepted(&bench, &item).await;
    #[allow(
        clippy::permissions_set_readonly_false,
        reason = "a row restores its fixture"
    )]
    mode.set_readonly(false);
    std::fs::set_permissions(&lock, mode).expect("writable again");
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("lock_not_writable")),
        "{reply}"
    );
    assert!(reply.get("entry_to_add").is_none(), "{reply}");
}

/// A pin mismatch (no lock at all) keeps the old answer: the lock-state items
/// are the way in there.
#[tokio::test]
async fn a_pin_mismatch_changed_item_keeps_not_available_yet() {
    let bench = Bench::start_with_lock(&[], LockFile::Absent).await;
    let pinned = format!("{}sha256: {}\n", cap("approved", "pinned"), "0".repeat(64));
    let item = changed(&bench, &pinned).await;
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_available_yet")),
        "{reply}"
    );
}

/// A lock text over `root` listing each (path, bytes, name) as an entry.
fn lock_over(root: &str, entries: &[(&str, String, &str)]) -> String {
    use std::fmt::Write as _;
    let mut text = format!(
        "version: 1\nroots:\n  {}:\n",
        crate::yaml::double_quoted(root)
    );
    for (path, bytes, name) in entries {
        writeln!(
            text,
            "    \"{path}\": {{sha256: \"{}\", name: {name}}}",
            digest(bytes)
        )
        .expect("a string takes the write");
    }
    text
}

/// The last load held a file as shadowing; a hand-edited lock now lists it at
/// other bytes under another name, with no reload yet. The scan finds a
/// mismatch: one changed item, and the older shadowing item gives way.
#[tokio::test]
async fn a_fresh_mismatch_replaces_a_held_shadowing_finding_for_the_file() {
    let bench = Bench::start(&[("s.yaml", cap("approved", "an impostor"))], &[]).await;
    bench.listed(SHADOWS).await;
    let root = bench.root.path().to_string_lossy().into_owned();
    let entries = [
        ("a.yaml", approved_text(), "approved"),
        ("s.yaml", cap("other", "bytes the lock lists"), "other"),
    ];
    let lock_file = bench.cfg.path().join("capabilities.lock");
    std::fs::write(lock_file, lock_over(&root, &entries)).expect("a new lock");
    bench.backend.detect_rug_pulls().await;
    let listed = bench.listed(CHANGED).await;
    let counts = (
        listed["decisions"].as_array().map_or(0, Vec::len),
        of_kind(&listed, CHANGED).len(),
        of_kind(&listed, SHADOWS).len(),
    );
    assert_eq!(counts, (1, 1, 0), "{listed}");
}

/// A change whose verdict is shadowing, with no held shadowing finding for the
/// file, still gets the shadowing answer, not the generic one.
#[tokio::test]
async fn a_shadowing_change_without_a_held_finding_says_name_taken() {
    let bench = Bench::start(&[("s.yaml", cap("other", "unlisted"))], &[]).await;
    bench.listed(NEW).await;
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n    \"z.yaml\": {{sha256: \"{}\", name: other}}\n",
        crate::yaml::double_quoted(&root),
        digest(&approved_text()),
        digest(&cap("other", "z")),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    bench.backend.detect_rug_pulls().await;
    let item = first_of(&bench.listed(CHANGED).await, CHANGED);
    // The case under test: the held list holds no shadowing finding at all.
    assert!(
        bench
            .backend
            .held_lock_files()
            .iter()
            .all(|found| found.kind != crate::decisions::FindingKind::Shadowing),
        "a held shadowing finding would answer instead"
    );
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("name_taken")),
        "{reply}"
    );
}

/// Put the lock back to `bytes` by hand, let the gateway read it as its file
/// watcher would, and wait until `item` is listed again under its own id.
async fn reopened(bench: &Bench, bytes: &str, item: &Value) -> Value {
    std::fs::write(bench.cfg.path().join("capabilities.lock"), bytes).expect("restore");
    bench.backend.refresh_lock().await;
    bench.backend.reload().await.expect("reloads");
    bench.backend.detect_rug_pulls().await;
    let kind = item["kind"].as_str().expect("a kind");
    let same = |body: &Value| -> Option<Value> {
        of_kind(body, kind)
            .into_iter()
            .find(|listed| listed["id"] == item["id"])
            .cloned()
    };
    let body = served_when(&bench.state, |body| same(body).is_some()).await;
    same(&body).expect("listed again")
}

/// An accept is used once. After it committed, a hand restore of the lock to
/// the bytes it was confirmed against reopens the same item; a delayed copy of
/// the first request is refused as changed and writes nothing. Fails if the
/// commit count is dropped from the parts of `lock_findings`' scope digest.
#[tokio::test]
async fn a_replayed_add_after_a_hand_restore_of_the_lock_writes_nothing() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    let before = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    reopened(&bench, &before, &item).await;
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), before, "no entry written");
    assert_eq!(committed(&bench), 1, "one committed record");
}

/// The same for a replace: the delayed copy of a changed item's accept, after
/// the lock was put back by hand, is refused and the lock keeps the old entry.
/// Fails if the lock epoch is dropped from the parts of
/// `changed_capabilities`' scope digest.
#[tokio::test]
async fn a_replayed_replace_after_a_hand_restore_of_the_lock_writes_nothing() {
    let bench = Bench::start(&[], &[]).await;
    let before = lock_text(&bench);
    let item = changed(&bench, &cap("approved", "reviewed edit")).await;
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    reopened(&bench, &before, &item).await;
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), before, "the old entry kept");
    assert_eq!(committed(&bench), 1, "one committed record");
}

/// The control: the reopened item, accepted with the digest it is listed at
/// now, is written again. Fails if a resolve refuses every capability id it
/// resolved before (`if decisions.recorded_kind(id).is_some()` returning
/// `already_resolved()` in `resolve_capability`).
#[tokio::test]
async fn a_fresh_accept_of_the_reopened_item_is_written() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    let before = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let fresh = reopened(&bench, &before, &item).await;
    let (status, reply) = accepted(&bench, &fresh).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let text = lock_text(&bench);
    assert!(text.contains("b.yaml"), "{text}");
    assert_eq!(committed(&bench), 2, "two committed records");
}

/// Store calls a gated row does not hold, handed to the store it wraps.
macro_rules! handed_on {
    ($($call:ident($($arg:ident: $kind:ty),*) -> $out:ty;)*) => {
        $(fn $call(&self, $($arg: $kind),*) -> $out { self.inner.$call($($arg),*) })*
    };
}

/// A governance store that holds the first committed approval record until
/// the row lets it go: the writer has renamed the lock by then and still
/// holds the sidecar.
struct Gated {
    inner: Arc<dyn crate::control_plane::ControlPlaneStore>,
    reached: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    go: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl crate::control_plane::ControlPlaneStore for Gated {
    handed_on! {
        list_grants() -> crate::control_plane::StoreResult<Vec<crate::control_plane::ControlPlaneGrant>>;
        get_grant(id: &str) -> crate::control_plane::StoreResult<Option<crate::control_plane::ControlPlaneGrant>>;
        put_grant(grant: crate::control_plane::ControlPlaneGrant) -> crate::control_plane::StoreResult<()>;
        delete_grant(id: &str) -> crate::control_plane::StoreResult<()>;
        list_policies() -> crate::control_plane::StoreResult<Vec<crate::control_plane::ControlPlanePolicy>>;
        get_policy(id: &str) -> crate::control_plane::StoreResult<Option<crate::control_plane::ControlPlanePolicy>>;
        put_policy(policy: crate::control_plane::ControlPlanePolicy) -> crate::control_plane::StoreResult<()>;
        delete_policy(id: &str) -> crate::control_plane::StoreResult<()>;
        read_audit(filter: &crate::control_plane::AuditFilter) -> crate::control_plane::StoreResult<crate::control_plane::AuditPage>;
    }

    fn append_audit(
        &self,
        event: &crate::control_plane::ControlPlaneAuditEvent,
    ) -> crate::control_plane::StoreResult<()> {
        let first = event
            .event_id
            .ends_with("-committed")
            .then(|| self.reached.lock().expect("the gate").take())
            .flatten();
        if let Some(reached) = first {
            let _ = reached.send(());
            // The row's own bound: it sends `go` or drops the sender.
            let _ = self.go.lock().expect("the gate").recv();
        }
        self.inner.append_audit(event)
    }
}

/// A governance store that panics on the first committed approval record:
/// the writer has renamed the lock by then, so the panic lands after it.
struct PanicsOnCommit {
    inner: Arc<dyn crate::control_plane::ControlPlaneStore>,
    armed: std::sync::atomic::AtomicBool,
}

impl crate::control_plane::ControlPlaneStore for PanicsOnCommit {
    handed_on! {
        list_grants() -> crate::control_plane::StoreResult<Vec<crate::control_plane::ControlPlaneGrant>>;
        get_grant(id: &str) -> crate::control_plane::StoreResult<Option<crate::control_plane::ControlPlaneGrant>>;
        put_grant(grant: crate::control_plane::ControlPlaneGrant) -> crate::control_plane::StoreResult<()>;
        delete_grant(id: &str) -> crate::control_plane::StoreResult<()>;
        list_policies() -> crate::control_plane::StoreResult<Vec<crate::control_plane::ControlPlanePolicy>>;
        get_policy(id: &str) -> crate::control_plane::StoreResult<Option<crate::control_plane::ControlPlanePolicy>>;
        put_policy(policy: crate::control_plane::ControlPlanePolicy) -> crate::control_plane::StoreResult<()>;
        delete_policy(id: &str) -> crate::control_plane::StoreResult<()>;
        read_audit(filter: &crate::control_plane::AuditFilter) -> crate::control_plane::StoreResult<crate::control_plane::AuditPage>;
    }

    fn append_audit(
        &self,
        event: &crate::control_plane::ControlPlaneAuditEvent,
    ) -> crate::control_plane::StoreResult<()> {
        let commit = event.event_id.ends_with("-committed");
        let planted = commit && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!planted, "the committed record cannot be appended");
        self.inner.append_audit(event)
    }
}

/// A bench over the files `extra` (listed as `listed` says) whose first
/// committed approval record panics.
pub(super) async fn panicking_on_commit(
    extra: &[(&str, String)],
    listed: &[(&str, &str)],
) -> Bench {
    Bench::start_over(extra, listed, |inner| {
        Arc::new(PanicsOnCommit {
            inner,
            armed: std::sync::atomic::AtomicBool::new(true),
        })
    })
    .await
}

/// A bench over `b.yaml` whose first committed record waits at the gate; the
/// receiver fires when a write reaches it, the sender lets it go.
async fn gated() -> (
    Bench,
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    gated_over(&[("b.yaml", cap("fresh", "a new one"))], &[]).await
}

/// [`gated`] over the files `extra`, listed in the lock as `listed` says.
pub(super) async fn gated_over(
    extra: &[(&str, String)],
    listed: &[(&str, &str)],
) -> (
    Bench,
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (reached, at_gate) = tokio::sync::oneshot::channel();
    let (go, wait) = std::sync::mpsc::channel();
    let bench = Bench::start_over(extra, listed, move |inner| {
        Arc::new(Gated {
            inner,
            reached: std::sync::Mutex::new(Some(reached)),
            go: std::sync::Mutex::new(wait),
        })
    })
    .await;
    (bench, at_gate, go)
}

/// The accept of `item`, dropped once its write has renamed the lock: the
/// request is gone, its blocking write goes on.
pub(super) async fn dropped_mid_write(
    bench: &Bench,
    item: &Value,
    at_gate: tokio::sync::oneshot::Receiver<()>,
) {
    let mut request = Box::pin(accepted(bench, item));
    tokio::select! {
        (status, reply) = &mut request => panic!("answered before the gate: {status} {reply}"),
        reached = at_gate => reached.expect("the write reaches the gate"),
    }
    drop(request);
}

/// A request dropped after its write renamed the lock still makes its
/// confirmation stale: the blocking write finishes, and the writer advances
/// the epoch under the sidecar. What follows the write is held at the lock's
/// refresh, so nothing is published while a copy of the dropped request goes
/// in and the lock is put back by hand: only the writer can refuse the copy.
/// It is refused as changed and writes nothing. Fails if the request takes
/// the live epoch instead of the listed one.
#[tokio::test]
async fn a_copy_of_an_accept_dropped_after_its_rename_writes_nothing() {
    let (bench, at_gate, go) = gated().await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    let before = lock_text(&bench);
    dropped_mid_write(&bench, &item, at_gate).await;
    let unfinished = bench.backend.hold_lock_refresh().await;
    go.send(()).expect("the write still waits");
    let epoch = bench
        .state
        .meta_mcp
        .decisions()
        .expect("a set")
        .lock_epoch();
    served_when(&bench.state, |_| {
        epoch.load(std::sync::atomic::Ordering::SeqCst) == 1
    })
    .await;
    let ((status, reply), ()) = tokio::join!(accepted(&bench, &item), async {
        std::fs::write(bench.cfg.path().join("capabilities.lock"), &before).expect("restore");
        drop(unfinished);
    });
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), before, "no entry written");
    assert_eq!(committed(&bench), 1, "one committed record");
}

/// A request dropped after its write renamed the lock is finished without it,
/// and its answer is kept: a copy sent afterwards is told what was recorded
/// and writes nothing. Fails if the work stops with the request.
#[tokio::test]
async fn a_copy_sent_after_a_dropped_accept_finished_gets_its_answer() {
    let (bench, at_gate, go) = gated().await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    dropped_mid_write(&bench, &item, at_gate).await;
    go.send(()).expect("the write still waits");
    let decisions = bench.state.meta_mcp.decisions().expect("a set");
    let shown = item["scope_digest"].as_str().expect("a digest");
    served_when(&bench.state, |_| {
        decisions.outcome(id(&item), shown).is_some()
    })
    .await;
    let written = lock_text(&bench);
    let (status, reply) = accepted(&bench, &item).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["already_recorded"], json!(true), "{reply}");
    assert_eq!(lock_text(&bench), written, "nothing more written");
    assert_eq!(committed(&bench), 1, "one committed record");
}

/// A copy admitted after the first request was dropped mid-write passes the
/// listing's check (nothing was republished) and waits for the sidecar. The
/// lock is put back by hand before the copy gets it, so only the epoch,
/// checked under the sidecar, says the confirmation was used: the copy is
/// refused as changed and writes nothing. Fails if the writer's epoch check
/// is removed.
#[tokio::test]
async fn a_queued_copy_of_an_applied_accept_writes_nothing() {
    let (bench, at_gate, go) = gated().await;
    let item = first_of(&bench.listed(NEW).await, NEW);
    let before = lock_text(&bench);
    dropped_mid_write(&bench, &item, at_gate).await;
    let mut copy = Box::pin(accepted(&bench, &item));
    assert!(
        futures::poll!(copy.as_mut()).is_pending(),
        "the copy waits on the first write's sidecar"
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), &before).expect("restore");
    go.send(()).expect("the write still waits");
    let (status, reply) = copy.await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), before, "no entry written");
    assert_eq!(committed(&bench), 1, "one committed record");
}
