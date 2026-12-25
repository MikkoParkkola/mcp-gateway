// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Accepting a capability item writes one entry into the lock, under the
//! approval permission, with its audit events, and refuses (writing nothing)
//! whenever what the operator saw is no longer what is on disk.

use super::super::resolve::Held;
use super::lock::{Bench, NEW, accept, cap, of_kind};
use super::*;
use std::fmt::Write as _;

/// An approver who may not grant access.
pub(super) const APPROVER: Held = Held {
    grant: false,
    approve: true,
};

/// The lock file as it is on disk now.
pub(super) fn lock_text(bench: &Bench) -> String {
    std::fs::read_to_string(bench.cfg.path().join("capabilities.lock")).expect("the lock")
}

/// How many entries the lock text lists.
pub(super) fn entries(bench: &Bench) -> usize {
    lock_text(bench).matches("sha256").count()
}

/// The approval events the governance audit kept, oldest first.
pub(super) fn approval_events(bench: &Bench) -> Vec<crate::control_plane::ControlPlaneAuditEvent> {
    let store = bench.state.control_plane_store.as_ref().expect("a store");
    let mut events: Vec<_> = store
        .read_audit(&crate::control_plane::AuditFilter::new(200))
        .expect("the audit reads")
        .events
        .into_iter()
        .filter(|event| event.action == crate::control_plane::ControlPlaneAction::ApproveServer)
        .collect();
    events.reverse();
    events
}

/// The listed items of the new-capability kind, in list order.
async fn pending(bench: &Bench) -> Vec<Value> {
    let body = bench.listed(NEW).await;
    of_kind(&body, NEW).into_iter().cloned().collect()
}

/// T7: an accept writes exactly one entry, with the digest of the bytes
/// shown and the name parsed from them; the item is gone from the list
/// before the answer, and the file is served as approved.
#[tokio::test]
async fn an_accept_writes_exactly_one_entry_and_the_file_is_served_approved() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    assert_eq!(items.len(), 1);
    let before = entries(&bench);
    let (status, reply) = bench
        .resolve_as(
            APPROVER,
            items[0]["id"].as_str().unwrap(),
            &accept(&items[0]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(entries(&bench), before + 1, "{}", lock_text(&bench));
    let text = lock_text(&bench);
    // The entry's name is the one parsed from the file, however the lock
    // writes it out (a quoted scalar).
    assert!(text.contains("b.yaml") && text.contains("fresh"), "{text}");
    assert!(text.contains(&crate::hashing::sha256_hex(
        cap("fresh", "a new one").as_bytes()
    )));
    let (_, body) = get(&bench.state, true).await;
    assert!(
        of_kind(&body, NEW).is_empty(),
        "the list is current: {body}"
    );
    bench.backend.reload().await.expect("reloads");
    let served = bench
        .backend
        .list_capabilities()
        .into_iter()
        .find(|capability| capability.name == "fresh")
        .map(|capability| capability.providers.integrity());
    assert_eq!(served, Some(crate::capability::Integrity::Verified));
}

/// T6: the file changed after it was listed: 409, and the lock is untouched.
#[tokio::test]
async fn an_accept_after_the_file_changed_is_a_conflict_and_writes_nothing() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    let kept = lock_text(&bench);
    std::fs::write(bench.file("b.yaml"), cap("fresh", "changed since")).expect("edit");
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(lock_text(&bench), kept);
    assert!(
        approval_events(&bench)
            .iter()
            .all(|e| !e.reason.contains("committed"))
    );
}

/// T16a: a hand edit of the lock after the item was listed: 409, and the
/// edit is kept.
#[tokio::test]
async fn an_accept_after_a_hand_edit_of_the_lock_is_a_conflict_and_keeps_the_edit() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    let edited = format!("{}# hand edit\n", lock_text(&bench));
    std::fs::write(bench.cfg.path().join("capabilities.lock"), &edited).expect("edit");
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(lock_text(&bench), edited);
}

/// T30: two accepts from the same listed state: one succeeds, the other is
/// a conflict; after a refresh the retry succeeds and both entries survive.
#[tokio::test]
async fn two_accepts_from_one_state_give_one_conflict_and_a_retry_keeps_both() {
    let files = [
        ("b.yaml", cap("first", "one")),
        ("c.yaml", cap("second", "two")),
    ];
    let bench = Bench::start(&files, &[]).await;
    let items = pending(&bench).await;
    assert_eq!(items.len(), 2);
    let before = entries(&bench);
    let ids: Vec<&str> = items.iter().map(|i| i["id"].as_str().unwrap()).collect();
    let (one, _) = bench.resolve_as(APPROVER, ids[0], &accept(&items[0])).await;
    let (two, reply) = bench.resolve_as(APPROVER, ids[1], &accept(&items[1])).await;
    assert_eq!(
        (one, two),
        (StatusCode::OK, StatusCode::CONFLICT),
        "{reply}"
    );
    assert_eq!(entries(&bench), before + 1);
    let fresh = pending(&bench).await;
    assert_eq!(fresh.len(), 1, "the other is still listed");
    let id = fresh[0]["id"].as_str().unwrap();
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&fresh[0])).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(entries(&bench), before + 2, "{}", lock_text(&bench));
}

/// T28: an accept writes two audit events under the approval action, each
/// with its own id; a refused accept writes none.
#[tokio::test]
async fn an_accept_writes_an_intent_and_an_outcome_event_with_their_own_ids() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    std::fs::write(bench.file("b.yaml"), cap("fresh", "changed since")).expect("edit");
    let (status, _) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        approval_events(&bench).is_empty(),
        "a refusal writes no event"
    );
    std::fs::write(bench.file("b.yaml"), cap("fresh", "a new one")).expect("restore");
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let events = approval_events(&bench);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_ne!(events[0].event_id, events[1].event_id);
    assert!(events.iter().all(|event| !event.rollback.step.is_empty()));
    // The typed record survives the audit log's line format and is what a
    // reader uses, never the reason text.
    let typed: Vec<_> = events
        .iter()
        .map(|event| event.capability_approval.clone().expect("a typed record"))
        .collect();
    assert_eq!(typed[0].operation_id, typed[1].operation_id);
    assert_eq!(typed[0].stage, crate::control_plane::ApprovalStage::Intent);
    assert_eq!(
        typed[1].stage,
        crate::control_plane::ApprovalStage::Committed
    );
    assert_eq!(typed[0].committed_lock_digest, None);
    assert_eq!(
        typed[1].committed_lock_digest,
        Some(crate::hashing::sha256_hex(lock_text(&bench).as_bytes()))
    );
    assert_eq!(typed[1].prior_entry, None);
    assert_eq!(typed[1].entry.name, "fresh");
}

/// A retry of an accept whose answer was lost: the same digest answers
/// 200 already recorded to an approver and 403 to a grant-only caller, and
/// the lock holds the entry once.
#[tokio::test]
async fn a_retry_of_an_accept_is_answered_as_already_recorded_to_an_approver() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    let (status, _) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::OK);
    let after = entries(&bench);
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(
        (status, reply["already_recorded"].clone()),
        (StatusCode::OK, json!(true)),
        "{reply}"
    );
    assert_eq!(entries(&bench), after);
    let granter = Held {
        grant: true,
        approve: false,
    };
    let (status, _) = bench.resolve_as(granter, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// T40: an accept whose replacement lock would pass 4 MiB is refused before
/// anything is written.
#[tokio::test]
async fn an_accept_that_would_pass_the_size_limit_is_refused_and_writes_nothing() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let mut padded = lock_text(&bench);
    let mut at = 0;
    while padded.len() < (4 << 20) - 200 {
        at += 1;
        let _ = writeln!(
            padded,
            "    \"p{at}.yaml\": {{sha256: \"{}\", name: pad{at}}}",
            "a".repeat(64)
        );
    }
    let shown = pending(&bench).await[0]["scope_digest"].clone();
    std::fs::write(bench.cfg.path().join("capabilities.lock"), &padded).expect("pad");
    bench.backend.reload().await.expect("reloads");
    // The set re-lists on its own tick: take the item once it names the
    // padded lock, not the one listed before it.
    let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let items = loop {
        let items = pending(&bench).await;
        if items[0]["scope_digest"] != shown || tokio::time::Instant::now() >= bound {
            break items;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    };
    let id = items[0]["id"].as_str().unwrap();
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("lock_too_large")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), padded);
    assert!(approval_events(&bench).is_empty());
}

/// A config directory the gateway cannot write to (no sidecar can be made):
/// the accept is refused with 409, the lock is untouched and no event is
/// written. The precise answers for read-only locks are the next slice's.
#[cfg(unix)]
#[tokio::test]
async fn an_accept_where_the_gateway_cannot_write_is_refused_and_writes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    let kept = lock_text(&bench);
    let dir = bench.cfg.path();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("lock_not_writable")),
        "{reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert!(approval_events(&bench).is_empty());
}

/// A read-only lock (a publisher's) and a lock with another hard link are not
/// the gateway's to replace: 409, the lock is untouched and no event is
/// written.
#[cfg(unix)]
#[tokio::test]
async fn an_accept_over_a_read_only_or_hard_linked_lock_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    let lock = bench.cfg.path().join("capabilities.lock");
    let kept = lock_text(&bench);
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).expect("chmod");
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("lock_not_writable")),
        "read-only: {reply}"
    );
    std::fs::hard_link(&lock, bench.cfg.path().join("alias.lock")).expect("a second name");
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("lock_not_writable")),
        "hard-linked: {reply}"
    );
    assert_eq!(lock_text(&bench), kept);
    assert!(approval_events(&bench).is_empty());
}

/// The answer says what was recorded and reloaded, and a retry carrying a
/// ttl or `permanent` is refused like the first accept.
#[tokio::test]
async fn the_answer_says_what_was_recorded_and_a_retry_with_grant_terms_is_refused() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let items = pending(&bench).await;
    let id = items[0]["id"].as_str().unwrap();
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(
        (reply["audit_recorded"].clone(), reply["reloaded"].clone()),
        (json!(true), json!(true)),
        "{reply}"
    );
    let mut retry = accept(&items[0]);
    retry["ttl_seconds"] = json!(60);
    let mut forever = accept(&items[0]);
    forever["permanent"] = json!(true);
    for bad in [retry, forever] {
        let (status, reply) = bench.resolve_as(APPROVER, id, &bad).await;
        assert_eq!(
            (status, reply["error"].clone()),
            (StatusCode::UNPROCESSABLE_ENTITY, json!("invalid_body")),
            "{reply}"
        );
    }
    // A plain retry replays what the first answer said.
    let (status, reply) = bench.resolve_as(APPROVER, id, &accept(&items[0])).await;
    assert_eq!(
        (
            status,
            reply["already_recorded"].clone(),
            reply["audit_recorded"].clone(),
            reply["reloaded"].clone()
        ),
        (StatusCode::OK, json!(true), json!(true), json!(true)),
        "{reply}"
    );
}
/// The audit store takes an approval event: the written-action pin admits
/// the approval action (test builds panic on an action nothing has proven
/// the readers filter).
#[test]
fn the_audit_store_takes_an_approval_event() {
    use crate::control_plane::{
        ControlPlaneAction, ControlPlaneAuditEvent, ControlPlaneRollbackPlan, ControlPlaneStore,
        InMemoryControlPlaneStore,
    };
    let store = InMemoryControlPlaneStore::default();
    let event = ControlPlaneAuditEvent {
        event_id: "e1".to_owned(),
        actor_id: "a".to_owned(),
        action: ControlPlaneAction::ApproveServer,
        target_id: "capability".to_owned(),
        reason: "approval".to_owned(),
        rollback: ControlPlaneRollbackPlan {
            summary: "s".to_owned(),
            step: "t".to_owned(),
        },
        grant_change: None,
        ui_decision: None,
        capability_approval: None,
    };
    store.append_audit(&event).expect("appended");
}

/// What the two status fields say, first and replayed: `reloaded` is false
/// when the reload after the commit failed, and a retry says the same.
#[test]
fn the_answer_reports_the_audit_and_reload_status_and_a_retry_replays_it() {
    use super::super::accept::answer;
    use crate::decisions::ApprovalStatus;
    for (audit_recorded, reloaded) in [(true, true), (true, false), (false, true), (false, false)] {
        let status = ApprovalStatus {
            audit_recorded,
            reloaded,
            off: Vec::new(),
        };
        let first = answer("op-committed", &status, false);
        assert_eq!(
            first,
            json!({
                "ok": true,
                "action": "accept",
                "event_id": "op-committed",
                "audit_recorded": audit_recorded,
                "reloaded": reloaded,
                "off": [],
            })
        );
        let again = answer("op-committed", &status, true);
        assert_eq!(again["already_recorded"], json!(true));
        assert_eq!(again["audit_recorded"], first["audit_recorded"]);
        assert_eq!(again["reloaded"], first["reloaded"]);
    }
}

/// A governance store that takes its first append and refuses every later one.
struct OneAppend {
    inner: Arc<dyn crate::control_plane::ControlPlaneStore>,
    taken: std::sync::atomic::AtomicBool,
}

impl crate::control_plane::ControlPlaneStore for OneAppend {
    fn list_grants(
        &self,
    ) -> crate::control_plane::StoreResult<Vec<crate::control_plane::ControlPlaneGrant>> {
        self.inner.list_grants()
    }
    fn get_grant(
        &self,
        id: &str,
    ) -> crate::control_plane::StoreResult<Option<crate::control_plane::ControlPlaneGrant>> {
        self.inner.get_grant(id)
    }
    fn put_grant(
        &self,
        grant: crate::control_plane::ControlPlaneGrant,
    ) -> crate::control_plane::StoreResult<()> {
        self.inner.put_grant(grant)
    }
    fn delete_grant(&self, id: &str) -> crate::control_plane::StoreResult<()> {
        self.inner.delete_grant(id)
    }
    fn list_policies(
        &self,
    ) -> crate::control_plane::StoreResult<Vec<crate::control_plane::ControlPlanePolicy>> {
        self.inner.list_policies()
    }
    fn get_policy(
        &self,
        id: &str,
    ) -> crate::control_plane::StoreResult<Option<crate::control_plane::ControlPlanePolicy>> {
        self.inner.get_policy(id)
    }
    fn put_policy(
        &self,
        policy: crate::control_plane::ControlPlanePolicy,
    ) -> crate::control_plane::StoreResult<()> {
        self.inner.put_policy(policy)
    }
    fn delete_policy(&self, id: &str) -> crate::control_plane::StoreResult<()> {
        self.inner.delete_policy(id)
    }
    fn append_audit(
        &self,
        event: &crate::control_plane::ControlPlaneAuditEvent,
    ) -> crate::control_plane::StoreResult<()> {
        if self.taken.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::control_plane::StoreError::Corrupt(
                "refused".to_owned(),
            ));
        }
        self.inner.append_audit(event)
    }
    fn read_audit(
        &self,
        filter: &crate::control_plane::AuditFilter,
    ) -> crate::control_plane::StoreResult<crate::control_plane::AuditPage> {
        self.inner.read_audit(filter)
    }
}

/// The intent is recorded and the outcome event cannot be: the write stands,
/// the answer says `audit_recorded: false`, and it cites the intent event.
#[tokio::test]
async fn an_outcome_event_that_cannot_be_recorded_is_answered_as_not_recorded() {
    let bench = Bench::start_over(&[("b.yaml", cap("fresh", "a new one"))], &[], |inner| {
        Arc::new(OneAppend {
            inner,
            taken: std::sync::atomic::AtomicBool::new(false),
        })
    })
    .await;
    let items = pending(&bench).await;
    let before = entries(&bench);
    let (status, reply) = bench
        .resolve_as(
            APPROVER,
            items[0]["id"].as_str().unwrap(),
            &accept(&items[0]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["audit_recorded"], json!(false), "{reply}");
    assert!(
        reply["event_id"].as_str().unwrap().ends_with("-intent"),
        "{reply}"
    );
    assert_eq!(entries(&bench), before + 1, "the write stands");
    assert_eq!(approval_events(&bench).len(), 1, "only the intent is kept");
    let (retried, second) = bench
        .resolve_as(
            APPROVER,
            items[0]["id"].as_str().unwrap(),
            &accept(&items[0]),
        )
        .await;
    assert_eq!(retried, StatusCode::OK, "{second}");
    assert_eq!(second["already_recorded"], json!(true), "{second}");
    for key in ["event_id", "audit_recorded", "reloaded"] {
        assert_eq!(second[key], reply[key], "{key}: {second}");
    }
}
