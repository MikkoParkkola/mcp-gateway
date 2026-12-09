// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use chrono::TimeZone;

use super::*;

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 6, 28, 12, 0, 0).unwrap()
}

fn alice() -> GrantSubject {
    GrantSubject::for_test("local", "alice-sub", Some("alice".to_string()))
}

fn bob() -> GrantSubject {
    GrantSubject::for_test("local", "bob-sub", Some("bob".to_string()))
}

fn agent_a() -> crate::security::OwnedProvenAgentId {
    crate::security::ProvenAgentId::for_test("agent-a", crate::security::ProofSource::MutualTls)
        .into()
}

fn personal_request(identity: Option<GrantSubject>) -> IdentityGrantRequest {
    IdentityGrantRequest {
        identity,
        agent_id: Some(agent_a()),
        capability: "mail.send".to_string(),
        tool: Some("send_message".to_string()),
        scope: GrantScope::Execute,
        exposure: CapabilityExposure::Personal,
        owner: Some(alice()),
        now: now(),
    }
}

fn recommendation_request(identity: Option<GrantSubject>) -> GrantRecommendationRequest {
    GrantRecommendationRequest {
        identity,
        agent_id: Some(agent_a()),
        capability: "mail.read".to_string(),
        tool: Some("list_messages".to_string()),
        scope: GrantScope::Read,
        exposure: CapabilityExposure::Personal,
        owner: Some(alice()),
        data_class: GrantDataClass::Internal,
        tool_risk: GrantToolRisk::Low,
        requested_lease_seconds: None,
        reason: "read the current inbox summary".to_string(),
        now: now(),
    }
}

fn grant() -> IdentityGrant {
    IdentityGrant {
        grant_id: "grant-1".to_string(),
        subject: alice(),
        agent: GrantAgent::Exact(crate::identity_grants::GrantAgentKey {
            source: crate::security::ProofSource::MutualTls,
            id: "agent-a".to_string(),
        }),
        capability: "mail.send".to_string(),
        tool: Some("send_message".to_string()),
        scope: GrantScope::Execute,
        owner: Some(alice()),
        expires_at: Some(now() + crate::duration_bound::delta!(hours, 1)),
        revoked_at: None,
        provenance: "linear://MIK-6553".to_string(),
        reason: "operator-approved test grant".to_string(),
    }
}

#[test]
fn personal_capability_fails_closed_without_identity() {
    let store = LocalIdentityGrantStore::new();

    let evaluation = store.evaluate(&personal_request(None));

    assert!(!evaluation.allowed);
    assert_eq!(
        evaluation.reason,
        IdentityGrantDecisionReason::MissingIdentity
    );
    assert_eq!(evaluation.audit.event, "identity_grant.evaluated");
}

#[test]
fn personal_capability_requires_own_resource() {
    let mut store = LocalIdentityGrantStore::new();
    store.upsert(grant());

    let mut request = personal_request(Some(bob()));
    request.owner = Some(alice());

    let evaluation = store.evaluate(&request);

    assert!(!evaluation.allowed);
    assert_eq!(
        evaluation.reason,
        IdentityGrantDecisionReason::OwnerMismatch
    );
}

#[test]
fn personal_capability_requires_matching_live_grant() {
    let mut store = LocalIdentityGrantStore::new();
    let mut expired = grant();
    expired.expires_at = Some(now() - crate::duration_bound::delta!(minutes, 1));
    store.upsert(expired);

    let evaluation = store.evaluate(&personal_request(Some(alice())));

    assert!(!evaluation.allowed);
    assert_eq!(evaluation.reason, IdentityGrantDecisionReason::MissingGrant);
}

#[test]
fn matching_grant_allows_personal_capability_and_records_audit() {
    let mut store = LocalIdentityGrantStore::new();
    store.upsert(grant());

    let evaluation = store.evaluate(&personal_request(Some(alice())));

    assert!(evaluation.allowed);
    assert_eq!(evaluation.reason, IdentityGrantDecisionReason::GrantMatched);
    assert_eq!(evaluation.grant_id.as_deref(), Some("grant-1"));
    assert_eq!(evaluation.audit.grant_id.as_deref(), Some("grant-1"));
    assert_eq!(evaluation.audit.subject, Some(alice()));
}

/// A grant naming the caller as its subject but another subject as its
/// owner is someone else's grant: it does not allow the caller's call.
#[test]
fn a_grant_owned_by_another_subject_does_not_allow() {
    let mut store = LocalIdentityGrantStore::new();
    let mut owned_elsewhere = grant();
    owned_elsewhere.owner = Some(bob());
    store.upsert(owned_elsewhere);

    let evaluation = store.evaluate(&personal_request(Some(alice())));

    assert!(!evaluation.allowed);
    assert_eq!(evaluation.reason, IdentityGrantDecisionReason::MissingGrant);
}

#[test]
fn revoked_grant_is_not_accepted() {
    let mut store = LocalIdentityGrantStore::new();
    store.upsert(grant());
    assert!(store.revoke("grant-1", now()));

    let evaluation = store.evaluate(&personal_request(Some(alice())));

    assert!(!evaluation.allowed);
    assert_eq!(evaluation.reason, IdentityGrantDecisionReason::MissingGrant);
}

#[test]
fn public_and_shared_capabilities_preserve_backward_compatibility() {
    let store = LocalIdentityGrantStore::new();

    for exposure in [CapabilityExposure::Public, CapabilityExposure::Shared] {
        let mut request = personal_request(None);
        request.exposure = exposure;
        request.owner = None;

        let evaluation = store.evaluate(&request);

        assert!(evaluation.allowed);
    }
}

#[test]
fn recommendation_allows_public_and_shared_without_personal_grant() {
    let store = LocalIdentityGrantStore::new();

    for exposure in [CapabilityExposure::Public, CapabilityExposure::Shared] {
        let mut request = recommendation_request(None);
        request.exposure = exposure;
        request.owner = None;

        let recommendation = store.recommend(&request);

        assert_eq!(
            recommendation.decision,
            GrantRecommendationDecision::AllowPublicOrShared
        );
        assert_eq!(
            recommendation.reason,
            GrantRecommendationReason::PublicOrSharedCapability
        );
        assert!(!recommendation.confirmation_required);
        assert!(recommendation.lease.is_none());
    }
}

#[test]
fn recommendation_reuses_existing_live_grant_without_new_prompt() {
    let mut store = LocalIdentityGrantStore::new();
    let mut existing = grant();
    existing.capability = "mail.read".to_string();
    existing.tool = Some("list_messages".to_string());
    existing.scope = GrantScope::Read;
    store.upsert(existing);

    let recommendation = store.recommend(&recommendation_request(Some(alice())));

    assert_eq!(
        recommendation.decision,
        GrantRecommendationDecision::UseExistingGrant
    );
    assert_eq!(
        recommendation.reason,
        GrantRecommendationReason::ExistingGrant
    );
    assert!(!recommendation.confirmation_required);
    assert!(recommendation.lease.is_none());
}

#[test]
fn recommendation_proposes_short_least_privilege_lease_for_local_workflow() {
    let store = LocalIdentityGrantStore::new();
    let recommendation = store.recommend(&recommendation_request(Some(alice())));
    let lease = recommendation.lease.as_ref().unwrap();

    assert_eq!(
        recommendation.decision,
        GrantRecommendationDecision::RecommendLease
    );
    assert_eq!(
        recommendation.reason,
        GrantRecommendationReason::LeastPrivilegeLease
    );
    assert!(recommendation.confirmation_required);
    assert_eq!(lease.subject, alice());
    assert_eq!(
        lease.agent,
        GrantAgent::Exact(crate::identity_grants::GrantAgentKey {
            source: crate::security::ProofSource::MutualTls,
            id: "agent-a".to_string()
        })
    );
    assert_eq!(lease.capability, "mail.read");
    assert_eq!(lease.tool.as_deref(), Some("list_messages"));
    assert_eq!(lease.scope, GrantScope::Read);
    assert_eq!(
        lease.expires_at,
        now() + crate::duration_bound::delta!(seconds, DEFAULT_GRANT_LEASE_SECONDS)
    );
    assert_eq!(
        recommendation.audit.lease_expires_at,
        Some(lease.expires_at)
    );
}

#[test]
fn recommendation_clamps_requested_lease_duration() {
    let store = LocalIdentityGrantStore::new();
    let mut request = recommendation_request(Some(alice()));
    request.requested_lease_seconds = Some(MAX_GRANT_LEASE_SECONDS * 10);

    let recommendation = store.recommend(&request);
    let lease = recommendation.lease.as_ref().unwrap();

    assert_eq!(
        lease.expires_at,
        now() + crate::duration_bound::delta!(seconds, MAX_GRANT_LEASE_SECONDS)
    );
}

#[test]
fn recommendation_requires_confirmation_for_sensitive_or_destructive_workflow() {
    let store = LocalIdentityGrantStore::new();
    let mut request = recommendation_request(Some(alice()));
    request.scope = GrantScope::Any;
    request.data_class = GrantDataClass::Sensitive;
    request.tool_risk = GrantToolRisk::Destructive;

    let recommendation = store.recommend(&request);

    assert_eq!(
        recommendation.decision,
        GrantRecommendationDecision::RequireConfirmation
    );
    assert_eq!(
        recommendation.reason,
        GrantRecommendationReason::HighRiskTool
    );
    assert!(recommendation.confirmation_required);
    assert!(recommendation.lease.is_some());
}

#[tokio::test]
async fn load_identity_grants_file_reads_yaml_and_allows_matching_personal_request() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity-grants.yaml");
    let body = crate::yaml::to_string(&IdentityGrantFile::new(vec![grant()])).unwrap();
    crate::gateway::test_helpers::write_owner_only(&path, body).unwrap();

    let store = load_identity_grants_file(&path).await.unwrap();
    let evaluation = store.evaluate(&personal_request(Some(alice())));

    assert_eq!(store.len(), 1);
    assert!(evaluation.allowed);
    assert_eq!(evaluation.reason, IdentityGrantDecisionReason::GrantMatched);
    assert_eq!(evaluation.audit.grant_id.as_deref(), Some("grant-1"));
}

#[tokio::test]
async fn load_identity_grants_file_rejects_unknown_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity-grants.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &path,
        "schema_version: identity_grants.v0\ngrants: []\n",
    )
    .unwrap();

    let err = load_identity_grants_file(&path).await.unwrap_err();

    assert!(err.contains("unsupported identity grants schema version"));
}

#[test]
fn recommendation_requests_admin_review_for_cross_user_access() {
    let store = LocalIdentityGrantStore::new();
    let recommendation = store.recommend(&recommendation_request(Some(bob())));

    assert_eq!(
        recommendation.decision,
        GrantRecommendationDecision::RequestAdmin
    );
    assert_eq!(
        recommendation.reason,
        GrantRecommendationReason::CrossUserAccess
    );
    assert!(recommendation.confirmation_required);
    assert!(recommendation.lease.is_none());
}

#[test]
fn a_label_mismatch_alone_does_not_deny() {
    // The runtime label is whatever the transport had to hand (an API key's
    // name, an email claim); the grant file's label is what the operator
    // typed. They routinely differ, and identity is (authority, subject).
    let mut row = grant();
    row.subject = GrantSubject::new(
        row.subject.authority(),
        row.subject.subject(),
        Some("Alice Example".to_string()),
    )
    .expect("names someone");
    row.owner = Some(row.subject.clone());
    let store = LocalIdentityGrantStore::from_grants(vec![row]);

    let mut request = personal_request(Some(GrantSubject::for_test("local", "alice-sub", None)));
    request.owner = Some(GrantSubject::for_test(
        "local",
        "alice-sub",
        Some("owner label".to_string()),
    ));
    let evaluation = store.evaluate(&request);
    assert!(evaluation.allowed, "{:?}", evaluation.reason);
    assert_eq!(evaluation.reason, IdentityGrantDecisionReason::GrantMatched);

    // The converse: a shared label is not a shared identity.
    let impostor = GrantSubject::for_test("local", "bob-sub", Some("Alice Example".to_string()));
    let mut request = personal_request(Some(impostor.clone()));
    request.owner = Some(impostor);
    assert!(!store.evaluate(&request).allowed);
}

#[test]
fn an_execute_grant_covers_a_read_and_a_read_grant_covers_only_reads() {
    // Dispatch asks for `read` on a capability declaring `read_only: true`
    // and `execute` otherwise, so both grant scopes must allow something.
    let mut read = personal_request(Some(alice()));
    read.scope = GrantScope::Read;

    let execute_store = LocalIdentityGrantStore::from_grants(vec![grant()]);
    assert!(execute_store.evaluate(&read).allowed, "execute covers read");

    let mut read_grant = grant();
    read_grant.scope = GrantScope::Read;
    let read_store = LocalIdentityGrantStore::from_grants(vec![read_grant]);
    assert!(read_store.evaluate(&read).allowed);
    assert!(
        !read_store
            .evaluate(&personal_request(Some(alice())))
            .allowed,
        "a read grant must not allow a call to a mutating capability"
    );
}

#[tokio::test]
async fn a_write_scope_is_refused_at_load_rather_than_accepted_and_never_matched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity-grants.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &path,
        "schema_version: identity_grants.v1\ngrants:\n  - grant_id: g\n    subject:\n      authority: api_key\n      subject: alice\n    agent: any\n    capability: c\n    scope: write\n    provenance: p\n    reason: r\n",
    )
    .unwrap();

    let err = load_identity_grants_file(&path).await.unwrap_err();

    assert!(err.contains("grants[0].scope: unknown variant"), "{err}");
    assert!(err.contains("expected one of"), "{err}");
    assert!(!err.contains("write"), "{err}");
}

#[test]
fn subjects_differing_only_in_label_hash_equal() {
    use std::hash::BuildHasher;

    let hasher = std::collections::hash_map::RandomState::new();
    let named = GrantSubject::for_test("api_key", "alice", Some("Alice".to_string()));
    let bare = GrantSubject::for_test("api_key", "alice", None);
    assert_eq!(named, bare);
    assert_eq!(hasher.hash_one(&named), hasher.hash_one(&bare));

    let set: std::collections::HashSet<GrantSubject> = [named, bare].into_iter().collect();
    assert_eq!(set.len(), 1, "one identity, however labelled");
}

// ── F18 I3: others may read the grants file, not change it ──────────────────

// POSIX mode bits: builds a group/world-readable fixture with chmod; Windows uses DACLs (win_acl).
#[cfg(unix)]
fn grants_file(dir: &std::path::Path, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("identity-grants.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &path,
        "schema_version: identity_grants.v1\ngrants: []\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

// POSIX mode bits: builds a group/world-readable fixture with chmod; Windows uses DACLs (win_acl).
#[cfg(unix)]
#[tokio::test]
async fn identity_grants_group_writable_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = grants_file(dir.path(), 0o664);
    let err = read_identity_grants_file(&path).await.unwrap_err();
    assert!(
        err.contains("identity grants file") && err.contains("change it"),
        "{err}"
    );
}

// POSIX mode bits: builds a group/world-readable fixture with chmod; Windows uses DACLs (win_acl).
#[cfg(unix)]
#[tokio::test]
async fn identity_grants_readable_loads() {
    let dir = tempfile::tempdir().unwrap();
    let path = grants_file(dir.path(), 0o644);
    assert!(
        read_identity_grants_file(&path)
            .await
            .unwrap()
            .grants
            .is_empty()
    );
}

/// MIK-7693: a grants read stalled on NFS or FUSE must not hold the runtime
/// drop at shutdown. Dropping a runtime waits for its blocking tasks.
#[test]
fn a_stalled_grants_read_does_not_hold_the_runtime_drop() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (started, read_started) = std::sync::mpsc::channel();
    runtime.spawn(read_off_runtime(move || {
        started.send(()).unwrap();
        // Never returns, as on a stalled mount; the thread leaks until exit.
        loop {
            std::thread::park();
        }
    }));
    read_started
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the read started");

    let (dropped, drop_done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(runtime);
        let _ = dropped.send(());
    });
    assert!(
        drop_done
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok(),
        "dropping the runtime waited on a stalled grants read"
    );
}

/// `MIK-8052.AC2`: the PUBLIC reader moves a stalled read off the runtime, not
/// only the helper above. Fails if the reader goes back to `spawn_blocking`
/// (the drop waits) or bypasses its read seam (the stand-in never runs).
#[test]
fn a_stalled_read_through_the_public_reader_does_not_hold_the_runtime_drop() {
    static RAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    fn stalled(
        _: &Path,
        _: crate::config::CheckedFile,
    ) -> std::io::Result<crate::wiped_bytes::WipedText> {
        RAN.store(true, std::sync::atomic::Ordering::SeqCst);
        // Never returns, as on a stalled mount; the thread leaks until exit.
        loop {
            std::thread::park();
        }
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.spawn(async {
        TEST_READER.with(|read| read.set(Some(stalled)));
        let _ = read_identity_grants_file(Path::new("grants.json")).await;
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !RAN.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "the public reader never used its read seam"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let (dropped, drop_done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(runtime);
        let _ = dropped.send(());
    });
    assert!(
        drop_done
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok(),
        "dropping the runtime waited on a stalled read from the public reader"
    );
}

/// MIK-8286 R11: the caller-identity constructors refuse an identity that
/// names no one (an empty authority or issuer, or an empty subject), accept
/// any non-empty name (the predicate does not judge names: the certificate
/// refusal is its own check), and keep a named identity's fields byte for
/// byte. Mutants: either emptiness test in `names_someone` removed.
#[test]
fn caller_identity_constructors_refuse_an_identity_that_names_no_one() {
    use crate::key_server::oidc::VerifiedIdentity;

    assert!(GrantSubject::new("", "alice", None).ok().is_none());
    assert!(GrantSubject::new("mtls", "", None).ok().is_none());
    let placeholder = GrantSubject::new("mtls", "<unknown>", None).ok();
    assert!(placeholder.is_some(), "a literal name is still a name");
    let named = GrantSubject::new("https://idp.example", " alice ", Some("A".into()))
        .ok()
        .unwrap();
    assert_eq!(named.authority(), "https://idp.example");
    assert_eq!(
        named.subject(),
        " alice ",
        "verified bytes are never trimmed"
    );
    assert_eq!(named.label(), Some("A"));

    let id = |issuer: &str, subject: &str| {
        VerifiedIdentity::checked(
            crate::key_server::oidc::Provenance::for_test(),
            issuer.to_owned(),
            subject.to_owned(),
            "a@corp.invalid".to_owned(),
            None,
            vec!["g".to_owned()],
        )
    };
    assert!(id("", "alice").is_none());
    assert!(id("https://idp.example", "").is_none());
    let named = id("https://idp.example", "alice").unwrap();
    assert_eq!(
        (named.issuer(), named.subject(), named.email()),
        ("https://idp.example", "alice", "a@corp.invalid")
    );
    assert_eq!(named.groups(), vec!["g".to_owned()]);
}
