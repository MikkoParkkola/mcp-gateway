// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The durable authorization generation. A fence moves it with or without a
//! grant, every expectation captures it, and a guarded commit both checks and
//! advances it, so no offer captured before a fence or a sibling's publication
//! can publish.

use super::{AUTHORITY_FILE, AUTHORITY_SCHEMA, authority_aad, seal_bytes};
use crate::personal_accounts::consent::GuardedCommit;
use crate::personal_accounts::storage::{TokenEnvelope, open_bytes};
use crate::personal_accounts::{
    AccountKey, AccountLookup, Authority, AuthorityEntry, FenceOutcome, GrantRecord, GrantState,
    GrantVersion, PersonalAccountStore, RefreshOutcome, StoreConfig,
};
use std::collections::BTreeMap;
use std::path::Path;

const KEY: [u8; 32] = [0x6b; 32];

pub(in crate::personal_accounts) fn alice() -> AccountKey {
    AccountKey {
        principal_authority: "https://identity.example".into(),
        principal_subject: "alice".into(),
        backend_id: "google-workspace".into(),
        resource: "https://www.googleapis.com/drive/v3".into(),
        oauth_issuer: "https://accounts.google.com".into(),
    }
}

pub(in crate::personal_accounts) fn grant(access_token: &str) -> GrantRecord {
    GrantRecord {
        generation: "0123456789abcdef0123456789abcdef".into(),
        token_revision: 1,
        authorization_epoch: 1,
        descriptor_revision: "0".repeat(64),
        scopes: vec!["https://www.googleapis.com/auth/drive.readonly".into()],
        access_token: access_token.into(),
        refresh_token: Some("synthetic-generation-refresh-material".into()),
        token_type: "Bearer".into(),
        expires_at: 0,
        provider_account_id: Some("google-subject-generation".into()),
        client_id: "synthetic-google-client".into(),
    }
}

fn settings(root: &Path) -> StoreConfig {
    let root = root.canonicalize().expect("fixture root exists");
    StoreConfig {
        instance_id: "gateway-instance".into(),
        store_dir: root.join("records"),
        authority_dir: root.join("authority"),
        current_key_id: "current".into(),
        keys: BTreeMap::from([("current".into(), KEY.to_vec())]),
        max_entries: 16,
        max_authority_bytes: 16_777_216,
    }
}

pub(in crate::personal_accounts) fn initialized()
-> (tempfile::TempDir, StoreConfig, PersonalAccountStore) {
    let root = tempfile::tempdir().expect("temp root");
    let config = settings(root.path());
    let store = PersonalAccountStore::initialize(config.clone()).expect("initialize");
    (root, config, store)
}

pub(super) fn guarded(
    store: &PersonalAccountStore,
    expected: &crate::personal_accounts::ConsentExpectation,
    record: &GrantRecord,
) -> GuardedCommit {
    store
        .commit_grant_if_unchanged(&alice(), expected, record)
        .expect("a guarded commit answers, it does not fail")
}

#[test]
fn publish_refused_by_generation_after_fence() {
    // GIVEN: a connected grant and an offer captured over it
    let (_root, _config, store) = initialized();
    store.commit_grant(&alice(), &grant("first")).expect("seed");
    let offer = store.capture_consent(&alice()).expect("capture");
    // WHEN: the key is fenced while the offer is open, then the offer publishes
    store.fence_authorization(&alice()).expect("fence");
    let outcome = guarded(&store, &offer, &grant("stale-offer"));
    // THEN: refused, and the grant is untouched
    assert_eq!(outcome, GuardedCommit::Fenced);
    let AccountLookup::Connected(live) = store.lookup(&alice()).expect("lookup") else {
        panic!("the fenced key keeps its connected grant");
    };
    assert_eq!(live.access_token, "first");
}

#[test]
fn publish_refused_by_tombstone_when_fenced_while_absent() {
    // GIVEN: a first-time offer captured over genuine absence
    let (_root, config, store) = initialized();
    let offer = store.capture_consent(&alice()).expect("capture absence");
    // WHEN: the never-committed key is fenced, survives a restart, then publishes
    store
        .fence_authorization(&alice())
        .expect("fence an absent key");
    drop(store);
    let store = PersonalAccountStore::open(config).expect("reopen");
    assert_eq!(
        store.lookup(&alice()).expect("lookup"),
        AccountLookup::Absent
    );
    let outcome = guarded(&store, &offer, &grant("first-time"));
    // THEN: the tombstone alone refuses it, and nothing was published
    assert_eq!(outcome, GuardedCommit::Fenced);
    assert_eq!(
        store.lookup(&alice()).expect("lookup"),
        AccountLookup::Absent
    );
}

#[test]
fn sibling_offers_cannot_both_publish() {
    // GIVEN: two offers that captured the same connected version and generation
    let (_root, _config, store) = initialized();
    store.commit_grant(&alice(), &grant("seed")).expect("seed");
    let first = store.capture_consent(&alice()).expect("first capture");
    let second = store.capture_consent(&alice()).expect("second capture");
    assert_eq!(first, second);
    // WHEN: both publish a record whose grant fields equal the captured version
    let won = guarded(&store, &first, &grant("first-sibling"));
    let lost = guarded(&store, &second, &grant("second-sibling"));
    // THEN: only the first publishes; the generation alone separates them
    assert_eq!(
        (won, lost),
        (GuardedCommit::Committed, GuardedCommit::Fenced)
    );
    let AccountLookup::Connected(live) = store.lookup(&alice()).expect("lookup") else {
        panic!("the winning sibling is connected");
    };
    assert_eq!(live.access_token, "first-sibling");
}

#[test]
fn old_records_without_generation_still_load() {
    // GIVEN: a real sealed manifest holding a grant, resealed without the field
    let (_root, config, store) = initialized();
    store
        .commit_grant(&alice(), &grant("legacy"))
        .expect("seed");
    drop(store);
    strip_generations(&config);
    // WHEN: the store reopens over the older manifest
    let store = PersonalAccountStore::open(config).expect("an older manifest loads");
    // THEN: the grant is intact, its generation reads as 0, and consent works
    assert!(matches!(
        store.lookup(&alice()).expect("lookup"),
        AccountLookup::Connected(_)
    ));
    let offer = store.capture_consent(&alice()).expect("capture");
    assert_eq!(offer.authorization_generation, 0);
    assert_eq!(
        guarded(&store, &offer, &grant("after-upgrade")),
        GuardedCommit::Committed
    );
}

fn generation(store: &PersonalAccountStore) -> u64 {
    store
        .capture_consent(&alice())
        .expect("capture")
        .authorization_generation
}

fn version(of: &GrantRecord) -> GrantVersion {
    GrantVersion {
        generation: of.generation.clone(),
        token_revision: of.token_revision,
        authorization_epoch: of.authorization_epoch,
        descriptor_revision: of.descriptor_revision.clone(),
    }
}

#[test]
fn reconnect_required_advances_the_generation_on_both_paths() {
    // GIVEN: a connected grant on each path
    let (_root, _config, store) = initialized();
    let seeded = grant("seed");
    store.commit_grant(&alice(), &seeded).expect("seed");
    let before = generation(&store);
    // WHEN: the descriptor moves
    store
        .mark_reconnect_required(&alice(), &"1".repeat(64))
        .expect("descriptor fence");
    // THEN: the generation moved with it
    assert_eq!(generation(&store), before + 1);

    // GIVEN: a fresh connected grant
    store.commit_grant(&alice(), &seeded).expect("reseed");
    let before = generation(&store);
    // WHEN: the provider rejects exactly that grant
    let outcome = store
        .fence_expected_version(&alice(), &version(&seeded), store.live_generation(&alice()))
        .expect("expected-version fence");
    // THEN: it is fenced, and the generation moved with it
    assert_eq!(outcome, FenceOutcome::Fenced);
    assert_eq!(generation(&store), before + 1);
}

#[test]
fn refresh_keeps_the_generation() {
    // GIVEN: a connected grant and an offer captured over it
    let (_root, _config, store) = initialized();
    let seeded = grant("seed");
    store.commit_grant(&alice(), &seeded).expect("seed");
    let before = generation(&store);
    // WHEN: its tokens rotate
    let mut rotated = seeded.clone();
    rotated.token_revision += 1;
    rotated.access_token = "rotated".into();
    let outcome = store
        .refresh_tokens(
            &alice(),
            &version(&seeded),
            store.live_generation(&alice()),
            &rotated,
        )
        .expect("refresh");
    // THEN: committed, and the authorization generation did not move
    assert_eq!(outcome, RefreshOutcome::Committed);
    assert_eq!(generation(&store), before);
}

/// The manifest shape before the generation existed, field for field.
#[derive(serde::Serialize)]
struct LegacyAuthority {
    instance_id: String,
    store_epoch: String,
    commit_revision: u64,
    entries: BTreeMap<String, LegacyEntry>,
}

/// The entry shape before the provider subject existed, field for field.
#[derive(serde::Serialize)]
struct LegacyEntry {
    generation: String,
    token_revision: u64,
    authorization_epoch: u64,
    descriptor_revision: String,
    record_basename: Option<String>,
    record_sha256: Option<String>,
    state: GrantState,
    legacy_migration: Option<String>,
}

impl From<&AuthorityEntry> for LegacyEntry {
    fn from(entry: &AuthorityEntry) -> Self {
        Self {
            generation: entry.generation.clone(),
            token_revision: entry.token_revision,
            authorization_epoch: entry.authorization_epoch,
            descriptor_revision: entry.descriptor_revision.clone(),
            record_basename: entry.record_basename.clone(),
            record_sha256: entry.record_sha256.clone(),
            state: entry.state.clone(),
            legacy_migration: entry.legacy_migration.clone(),
        }
    }
}

#[test]
fn default_generation_manifest_serializes_in_the_old_format() {
    // GIVEN: an authority holding a grant whose generation never moved
    let entry = AuthorityEntry {
        generation: "0123456789abcdef0123456789abcdef".into(),
        token_revision: 1,
        authorization_epoch: 1,
        descriptor_revision: "0".repeat(64),
        record_basename: None,
        record_sha256: None,
        state: GrantState::Revoked,
        legacy_migration: None,
        provider_subject: None,
    };
    let digest = alice().digest().expect("digest");
    let mut current = Authority {
        instance_id: "gateway-instance".into(),
        store_epoch: "0123456789abcdef0123456789abcdef".into(),
        commit_revision: 3,
        entries: BTreeMap::from([(digest.clone(), entry.clone())]),
        authorization_generations: BTreeMap::new(),
        revocation_sequence: 0,
        subject_fences: BTreeMap::new(),
    };
    let legacy = LegacyAuthority {
        instance_id: current.instance_id.clone(),
        store_epoch: current.store_epoch.clone(),
        commit_revision: 3,
        entries: BTreeMap::from([(digest.clone(), LegacyEntry::from(&entry))]),
    };
    // WHEN / THEN: it is byte-identical to the old shape, so older binaries,
    // which refuse unknown fields, still read it
    let old = serde_json::to_vec(&legacy).expect("legacy");
    assert_eq!(serde_json::to_vec(&current).expect("current"), old);
    // AND: the field appears only once a generation actually moves
    current.authorization_generations.insert(digest, 1);
    assert_ne!(serde_json::to_vec(&current).expect("advanced"), old);
}

/// Open the sealed manifest, remove `authorization_generations`, reseal it in
/// place. Asserts the field was present, so the case cannot pass vacuously.
fn strip_generations(config: &StoreConfig) {
    let path = config.authority_dir.join(AUTHORITY_FILE);
    let envelope: TokenEnvelope =
        serde_json::from_slice(&std::fs::read(&path).expect("read manifest")).expect("envelope");
    let aad = authority_aad("current", &config.instance_id).expect("aad");
    let plaintext =
        open_bytes(AUTHORITY_SCHEMA, &KEY, &aad, &envelope, 16_777_216).expect("open the manifest");
    let mut authority: serde_json::Value = serde_json::from_slice(&plaintext).expect("json");
    let removed = authority
        .as_object_mut()
        .expect("manifest object")
        .remove("authorization_generations");
    assert!(
        removed.is_some(),
        "the current manifest must carry the field"
    );
    let resealed = seal_bytes(
        AUTHORITY_SCHEMA,
        "current",
        &KEY,
        &aad,
        serde_json::to_vec(&authority).expect("encode"),
    )
    .expect("reseal");
    let encoded = serde_json::to_string(&resealed).expect("encode envelope");
    std::fs::write(&path, encoded).expect("write the older manifest");
}

impl PersonalAccountStore {
    /// The live authorization generation of `account`, for refresh tests
    /// that must hand the compare-and-swap the generation a lease read.
    pub(in crate::personal_accounts) fn live_generation(&self, account: &AccountKey) -> u64 {
        let digest = account.digest().expect("digest");
        let held = self.lock_authority();
        held.as_ref()
            .map_or(0, |authority| authority.authorization_generation(&digest))
    }
}

#[path = "bounds_fence_tests.rs"]
mod bounds_fence_tests;
