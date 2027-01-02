// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The items the set shows, rebuilt from its state after every change.
//!
//! A changed capability comes before every access request that waits on it;
//! within a kind, the newest first, then by id.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::{
    AccessKey, CapabilityChange, CapabilityFinding, ChangeKey, ChangeReason, DecisionSet,
    FindingKind, LogPos, Serving, display,
};
use crate::identity_grants::GrantScope;

/// An opaque id: a keyed digest of the kind and its identifying tuple, in
/// the canonical JSON array form the discovery entry digest uses.
fn id(key: &[u8; 32], kind: &str, tuple: &Value) -> String {
    let digest = crate::hashing::canonical_json_sha256(&json!([kind, tuple]));
    crate::hashing::hmac_sha256_hex(key, digest.as_bytes())
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339()
}

/// The digest an access request lists and its resolve must repeat: SHA-256
/// over a domain separator, the scope entries (capability, tool, grant
/// scope) and the log positions of every pending refusal, each sorted,
/// duplicates collapsed. Each section opens with its count and each field
/// is length-prefixed, so no two scopes and position sets share an
/// encoding. A change to what the request asks for, or one more refusal of
/// it, changes the digest; the order the refusals arrived in does not. The
/// positions are what a deny closes, so an admin never closes a refusal the
/// listing did not show.
pub(crate) fn scope_digest(scope: &[Value], positions: &[(&str, u64)]) -> String {
    let mut entries: Vec<[String; 3]> = scope
        .iter()
        .map(|entry| {
            let field = |name: &str| {
                entry
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            [field("capability"), field("tool"), field("grant_scope")]
        })
        .collect();
    entries.sort();
    entries.dedup();
    let mut positions = positions.to_vec();
    positions.sort_unstable();
    positions.dedup();
    let mut bytes = b"mcpg/access-request/scope/v3\0".to_vec();
    bytes.extend((entries.len() as u64).to_be_bytes());
    for entry in &entries {
        for part in entry {
            bytes.extend((part.len() as u64).to_be_bytes());
            bytes.extend(part.as_bytes());
        }
    }
    bytes.extend((positions.len() as u64).to_be_bytes());
    for (entry, counter) in positions {
        bytes.extend((entry.len() as u64).to_be_bytes());
        bytes.extend(entry.as_bytes());
        bytes.extend(counter.to_be_bytes());
    }
    crate::hashing::sha256_hex(&bytes)
}

/// Newest first, then by id: the order within one kind.
fn sort(items: &mut [(DateTime<Utc>, Value)]) {
    items.sort_by(|(a_at, a), (b_at, b)| {
        b_at.cmp(a_at)
            .then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
    });
}

/// An item and the time it sorts by.
type Dated = (DateTime<Utc>, Value);

/// Which changed-capability ids each trusted name blocks.
type Blocks = BTreeMap<String, Vec<String>>;

pub(super) fn build(set: &mut DecisionSet) -> Vec<Value> {
    let mut live = Vec::new();
    let (mut changed, mut blocks) = changed_capabilities(set, &mut live);
    let mut unjudged = unjudged_capabilities(set, &mut live, &mut blocks);
    let mut held = lock_findings(set, &mut live);
    let mut requests = access_requests(set, &blocks);
    let mut adopt = adopt_items(set, &mut live);
    let mut unreadable = unreadable_files(set, &mut live);
    // Pruned once, over every kind's ids: a kind pruning alone would drop the
    // first-seen time of every other kind (R11).
    set.first_seen.retain(|seen, _| live.contains(seen));
    for kind in [
        &mut changed,
        &mut unjudged,
        &mut held,
        &mut requests,
        &mut adopt,
        &mut unreadable,
    ] {
        sort(kind);
    }
    changed
        .into_iter()
        .chain(unjudged)
        .chain(held)
        .chain(requests)
        .chain(adopt)
        .chain(unreadable)
        .map(|(_, item)| item)
        .collect()
}

/// The time `item_id` was first shown, recorded as `now` if this is its
/// first, and the id kept live. Takes the set's fields, not the set, so a
/// kind can call it while it reads its own items from the set.
fn first_seen(
    seen: &mut BTreeMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
    item_id: &str,
    live: &mut Vec<String>,
) -> DateTime<Utc> {
    live.push(item_id.to_string());
    *seen.entry(item_id.to_string()).or_insert(now)
}

/// The set's current time, or the epoch before it has one.
fn now(set: &DecisionSet) -> DateTime<Utc> {
    set.now.unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

/// One adopt decision per unmanaged client find; an adopt waits on nothing.
fn adopt_items(set: &mut DecisionSet, live: &mut Vec<String>) -> Vec<Dated> {
    let (key, now) = (set.key, now(set));
    set.adopt
        .iter()
        .map(|find| {
            let item_id = id(&key, "adopt", &json!([find.find_id]));
            let observed = first_seen(&mut set.first_seen, now, &item_id, live);
            (
                observed,
                json!({
                    "id": item_id,
                    "kind": "adopt",
                    "server": {
                        "name": display::name(&key, &find.name),
                        "source": find.source,
                        "config_file": find.config_file,
                        "transport": find.transport,
                        "command": find.command,
                        "url": find.url,
                    },
                    "severity": find.severity,
                    "observed_at": time(observed),
                    "waits_on": [],
                }),
            )
        })
        .collect()
}

/// One decision per client config file that could not be read: its file name
/// and reason class, never its path or contents.
fn unreadable_files(set: &mut DecisionSet, live: &mut Vec<String>) -> Vec<Dated> {
    let (key, now) = (set.key, now(set));
    set.unreadable
        .iter()
        .map(|file| {
            let item_id = id(
                &key,
                "client_config_unreadable",
                &json!([file.source, file.path_digest]),
            );
            let observed = first_seen(&mut set.first_seen, now, &item_id, live);
            (
                observed,
                json!({
                    "id": item_id,
                    "kind": "client_config_unreadable",
                    "source": file.source,
                    "file": file.file,
                    "reason": file.reason.as_str(),
                    "observed_at": time(observed),
                }),
            )
        })
        .collect()
}

/// The changed capabilities, and which trusted name each one blocks.
fn changed_capabilities(set: &mut DecisionSet, live: &mut Vec<String>) -> (Vec<Dated>, Blocks) {
    let (key, now, epoch) = (set.key, now(set), set.items_epoch.to_string());
    let mut blocks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut changed: Vec<Dated> = Vec::new();
    for ((backend, file), change) in &set.changes {
        // A file the lock refuses as shadowing is its own kind of item, unless
        // this pass found it listed under an entry whose digest differs: the
        // held shadowing finding is the older view then.
        let mismatch_now = change
            .key
            .as_ref()
            .is_some_and(|at| at.reason == ChangeReason::Mismatch);
        let shadowing = !mismatch_now
            && set
                .findings
                .get(&(backend.clone(), file.clone()))
                .is_some_and(|found| found.kind == FindingKind::Shadowing);
        if shadowing {
            continue;
        }
        let item_id = id(
            &key,
            "capability_changed",
            &json!([backend, file, change.actual]),
        );
        let observed = first_seen(&mut set.first_seen, now, &item_id, live);
        if let Some(trusted) = &change.loaded_as {
            blocks
                .entry(trusted.clone())
                .or_default()
                .push(item_id.clone());
        }
        // The trust card's own inference, over the changed bytes parsed
        // without their pin check; only its class is kept.
        let scan = crate::capability::parse_capability(&change.content)
            .ok()
            .map(|capability| {
                crate::trust::generator::trust_card_from_capability(&capability)
                    .server
                    .risk_class
            });
        let tool = change.loaded_as.as_deref().map_or_else(
            || display::label(&key, file),
            |trusted| display::name(&key, trusted),
        );
        changed.push((
            observed,
            json!({
                "id": item_id,
                "kind": "capability_changed",
                "scope_digest": capability_digest(
                    &key,
                    &[
                        "capability_changed",
                        backend,
                        file,
                        key_part(change, |at| &at.root),
                        key_part(change, |at| &at.relative),
                        key_part(change, |at| &at.expected),
                        &change.actual,
                        key_part(change, |at| &at.lock_digest),
                        &epoch,
                    ],
                ),
                "backend": display::name(&key, backend),
                "tool": tool,
                "trusted_name": change.loaded_as.is_some(),
                "after": display::summary(&change.content),
                "before": null,
                "before_reason": "no_history",
                "scan": scan,
                "scan_basis": "inferred",
                "scan_reason": scan.is_none().then_some("unparsed"),
                "tools_off": u8::from(change.serving == Serving::Off),
                // Off since this file's tool was first seen off, through edits
                // and passes that could not judge it; the catalogue keeps no
                // time of the unload.
                "off_since": (change.serving == Serving::Off).then(|| {
                    time(first_seen(&mut set.first_seen, now, &off_key(&key, backend, file), live))
                }),
                "observed_at": time(observed),
                "refused_calls": null,
                "refused_calls_reason": "not_linked",
                "waits_on": [],
            }),
        ));
    }
    (changed, blocks)
}

/// The first-seen key of one file's tool outage: by backend and file, not by
/// content, so an edit while the tool is off keeps when it went off.
fn off_key(key: &[u8; 32], backend: &str, file: &str) -> String {
    id(key, "capability_off", &json!([backend, file]))
}

/// One part of a change's lock key for its scope digest: empty for a change
/// with none (a pin mismatch), so its digest still depends on what it has.
fn key_part(change: &CapabilityChange, part: impl Fn(&ChangeKey) -> &String) -> &str {
    change.key.as_ref().map_or("", |at| part(at).as_str())
}

/// The backend and change whose changed item has `item_id`, if it is one.
pub(super) fn change_of(set: &DecisionSet, item_id: &str) -> Option<(String, CapabilityChange)> {
    set.changes.iter().find_map(|((backend, file), change)| {
        let listed = id(
            &set.key,
            "capability_changed",
            &json!([backend, file, change.actual]),
        );
        (listed == item_id).then(|| (backend.clone(), change.clone()))
    })
}

/// One item per changed capability file its pass could not read or parse:
/// its tool named as the change's item names it, a reason class, never the
/// path, bytes or error. The capability stays off while it is listed, so it
/// blocks the trusted name as the change does.
fn unjudged_capabilities(
    set: &mut DecisionSet,
    live: &mut Vec<String>,
    blocks: &mut Blocks,
) -> Vec<Dated> {
    let (key, now) = (set.key, now(set));
    let mut listed = Vec::new();
    for ((backend, file), bad) in &set.unjudged {
        // Not the reason: a file turning from unreadable to garbled is the
        // same item, keeping when it was first seen.
        let item_id = id(&key, "capability_unreadable", &json!([backend, file]));
        let observed = first_seen(&mut set.first_seen, now, &item_id, live);
        // A pass that could not judge the file says nothing of its tool: an
        // outage it was in keeps its start.
        let off = off_key(&key, backend, file);
        if set.first_seen.contains_key(&off) {
            live.push(off);
        }
        if let Some(trusted) = &bad.loaded_as {
            blocks
                .entry(trusted.clone())
                .or_default()
                .push(item_id.clone());
        }
        let tool = bad.loaded_as.as_deref().map_or_else(
            || display::label(&key, file),
            |trusted| display::name(&key, trusted),
        );
        listed.push((
            observed,
            json!({
                "id": item_id,
                "kind": "capability_unreadable",
                "backend": display::name(&key, backend),
                "tool": tool,
                "trusted_name": bad.loaded_as.is_some(),
                "reason": bad.reason.as_str(),
                "observed_at": time(observed),
                "waits_on": [],
            }),
        ));
    }
    listed
}

/// The digest a capability item lists and its accept must repeat: a keyed
/// SHA-256 (the set's key, as the item ids and name labels use) over a domain
/// separator and the parts, each length-prefixed. A reader of the list cannot
/// test a guess at the path or the bytes against it, nor match one across
/// installations. The list shows only this digest, never the parts.
pub(crate) fn capability_digest(key: &[u8; 32], parts: &[&str]) -> String {
    let mut bytes = b"mcpg/capability-item/scope/v2\0".to_vec();
    bytes.extend((parts.len() as u64).to_be_bytes());
    for part in parts {
        bytes.extend((part.len() as u64).to_be_bytes());
        bytes.extend(part.as_bytes());
    }
    crate::hashing::hmac_sha256_hex(key, &bytes)
}

/// The kind a lock finding is listed as.
const fn finding_kind(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::Unapproved => "capability_unapproved",
        FindingKind::Shadowing => "capability_shadows",
        FindingKind::NotLoadable => "capability_not_loadable",
        FindingKind::LockMissing => "capability_lock_missing",
        FindingKind::LockCorrupt => "capability_lock_corrupt",
        FindingKind::LockUnusable => "capability_lock_unusable",
        FindingKind::LockMisplaced => "capability_lock_misplaced",
    }
}

/// The backend and finding whose item has `item_id`, if it is a lock finding's.
pub(super) fn finding_of(set: &DecisionSet, item_id: &str) -> Option<(String, CapabilityFinding)> {
    set.findings.iter().find_map(|((backend, file), found)| {
        let listed = id(&set.key, finding_kind(found.kind), &json!([backend, file]));
        (listed == item_id).then(|| (backend.clone(), found.clone()))
    })
}

/// One item per file the lock holds back or has not approved: its name as a
/// keyed label (it was read from the file's bytes), a digest of what an
/// approval would pin, never the path or the bytes.
fn lock_findings(set: &mut DecisionSet, live: &mut Vec<String>) -> Vec<Dated> {
    let (key, now, epoch) = (set.key, now(set), set.items_epoch.to_string());
    let mut listed = Vec::new();
    for ((backend, file), found) in &set.findings {
        // One file is one item. A change or an unreadable item for a file is
        // newer than the not-loadable or unlisted finding its last load left,
        // and an unreadable one is newer than a shadowing finding too.
        let owner = (backend.clone(), file.clone());
        let unjudged = set.unjudged.contains_key(&owner);
        let mismatch_now = set
            .changes
            .get(&owner)
            .and_then(|change| change.key.as_ref())
            .is_some_and(|at| at.reason == ChangeReason::Mismatch);
        let newer = match found.kind {
            FindingKind::NotLoadable | FindingKind::Unapproved => {
                unjudged || set.changes.contains_key(&owner)
            }
            FindingKind::Shadowing => unjudged || mismatch_now,
            _ => false,
        };
        if newer {
            continue;
        }
        let kind = finding_kind(found.kind);
        // Bytes that do not parse give no name: labelled by the file then.
        let name = if found.name.is_empty() {
            file
        } else {
            &found.name
        };
        let item_id = id(&key, kind, &json!([backend, file]));
        let observed = first_seen(&mut set.first_seen, now, &item_id, live);
        listed.push((
            observed,
            json!({
                "id": item_id,
                "kind": kind,
                "backend": display::name(&key, backend),
                "tool": display::label(&key, name),
                "scope_digest": capability_digest(
                    &key,
                    &[
                        kind,
                        &found.root,
                        &found.relative,
                        &found.digest,
                        &found.lock_digest,
                        &epoch,
                    ],
                ),
                "observed_at": time(observed),
                "waits_on": [],
            }),
        ));
    }
    listed
}

/// One access request being gathered from its open capabilities.
struct Open<'a> {
    scope: Vec<Value>,
    /// Every pending refusal of the request, by log position.
    positions: Vec<(&'a str, u64)>,
    capabilities: Vec<&'a str>,
    refused: usize,
    first: DateTime<Utc>,
    newest: DateTime<Utc>,
}

/// The open access requests, one per subject and agent, each waiting on the
/// changed capabilities its scope names.
fn access_requests(set: &DecisionSet, blocks: &Blocks) -> Vec<Dated> {
    let key = set.key;
    let mut open: BTreeMap<&AccessKey, Open<'_>> = BTreeMap::new();
    for ((access, capability), requested) in &set.requested {
        let pending: Vec<DateTime<Utc>> = requested.pending(set.edge).copied().collect();
        let (Some(first), Some(newest)) = (pending.iter().min(), pending.iter().max()) else {
            continue;
        };
        if set.covered(access, capability, requested) {
            continue;
        }
        let entry = open.entry(access).or_insert_with(|| Open {
            scope: Vec::new(),
            positions: Vec::new(),
            capabilities: Vec::new(),
            refused: 0,
            first: *first,
            newest: *newest,
        });
        entry.scope.push(json!({
            "capability": display::name(&key, capability),
            "tool": requested.tool.as_deref().map(|tool| display::name(&key, tool)),
            "grant_scope": requested.scope,
            "read_only": requested.scope == Some(GrantScope::Read),
        }));
        entry.positions.extend(
            requested
                .pending_refusals(set.edge)
                .map(|(pos, _)| (pos.entry.as_str(), pos.counter)),
        );
        entry.capabilities.push(capability);
        entry.refused += pending.len();
        entry.first = entry.first.min(*first);
        entry.newest = entry.newest.max(*newest);
    }
    let mut requests = Vec::new();
    for (access, request) in open {
        let waits_on: Vec<&String> = request
            .capabilities
            .iter()
            .filter_map(|capability| blocks.get(*capability))
            .flatten()
            .collect();
        let tuple = json!([access.authority, access.subject, access.agent]);
        let scope_digest = scope_digest(&request.scope, &request.positions);
        requests.push((
            request.newest,
            json!({
                "id": id(&key, "access_request", &tuple),
                "kind": "access_request",
                "subject": {
                    "authority": display::authority(&key, &access.authority),
                    "id": display::name(&key, &access.subject),
                },
                "agent": display::agent(&key, &access.agent),
                "scope": request.scope,
                "scope_digest": scope_digest,
                "server_tools_total": null,
                "server_tools_total_reason": "not_tracked",
                "refused_calls": request.refused,
                "first": time(request.first),
                "observed_at": time(request.newest),
                "waits_on": waits_on,
                "note": null,
                "note_reason": "not_recorded",
                "policy": null,
                "policy_reason": "not_recorded",
                "severity": null,
                "severity_reason": "not_rated",
            }),
        ));
    }

    requests
}

/// Each open capability of a request with the position of every refusal
/// still pending on it.
pub(crate) type Entries = Vec<(String, Vec<LogPos>)>;

/// One open access request as a resolve needs it: the listed item, whose
/// digest the admin saw, and the raw parts a decision names.
pub(crate) struct OpenRequest {
    /// The item exactly as listed.
    pub(crate) item: Value,
    /// The subject's authority.
    pub(crate) authority: String,
    /// The subject id.
    pub(crate) subject: String,
    /// The proven agent, `source:id`.
    pub(crate) agent: String,
    /// Each open capability with every pending refusal's position.
    pub(crate) entries: Entries,
}

/// The open access request with `item_id`, or `None` if none is open. The
/// raw parts use the same open-ness rule as the list, so they are the
/// refusals its digest covers.
pub(super) fn open_request(set: &DecisionSet, item_id: &str) -> Option<OpenRequest> {
    let item = set
        .items
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(item_id))?
        .clone();
    let mut found: Option<(&AccessKey, Entries)> = None;
    for ((access, capability), requested) in &set.requested {
        let tuple = json!([access.authority, access.subject, access.agent]);
        if id(&set.key, "access_request", &tuple) != item_id {
            continue;
        }
        let pending: Vec<LogPos> = requested
            .pending_refusals(set.edge)
            .map(|(pos, _)| pos.clone())
            .collect();
        if pending.is_empty() || set.covered(access, capability, requested) {
            continue;
        }
        found
            .get_or_insert_with(|| (access, Vec::new()))
            .1
            .push((capability.clone(), pending));
    }
    let (access, entries) = found?;
    Some(OpenRequest {
        item,
        authority: access.authority.clone(),
        subject: access.subject.clone(),
        agent: access.agent.clone(),
        entries,
    })
}
