// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The answer to an accept the gateway cannot write: the one lock entry to add
//! by hand, given only where the write would have happened.

use super::super::resolve::Held;
use super::lock::{Bench, NEW, accept, cap, of_kind};
use super::*;

const APPROVER: Held = Held {
    grant: false,
    approve: true,
};

/// The entry line the lock holds for `relative`, as the operator adds it.
fn line(relative: &str, text: &str, name: &str) -> String {
    format!(
        "\"{relative}\": {{sha256: \"{}\", name: \"{name}\"}}",
        crate::hashing::sha256_hex(text.as_bytes())
    )
}

/// A gateway that cannot write the lock tells the approver the one entry to
/// add by hand: a read-only lock, a hard-linked lock and a config directory
/// it cannot write each answer 409 `lock_not_writable` with `entry_to_add`,
/// and nothing else new in the answer.
#[cfg(unix)]
#[tokio::test]
async fn a_lock_the_gateway_cannot_write_is_answered_with_the_entry_to_add() {
    use std::os::unix::fs::PermissionsExt as _;
    let text = cap("fresh", "a new one");
    let bench = Bench::start(&[("b.yaml", text.clone())], &[]).await;
    let body = bench.listed(NEW).await;
    let item = of_kind(&body, NEW)[0].clone();
    let id = item["id"].as_str().unwrap().to_owned();
    let want = line("b.yaml", &text, "fresh");
    let lock = bench.cfg.path().join("capabilities.lock");
    let mut answers = Vec::new();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).expect("chmod");
    answers.push((
        "read-only",
        bench.resolve_as(APPROVER, &id, &accept(&item)).await,
    ));
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    std::fs::hard_link(&lock, bench.cfg.path().join("alias.lock")).expect("a second name");
    answers.push((
        "hard-linked",
        bench.resolve_as(APPROVER, &id, &accept(&item)).await,
    ));
    std::fs::remove_file(bench.cfg.path().join("alias.lock")).expect("unlink");
    let dir = bench.cfg.path();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    answers.push((
        "directory",
        bench.resolve_as(APPROVER, &id, &accept(&item)).await,
    ));
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    for (case, (status, reply)) in answers {
        assert_eq!(status, StatusCode::CONFLICT, "{case}: {reply}");
        assert_eq!(
            reply["error"],
            json!("lock_not_writable"),
            "{case}: {reply}"
        );
        assert_eq!(reply["entry_to_add"], json!(want), "{case}: {reply}");
        let mut keys: Vec<_> = reply.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["entry_to_add", "error", "message"], "{case}");
    }
}

/// The entry is given only at the point where the write would have happened:
/// no earlier refusal (no approval permission, an unknown id, a stale scope
/// digest, an item of another kind) carries it, and what it carries is that
/// one entry: never the root, the config directory, the lock or another file.
#[cfg(unix)]
#[tokio::test]
async fn the_entry_to_add_is_given_only_where_the_write_would_have_happened() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::start(
        &[
            ("b.yaml", cap("fresh", "a new one")),
            ("s.yaml", cap("approved", "an impostor")),
        ],
        &[],
    )
    .await;
    let body = bench.listed(NEW).await;
    let item = of_kind(&body, NEW)[0].clone();
    let id = item["id"].as_str().unwrap().to_owned();
    let shadow = of_kind(
        &bench.listed("capability_shadows").await,
        "capability_shadows",
    )[0]
    .clone();
    let lock = bench.cfg.path().join("capabilities.lock");
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).expect("chmod");
    let grant_only = Held {
        grant: true,
        approve: false,
    };
    let mut stale = accept(&item);
    stale["scope_digest"] = json!("a".repeat(64));
    let refused = [
        (
            "no approval permission",
            bench.resolve_as(grant_only, &id, &accept(&item)).await,
        ),
        (
            "unknown id",
            bench.resolve_as(APPROVER, "nope", &accept(&item)).await,
        ),
        (
            "stale scope digest",
            bench.resolve_as(APPROVER, &id, &stale).await,
        ),
        (
            "another kind",
            bench
                .resolve_as(APPROVER, shadow["id"].as_str().unwrap(), &accept(&shadow))
                .await,
        ),
    ];
    let (status, given) = bench.resolve_as(APPROVER, &id, &accept(&item)).await;
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    for (case, (code, reply)) in &refused {
        assert!(
            reply.get("entry_to_add").is_none(),
            "{case} ({code}) gave the entry: {reply}"
        );
    }
    assert_eq!(status, StatusCode::CONFLICT, "{given}");
    assert!(given["entry_to_add"].is_string(), "{given}");
    let shown = given.to_string();
    let root = bench.root.path().to_str().unwrap();
    let cfg = bench.cfg.path().to_str().unwrap();
    let other = crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes());
    for hidden in [
        root,
        cfg,
        "capabilities.lock",
        "a.yaml",
        "s.yaml",
        other.as_str(),
    ] {
        assert!(!shown.contains(hidden), "{hidden} is in {shown}");
    }
}
