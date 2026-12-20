// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The answer to an accept the gateway cannot write: the one lock entry to add
//! by hand, given only where the write would have happened.

use std::path::Path;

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

/// Make `path` read-only the way the platform does it: the mode bits on unix,
/// the read-only attribute elsewhere.
fn make_read_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).expect("chmod");
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(path).expect("metadata").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions).expect("read-only attribute");
    }
}

/// Undo [`make_read_only`], so the folder can be removed.
fn make_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(path).expect("metadata").permissions();
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "off unix the attribute is the read-only flag, not a mode"
        )]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions).expect("writable again");
    }
}

/// A read-only lock tells the approver the one entry to add by hand: 409
/// `lock_not_writable` with `entry_to_add`, and nothing else new in the answer.
#[tokio::test]
async fn a_read_only_lock_is_answered_with_the_entry_to_add() {
    let text = cap("fresh", "a new one");
    let bench = Bench::start(&[("b.yaml", text.clone())], &[]).await;
    let body = bench.listed(NEW).await;
    let item = of_kind(&body, NEW)[0].clone();
    let id = item["id"].as_str().unwrap().to_owned();
    let lock = bench.cfg.path().join("capabilities.lock");
    make_read_only(&lock);
    let (status, reply) = bench.resolve_as(APPROVER, &id, &accept(&item)).await;
    make_writable(&lock);
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(reply["error"], json!("lock_not_writable"), "{reply}");
    assert_eq!(
        reply["entry_to_add"],
        json!(line("b.yaml", &text, "fresh")),
        "{reply}"
    );
    let mut keys: Vec<_> = reply.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["entry_to_add", "error", "message"]);
}

/// A hard-linked lock and a config directory the gateway cannot write give the
/// same answer (unix: the mode bits and the link count decide it).
#[cfg(unix)]
#[tokio::test]
async fn a_hard_linked_lock_and_an_unwritable_directory_are_answered_with_the_entry_to_add() {
    use std::os::unix::fs::PermissionsExt as _;
    let text = cap("fresh", "a new one");
    let bench = Bench::start(&[("b.yaml", text.clone())], &[]).await;
    let body = bench.listed(NEW).await;
    let item = of_kind(&body, NEW)[0].clone();
    let id = item["id"].as_str().unwrap().to_owned();
    let want = line("b.yaml", &text, "fresh");
    let lock = bench.cfg.path().join("capabilities.lock");
    std::fs::hard_link(&lock, bench.cfg.path().join("alias.lock")).expect("a second name");
    let linked = bench.resolve_as(APPROVER, &id, &accept(&item)).await;
    std::fs::remove_file(bench.cfg.path().join("alias.lock")).expect("unlink");
    let dir = bench.cfg.path();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let unwritable = bench.resolve_as(APPROVER, &id, &accept(&item)).await;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    for (case, (status, reply)) in [("hard-linked", linked), ("directory", unwritable)] {
        assert_eq!(status, StatusCode::CONFLICT, "{case}: {reply}");
        assert_eq!(
            reply["error"],
            json!("lock_not_writable"),
            "{case}: {reply}"
        );
        assert_eq!(reply["entry_to_add"], json!(want), "{case}: {reply}");
    }
}

/// The entry is given only at the point where the write would have happened:
/// no earlier refusal (no approval permission, an unknown id, a stale scope
/// digest, an item of another kind) carries it, and what it carries is that
/// one entry: never the root, the config directory, the lock or another file.
/// The lock is read-only throughout, so a request that reached the writer
/// would have been given the line.
#[tokio::test]
async fn the_entry_to_add_is_given_only_where_the_write_would_have_happened() {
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
    make_read_only(&lock);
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
    make_writable(&lock);
    for ((case, (code, reply)), want) in refused.iter().zip([
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::CONFLICT,
        StatusCode::UNPROCESSABLE_ENTITY,
    ]) {
        assert_eq!(*code, want, "{case}: {reply}");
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
    let root_name = bench.root.path().file_name().unwrap().to_str().unwrap();
    let cfg_name = bench.cfg.path().file_name().unwrap().to_str().unwrap();
    let other = crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes());
    for hidden in [
        root,
        cfg,
        root_name,
        cfg_name,
        "capabilities.lock",
        "a.yaml",
        "s.yaml",
        other.as_str(),
    ] {
        assert!(!shown.contains(hidden), "{hidden} is in {shown}");
    }
}

/// A file edited after it was listed, with a lock the gateway cannot write,
/// is a plain 409 `scope_changed`: the line is never built from the listing,
/// only from the file and lock as they are now, so no stale digest is given.
#[tokio::test]
async fn a_file_changed_since_it_was_listed_gives_no_entry_to_add() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let body = bench.listed(NEW).await;
    let item = of_kind(&body, NEW)[0].clone();
    let id = item["id"].as_str().unwrap().to_owned();
    std::fs::write(bench.file("b.yaml"), cap("fresh", "edited since")).expect("edit");
    let lock = bench.cfg.path().join("capabilities.lock");
    make_read_only(&lock);
    let (status, reply) = bench.resolve_as(APPROVER, &id, &accept(&item)).await;
    make_writable(&lock);
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(reply["error"], json!("scope_changed"), "{reply}");
    assert!(reply.get("entry_to_add").is_none(), "{reply}");
}

/// A path with characters a lock must quote is given the way the lock writes it.
#[tokio::test]
async fn the_entry_to_add_is_quoted_as_the_lock_writes_it() {
    let text = cap("fresh", "a new one");
    let bench = Bench::start(&[("odd #name.yaml", text.clone())], &[]).await;
    let body = bench.listed(NEW).await;
    let item = of_kind(&body, NEW)[0].clone();
    let id = item["id"].as_str().unwrap().to_owned();
    let lock = bench.cfg.path().join("capabilities.lock");
    make_read_only(&lock);
    let (_, reply) = bench.resolve_as(APPROVER, &id, &accept(&item)).await;
    make_writable(&lock);
    assert_eq!(
        reply["entry_to_add"],
        json!(line("odd #name.yaml", &text, "fresh")),
        "{reply}"
    );
}
