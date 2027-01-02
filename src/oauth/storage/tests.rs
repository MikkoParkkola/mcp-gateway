// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use super::*;
mod client_id;

// =========================================================================
// TokenInfo::from_response
// =========================================================================

#[test]
fn test_token_expiry() {
    // Token that expires in 1 hour
    let token = TokenInfo::from_response("test_token".to_string(), None, None, Some(3600), None);
    assert!(!token.is_expired());

    // Token that expired
    let mut expired = token.clone();
    expired.expires_at = Some(0);
    assert!(expired.is_expired());
}

#[test]
fn debug_redacts_secret_fields() {
    // The manual `Debug` impl must never leak the access token, refresh
    // token, or client secret into logs / traces / error context.
    let token = TokenInfo {
        access_token: "ACCESS-SECRET-VALUE".to_string(),
        token_type: "Bearer".to_string(),
        refresh_token: Some("REFRESH-SECRET-VALUE".to_string()),
        expires_at: Some(4_102_444_800),
        scope: Some("read write".to_string()),
        token_endpoint: Some("https://idp.example/token".to_string()),
        client_id: Some("public-client-id".to_string()),
        client_secret: Some("CLIENT-SECRET-VALUE".to_string()),
        lifetime_secs: None,
    };

    let dbg = format!("{token:?}");
    for secret in [
        "ACCESS-SECRET-VALUE",
        "REFRESH-SECRET-VALUE",
        "CLIENT-SECRET-VALUE",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked secret {secret}: {dbg}");
    }
    assert!(
        dbg.contains("<redacted>"),
        "expected redaction marker: {dbg}"
    );
    // Non-secret metadata remains visible for diagnostics.
    assert!(dbg.contains("Bearer"), "token_type should stay visible");
    assert!(
        dbg.contains("public-client-id"),
        "client_id is not a secret"
    );
}

#[test]
fn test_token_no_expiry() {
    let token = TokenInfo::from_response("test_token".to_string(), None, None, None, None);
    assert!(!token.is_expired());
}

#[test]
fn from_response_sets_default_token_type() {
    let token = TokenInfo::from_response("tok".to_string(), None, None, None, None);
    assert_eq!(token.token_type, "Bearer");
}

#[test]
fn from_response_preserves_custom_token_type() {
    let token =
        TokenInfo::from_response("tok".to_string(), Some("MAC".to_string()), None, None, None);
    assert_eq!(token.token_type, "MAC");
}

#[test]
fn from_response_stores_refresh_token() {
    let token = TokenInfo::from_response(
        "access".to_string(),
        None,
        Some("refresh_123".to_string()),
        None,
        None,
    );
    assert_eq!(token.refresh_token, Some("refresh_123".to_string()));
}

#[test]
fn from_response_calculates_expiry() {
    let token = TokenInfo::from_response("tok".to_string(), None, None, Some(3600), None);
    assert!(token.expires_at.is_some());
    // Should be roughly now + 3600
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let diff = token.expires_at.unwrap() - now;
    assert!((3598..=3602).contains(&diff)); // allow 2 sec slack
}

#[test]
fn from_response_no_expiry_when_none() {
    let token = TokenInfo::from_response("tok".to_string(), None, None, None, None);
    assert!(token.expires_at.is_none());
}

#[test]
fn from_response_stores_scope() {
    let token = TokenInfo::from_response(
        "tok".to_string(),
        None,
        None,
        None,
        Some("read write".to_string()),
    );
    assert_eq!(token.scope, Some("read write".to_string()));
}

// =========================================================================
// TokenInfo::is_expired
// =========================================================================

#[test]
fn is_expired_with_60_second_buffer() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Token that "expires" in 30 seconds - within 60s buffer, so treated as expired
    let token = TokenInfo {
        expires_at: Some(now + 30),
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    assert!(token.is_expired());
}

#[test]
fn is_not_expired_beyond_buffer() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Token expires in 120 seconds - well beyond 60s buffer
    let token = TokenInfo {
        expires_at: Some(now + 120),
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    assert!(!token.is_expired());
}

// =========================================================================
// TokenInfo::time_until_expiry
// =========================================================================

#[test]
fn time_until_expiry_future_token() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = TokenInfo {
        expires_at: Some(now + 3600),
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    let ttl = token.time_until_expiry().unwrap();
    assert!(ttl.as_secs() >= 3598 && ttl.as_secs() <= 3601);
}

#[test]
fn time_until_expiry_expired_token() {
    let token = TokenInfo {
        expires_at: Some(0), // long expired
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    assert!(token.time_until_expiry().is_none());
}

#[test]
fn time_until_expiry_no_expiry() {
    let token = TokenInfo {
        expires_at: None,
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    assert!(token.time_until_expiry().is_none());
}

// =========================================================================
// TokenInfo serialization roundtrip
// =========================================================================

#[test]
fn token_info_serialization_roundtrip() {
    let original = TokenInfo::from_response(
        "access_token_xyz".to_string(),
        Some("Bearer".to_string()),
        Some("refresh_abc".to_string()),
        Some(7200),
        Some("read write".to_string()),
    );
    let json = serde_json::to_string(&original).unwrap();
    let restored: TokenInfo = serde_json::from_str(&json).unwrap();
    assert_eq!(restored.access_token, original.access_token);
    assert_eq!(restored.token_type, original.token_type);
    assert_eq!(restored.refresh_token, original.refresh_token);
    assert_eq!(restored.expires_at, original.expires_at);
    assert_eq!(restored.scope, original.scope);
}

// =========================================================================
// TokenStorage - storage_key
// =========================================================================

#[test]
fn storage_key_is_deterministic() {
    let k1 = TokenStorage::storage_key("backend1", "http://localhost");
    let k2 = TokenStorage::storage_key("backend1", "http://localhost");
    assert_eq!(k1, k2);
}

#[test]
fn storage_key_differs_for_different_inputs() {
    let k1 = TokenStorage::storage_key("backend1", "http://localhost");
    let k2 = TokenStorage::storage_key("backend2", "http://localhost");
    let k3 = TokenStorage::storage_key("backend1", "http://other");
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
}

#[test]
fn storage_key_has_expected_length() {
    let key = TokenStorage::storage_key("test", "http://example.com");
    assert_eq!(key.len(), 16); // first 16 hex chars of SHA256
}

// =========================================================================
// TokenStorage - save/load/delete roundtrip
// =========================================================================

#[test]
fn storage_save_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();

    let token = TokenInfo::from_response(
        "my_access_token".to_string(),
        Some("Bearer".to_string()),
        Some("my_refresh".to_string()),
        Some(3600),
        Some("read".to_string()),
    );

    storage
        .save("mybackend", "http://localhost:8080", &token)
        .unwrap();

    let loaded = storage.load("mybackend", "http://localhost:8080").unwrap();
    assert_eq!(loaded.access_token, "my_access_token");
    assert_eq!(loaded.refresh_token, Some("my_refresh".to_string()));
}

#[test]
fn storage_load_nonexistent_returns_none() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    assert!(storage.load("nonexistent", "http://localhost").is_none());
}

#[test]
fn storage_delete_removes_token() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();

    let token = TokenInfo::from_response("tok".to_string(), None, None, None, None);
    storage.save("backend", "http://localhost", &token).unwrap();
    assert!(storage.load("backend", "http://localhost").is_some());

    storage.delete("backend", "http://localhost").unwrap();
    assert!(storage.load("backend", "http://localhost").is_none());
}

#[test]
fn storage_delete_nonexistent_is_ok() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    // Should not error when deleting non-existent token
    storage
        .delete("no_such_backend", "http://localhost")
        .unwrap();
}

#[test]
fn storage_overwrite_updates_token() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();

    let token1 = TokenInfo::from_response("token_v1".to_string(), None, None, None, None);
    storage
        .save("backend", "http://localhost", &token1)
        .unwrap();

    let token2 = TokenInfo::from_response("token_v2".to_string(), None, None, None, None);
    storage
        .save("backend", "http://localhost", &token2)
        .unwrap();

    let loaded = storage.load("backend", "http://localhost").unwrap();
    assert_eq!(loaded.access_token, "token_v2");
}

#[test]
fn storage_creates_directory_if_missing() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("deeply").join("nested").join("oauth");
    let storage = TokenStorage::new(nested).unwrap();

    let token = TokenInfo::from_response("tok".to_string(), None, None, None, None);
    storage.save("b", "http://localhost", &token).unwrap();
    assert!(storage.load("b", "http://localhost").is_some());
}

/// The token file is REPLACED, never written into whatever already sits at
/// that path (Decision D, the unauthenticated network posture design).
///
/// `fs::write` followed by `set_permissions` puts the access token inside a
/// file created at the process umask, or inside an existing file whose mode
/// somebody else chose, and only then tightens it. The secret is readable
/// for the whole write. A fresh inode is the observable proof that the
/// bytes never entered the old file: `rename` gives the destination the
/// scratch file's identity, an in-place write keeps the old one.
// Unix-only: compares (dev, ino) file identity via MetadataExt, which Windows std metadata does not expose.
#[cfg(unix)]
#[test]
fn saving_a_token_replaces_the_file_rather_than_writing_into_it() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    let path = storage.token_path("b", "http://localhost");

    // A world-readable file already at the destination: a token left by an
    // older build, or a path an operator created.
    fs::write(&path, "{}").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let before = fs::metadata(&path).unwrap().ino();

    let token = TokenInfo::from_response("secret-token".to_string(), None, None, None, None);
    storage.save("b", "http://localhost", &token).unwrap();

    let after = fs::metadata(&path).unwrap();
    assert_ne!(
        before,
        after.ino(),
        "the token was written into the pre-existing world-readable file"
    );
    assert_eq!(
        after.permissions().mode() & 0o777,
        0o600,
        "the token file must be owner-only"
    );
}

/// MIK-8344: the async save gives up on a repair lock another process never
/// releases, at its bound, and leaves the final and no temp file behind.
#[tokio::test(start_paused = true)]
async fn a_polled_save_gives_up_on_a_held_repair_lock_at_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let store = TokenStorage::new(dir.path().to_path_buf()).expect("create store");
    let (backend, resource) = ("held", "http://127.0.0.1:1/mcp");
    let path = store.client_path(backend, resource);
    std::fs::write(&path, "not json").unwrap();
    let lock_path = store.client_lock_path(backend, resource);
    // Taken with one non-blocking probe: `acquire` reads the real clock on Windows.
    let Ok(crate::fs_lock::Attempt::Taken(_held)) =
        crate::fs_lock::ExclusiveFileLock::try_lease(&lock_path)
    else {
        panic!("the fresh repair lock must be free for the fixture to hold it");
    };
    let before = crate::fs_lock::lock_attempts(&lock_path);

    // The 200 ms bound and the 50 ms poll live only in the lease. The clock is
    // paused, so the row reads no wall clock. The save is stepped by hand, one
    // millisecond of virtual time at a time, instead of awaited. After each
    // step the lock's probe count is read, so the row records the virtual
    // instant of every probe and of the give-up. They come from the lease's own
    // timers, not from our step: a 175 or 199 ms deadline, or a 40 or 60 ms poll
    // interval, each moves an instant and turns this row red. And with the
    // deadline check gone the lease would spin on a timer already due and
    // starve an outer timeout, so a regression must fail by running out of
    // steps, never hang.
    let started = tokio::time::Instant::now();
    // limit-under-test (paused-clock): virtual time, the 200 ms bound is exact and reads no wall clock
    let save = store.save_client_id_polled(backend, resource, "ours", Duration::from_millis(200));
    tokio::pin!(save);
    let (mut saved, mut seen, mut probes) = (None, before, Vec::new());
    for _ in 0..250 {
        let step = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(save.as_mut(), cx))
        });
        let polled = step.await;
        let now = crate::fs_lock::lock_attempts(&lock_path);
        if now > seen {
            probes.extend(std::iter::repeat_n(started.elapsed(), now - seen));
            seen = now;
        }
        match polled {
            std::task::Poll::Ready(result) => {
                saved = Some(result);
                break;
            }
            // Our own 1 ms sleep advances the paused clock; the lease's timers
            // fire at their own instants on the way, and the timer driver has
            // handled every one due before this task runs again.
            // limit-under-test (paused-clock): virtual time, this sleep advances the paused clock
            std::task::Poll::Pending => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
    let saved = saved.expect("the polled save must give up by its 200 ms bound");
    assert_eq!(
        started.elapsed(),
        // limit-under-test (paused-clock): virtual time, the elapsed value is exactly the bound
        Duration::from_millis(200),
        "the save must give up exactly at its bound"
    );
    // One probe at the start, one per 50 ms poll, and the last at the deadline.
    // limit-under-test (paused-clock): virtual time, each probe lands on its own instant
    let want = [0, 50, 100, 150, 200].map(Duration::from_millis);
    assert_eq!(
        probes, want,
        "the lease probes every 50 ms until its 200 ms bound"
    );

    assert!(
        matches!(&saved, Err(Error::OAuth(m)) if m.contains("still held")),
        "{saved:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// MIK-8344: with the repair lock free, the async save heals a corrupt
/// final exactly as the synchronous one does.
#[tokio::test]
async fn a_polled_save_heals_a_corrupt_final_when_the_lock_is_free() {
    let dir = tempfile::tempdir().unwrap();
    let store = TokenStorage::new(dir.path().to_path_buf()).expect("create store");
    let (backend, resource) = ("healed", "http://127.0.0.1:1/mcp");
    std::fs::write(store.client_path(backend, resource), "not json").unwrap();

    let saved = store
        .save_client_id_polled(backend, resource, "ours", Duration::from_secs(20))
        .await;

    assert_eq!(saved.unwrap(), "ours");
    assert_eq!(
        store.load_client_id(backend, resource).as_deref(),
        Some("ours")
    );
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// MIK-8202 P3 O1 (access): on a clock before 1970, a backend token reads as
/// expired whatever its stamp, so the caller refreshes or refuses rather than
/// using it. Red on the seam: the unreadable clock reads as 0 and
/// `0 + 60 >= expires_at` is false, so a token that expired an hour ago is
/// used. Mutant: an unreadable clock answers Live.
#[test]
fn an_unreadable_clock_reads_every_token_as_expired() {
    let now = crate::clock::unix_secs().expect("now");
    let token = |expires_at| TokenInfo {
        expires_at: Some(expires_at),
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    let (stale, fresh) = (token(now - 3600), token(now + 86_400));
    let _clock = crate::clock::test_clock::before_epoch();
    assert!(stale.is_expired(), "a token that expired an hour ago");
    assert!(
        fresh.is_expired(),
        "an unreadable clock cannot date a live one"
    );
}

/// The caller gets the buffer that was decrypted, which it wipes, and not a
/// copy of it: there is still room for the 16 bytes of the seal.
#[test]
fn the_opened_bytes_are_the_decrypted_buffer_itself() {
    let (key, text) = ([7_u8; 32], b"a sign-in".to_vec());
    let sealed = crate::sealed::seal_bytes("test", "id", &key, b"bound", text.clone()).unwrap();
    let opened = crate::sealed::open_bytes("test", &key, b"bound", &sealed, 64).unwrap();
    assert!(opened == text, "another text came out");
    assert!(opened.capacity() >= text.len() + 16, "this is a copy");
}

/// A fresh envelope that opens to anything but what went in is never written.
#[test]
fn an_envelope_that_opens_to_something_else_is_refused() {
    let bytes = |text: &str| crate::wiped_bytes::WipedBytes::new(text.as_bytes().to_vec());
    let text = bytes("a sign-in");
    assert!(sealed_file::opens_to(&bytes("a sign-in"), &text).is_ok());
    for other in ["", "a sign-i", "a sign-in ", "a sign-on"] {
        let answer = sealed_file::opens_to(&bytes(other), &text);
        assert!(answer.is_err(), "{other:?} was accepted");
    }
}
