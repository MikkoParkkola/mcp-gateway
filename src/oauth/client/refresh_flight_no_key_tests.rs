// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A refresh token that may be used up, on a machine without a ready key.

use super::*;
use crate::oauth::storage::{MemoryKeys, TokenStorage};

/// The provider may have used the refresh token up. It leaves the unencrypted
/// file although no key can be had, so no later start sends it again.
#[tokio::test]
async fn a_spent_token_leaves_an_unencrypted_file_without_a_ready_key() {
    let (locked, lost) = (MemoryKeys::ready(), MemoryKeys::ready());
    locked.lock();
    lost.lose();
    for (case, keys) in [("locked", locked), ("lost", lost)] {
        let server = TokenServer::start(&[]).await;
        let dir = tempfile::tempdir().unwrap();
        let mut owned = client(dir.path(), &server);
        rotating(&owned);
        hold(&owned, &token("a1", Some("r1"), true));
        let storage = TokenStorage::with_keys(dir.path().to_path_buf(), keys).unwrap();
        owned.storage = Arc::new(storage);
        token_endpoint(&mut owned, malformed_endpoint().await);

        assert!(headless(&owned).await.is_err(), "{case}: it does not parse");

        assert!(flight_of(&owned).is_spent("r1"), "{case}: premise: sent");
        let left = stored(&owned).expect("the file is still there");
        assert!(left.refresh_token.is_none(), "{case}: it would be resent");
    }
}
