// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One search or listing reads a provider's token file once, however many
//! capabilities sign in with that provider, and the next one reads it again.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::json;
use tempfile::TempDir;

use super::MetaMcp;
use crate::backend::BackendRegistry;
use crate::capability::{CapabilityBackend, CapabilityExecutor};
use crate::oauth::TokenStorage;

const PROVIDER: &str = "zebracorn_login";

/// Two capabilities on one stored login, each naming the other as a follow-up.
async fn meta(code_mode: bool) -> (MetaMcp, Arc<TokenStorage>, TempDir) {
    let dir = TempDir::new().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().join("tokens")).unwrap());
    let token = serde_json::from_value(json!({ "access_token": "t" })).unwrap();
    storage.save(PROVIDER, PROVIDER, &token).unwrap();

    let caps = dir.path().join("caps");
    std::fs::create_dir(&caps).unwrap();
    for (name, next) in [("first", "second"), ("second", "first")] {
        let yaml = format!(
            "name: {name}\ndescription: zebracorn {name}\nproviders:\n  primary:\n    service: rest\n    \
             config:\n      base_url: https://example.invalid\n      path: /{name}\nauth:\n  \
             required: true\n  type: oauth\n  key: \"oauth:{PROVIDER}\"\nmetadata:\n  \
             chains_with: [{next}]\n"
        );
        std::fs::write(caps.join(format!("{name}.yaml")), yaml).unwrap();
    }
    let backend = Arc::new(CapabilityBackend::new(
        "caps",
        Arc::new(CapabilityExecutor::with_token_storage(Arc::clone(&storage))),
    ));
    let loaded = backend
        .load_from_directory(caps.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(loaded, 2, "both fixtures must load");
    let meta = MetaMcp::new(Arc::new(BackendRegistry::new())).with_code_mode(code_mode);
    meta.set_capabilities(backend);
    (meta, storage, dir)
}

fn reads(storage: &TokenStorage) -> usize {
    storage.io_counts[0].load(Ordering::SeqCst)
}

#[tokio::test]
async fn one_search_reads_the_token_file_once() {
    let (meta, storage, _dir) = meta(false).await;
    for round in 1..=2 {
        let before = reads(&storage);
        let found = meta
            .search_tools_anon(&json!({ "query": "zebracorn" }), None)
            .await
            .unwrap();
        assert_eq!(found["matches"].as_array().unwrap().len(), 2, "{found}");
        assert_eq!(reads(&storage) - before, 1, "search {round}");
    }
}

#[tokio::test]
async fn one_code_mode_search_reads_the_token_file_once() {
    let (meta, storage, _dir) = meta(true).await;
    for round in 1..=2 {
        let before = reads(&storage);
        let found = meta
            .code_mode_search_anon(&json!({ "query": "zebracorn" }), None)
            .await
            .unwrap();
        assert_eq!(found["matches"].as_array().unwrap().len(), 2, "{found}");
        assert_eq!(reads(&storage) - before, 1, "search {round}");
    }
}

#[tokio::test]
async fn one_listing_reads_the_token_file_once() {
    let (meta, storage, _dir) = meta(false).await;
    for args in [json!({}), json!({ "server": "caps" })] {
        let before = reads(&storage);
        let listed = meta.list_tools_anon(&args, None).await.unwrap();
        assert_eq!(listed["tools"].as_array().unwrap().len(), 2, "{listed}");
        assert_eq!(reads(&storage) - before, 1, "listing {args}");
    }
}
