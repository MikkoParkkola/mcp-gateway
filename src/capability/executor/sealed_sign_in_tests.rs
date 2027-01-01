// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `oauth:` capability sign-ins go through the sealed files too. People put
//! these files there by hand, unencrypted. No assertion prints a token.

use std::path::PathBuf;
use std::sync::Arc;

use super::CapabilityExecutor;
use crate::capability::CapabilityExecutionContext;
use crate::oauth::{MemoryKeys, SaveFor, Stored, TokenInfo, TokenStorage};

const PROVIDER: &str = "calendar";

struct Folder {
    dir: tempfile::TempDir,
    storage: Arc<TokenStorage>,
}

impl Folder {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().to_path_buf();
        let keys = MemoryKeys::ready();
        Self {
            storage: Arc::new(TokenStorage::with_keys(path, keys).expect("a storage")),
            dir,
        }
    }

    /// Put the provider's file there by hand.
    fn by_hand(&self, access: &str) -> PathBuf {
        let path = self.storage.token_path(PROVIDER, PROVIDER);
        let text = serde_json::to_vec(&token(access, Some(3600))).expect("a token");
        crate::gateway::test_helpers::write_owner_only(&path, text).expect("the file is written");
        path
    }

    /// What a gateway that has just started answers for the provider.
    async fn fetch(&self) -> crate::Result<String> {
        CapabilityExecutor::with_token_storage(Arc::clone(&self.storage))
            .fetch_oauth_token(PROVIDER, None, &CapabilityExecutionContext::default())
            .await
    }
}

fn token(access: &str, expires_in: Option<u64>) -> TokenInfo {
    TokenInfo::from_response(access.to_owned(), None, None, expires_in, None)
}

#[tokio::test]
async fn a_capabilitys_file_is_sealed_at_its_first_use() {
    let folder = Folder::new();
    let plain = folder.by_hand("by hand");
    let first = folder.fetch().await.expect("a token");
    assert!(first == "by hand", "another token was returned");
    assert!(!plain.exists(), "the unencrypted file is still there");
    let found = folder.storage.stored(PROVIDER, PROVIDER);
    assert!(matches!(found, Stored::Sealed(token) if token.access_token == "by hand"));
    let again = folder.fetch().await.expect("a token");
    assert!(again == "by hand", "another token was returned");
}

#[tokio::test]
async fn a_capabilitys_file_is_sealed_with_the_key_of_the_config() {
    use base64::Engine as _;
    let dir = tempfile::tempdir().expect("a folder");
    let key = dir.path().join("key");
    let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
    crate::gateway::test_helpers::write_owner_only(&key, text).expect("the key is written");
    let mut config = crate::config::Config::default();
    config.secrets.sign_in_key = Some(format!("file:{}", key.display()));
    let env = Arc::new(crate::config::LiveEnv::default());
    env.use_sign_in_key(&config);

    let folder = Folder::new();
    let plain = folder.by_hand("by hand");
    let without_a_key = TokenStorage::new(folder.dir.path().to_path_buf()).expect("a storage");
    let token = CapabilityExecutor::with_token_storage(Arc::new(without_a_key))
        .with_env(env)
        .fetch_oauth_token(PROVIDER, None, &CapabilityExecutionContext::default())
        .await
        .expect("a token");
    assert!(token == "by hand", "another token was returned");
    assert!(!plain.exists(), "the unencrypted file is still there");
}

/// The gateway, `cap list`, `cap test` and `tool invoke` build it this way.
#[test]
fn capabilities_save_no_new_sign_in_without_a_key() {
    const NAME: &str = "capability-without-a-key";
    let mut config = crate::config::Config::default();
    config.secrets.store = crate::config::SecretStoreChoice::Files;
    let env = Arc::new(crate::config::LiveEnv::default());
    let executor = CapabilityExecutor::for_command_line(&config, env);
    let storage = executor.token_storage.as_ref().expect("a storage");
    let settles = |what| storage.settle(NAME, NAME, what).is_ok();

    assert!(!settles(SaveFor::NewSignIn));
    assert!(!settles(SaveFor::Renewal), "a renewal makes a new file");
    let plain = storage.token_path(NAME, NAME);
    let text = r#"{"access_token":"a"}"#;
    crate::gateway::test_helpers::write_owner_only(&plain, text).expect("a sign-in");
    assert!(!settles(SaveFor::NewSignIn));
    assert!(settles(SaveFor::Renewal), "an unencrypted one is stuck");
}

/// Built without a config, as code outside the gateway can: there is no key.
#[tokio::test]
async fn an_executor_without_a_config_points_to_the_running_gateway() {
    let folder = Folder::new();
    folder
        .storage
        .save(PROVIDER, PROVIDER, &token("sealed", Some(3600)))
        .expect("the token is saved");
    let keys = crate::config::LiveEnv::default().sign_in_keys();
    let path = folder.dir.path().to_path_buf();
    let without_a_key = TokenStorage::with_keys(path, keys).expect("a storage");
    let answer = CapabilityExecutor::with_token_storage(Arc::new(without_a_key))
        .fetch_oauth_token(PROVIDER, None, &CapabilityExecutionContext::default())
        .await;
    let Err(error) = answer else {
        panic!("a sign-in was opened without a key");
    };
    let error = error.to_string();
    assert!(error.contains("use the running gateway"), "{error}");
    assert!(!error.contains("another key"), "{error}");
}

/// The sealed file counts, so a new file put beside it is not used. Whoever
/// calls the tool learns the names of both files, the log where they are.
#[test]
fn an_expired_sign_in_names_both_files() {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let mut found = None;
    let ((), log) = crate::test_log_capture::capture_warnings(|| {
        found = Some(runtime.block_on(refused_beside_a_file()));
    });
    let (answer, files) = found.expect("an answer");
    for file in files {
        let folder = file.parent().expect("a folder").display().to_string();
        let name = file.file_name().expect("a name").to_string_lossy();
        assert!(answer.contains(&*name), "the answer does not name {name}");
        assert!(!answer.contains(&folder), "the answer shows the folder");
        let path = file.display().to_string();
        assert!(log.contains(&path), "the log does not hold {path}");
    }
}

/// The answer for an expired sign-in beside a new file, and both files.
async fn refused_beside_a_file() -> (String, [PathBuf; 2]) {
    let folder = Folder::new();
    folder
        .storage
        .save(PROVIDER, PROVIDER, &token("expired", Some(0)))
        .expect("the token is saved");
    let plain = folder.by_hand("replaced by hand");
    let sealed = folder.storage.sealed_sign_in_path(PROVIDER, PROVIDER);
    let Err(error) = folder.fetch().await else {
        panic!("the replaced file was used");
    };
    (error.to_string(), [sealed, plain])
}
