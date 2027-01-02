// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A configured client id stays with the first sign-in server it was used
//! with.

use super::super::identity::ClientIdSource;
use super::super::judged::tests::{client, naming};
use crate::Error;
use crate::error::MAY_HAVE_RUN;
use crate::gateway::test_helpers::write_owner_only;
use crate::oauth::OAuthClient;
use crate::oauth::storage::Step;

const OLD: &str = "https://old.example";

/// In the refusal of a damaged record only: one that others can change has a
/// text of its own, and the default mode of a new file may allow that.
pub(super) const DAMAGED: &str = "delete the file and sign in again";

/// A server whose sign-in server is itself, and a client for it.
async fn shop() -> (String, tempfile::TempDir, OAuthClient) {
    let base = naming("", String::new()).await;
    let (dir, client) = client(&base, None);
    (base, dir, client)
}

fn record(client: &OAuthClient) -> std::path::PathBuf {
    client.issuer_record().expect("a configured client id")
}

/// Mutant: a missing record is refused, or nothing is recorded.
#[tokio::test]
async fn a_first_sign_in_records_its_server() {
    let (base, _dir, mut client) = shop().await;
    assert!(!record(&client).exists());
    for _ in 0..2 {
        assert!(client.initialize().await.is_ok());
        assert_eq!(client.recorded_issuer().unwrap(), Some(base.clone()));
    }
    // Its directory entry too, or a crash could undo it.
    let synced = crate::config_persistence::journal::fault::synced(&record(&client));
    assert_eq!(synced, 1);
}

/// With a secret or without: refused before anything is kept, saying what to
/// do, and the record is left as it was.
#[tokio::test]
async fn another_sign_in_server_is_refused() {
    for secret in [None, Some("configured-secret".to_string())] {
        let (base, _dir, mut client) = shop().await;
        client.client_secret = secret;
        client.hold_to_issuer(OLD).await.unwrap();
        let Err(Error::SignInMoved(text)) = client.initialize().await else {
            panic!("not refused as moved");
        };
        let path = record(&client).display().to_string();
        for named in ["'shop'", OLD, base.as_str(), path.as_str()] {
            assert!(text.contains(named), "leaves out {named}");
        }
        assert!(text.contains("same client id"), "one way out is missing");
        assert!(!text.contains("configured-secret"));
        assert!(client.auth_metadata.is_none(), "the document was kept");
        assert_eq!(client.recorded_issuer().unwrap().as_deref(), Some(OLD));
    }
}

/// The full text of a refusal, for the log and the web page. It names `file`;
/// what a caller of a tool reads does not name its folder.
pub(super) fn repair_of(refused: &Error, file: &std::path::Path) -> String {
    let Error::SignInMoved(full) = refused else {
        panic!("the refusal has no text for administrators only");
    };
    let folder = file.parent().unwrap().display().to_string();
    let told = refused.to_string();
    assert!(told.contains("cannot use its saved sign-in files"));
    assert!(told.contains("ask the gateway's administrator"));
    assert!(!told.contains(&folder), "a caller learns the folder");
    let file = file.display().to_string();
    assert!(full.contains(&file), "the full text names no file");
    full.clone()
}

/// Any caller of a tool can meet this refusal, so what it reads holds no path
/// and no address. The log holds the repair once.
#[test]
fn a_refused_sign_in_is_told_to_callers_without_its_repair() {
    for damaged in [false, true] {
        let mut met = None;
        let ((), log) = crate::test_log_capture::capture_warnings(|| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            met = Some(runtime.block_on(async {
                let (base, _dir, mut client) = shop().await;
                client.hold_to_issuer(OLD).await.unwrap();
                if damaged {
                    write_owner_only(record(&client), "{").unwrap();
                }
                let refused = client.initialize().await.expect_err("refused");
                (refused, base, record(&client))
            }));
        });
        let (refused, base, file) = met.unwrap();
        let full = repair_of(&refused, &file);
        let about = if damaged { DAMAGED } else { "same client id" };
        assert!(full.contains(about), "refused for another reason");
        let named = log.matches(&file.display().to_string()).count();
        assert_eq!(named, 1, "the log names the file once");
        // Also with the note that the call may have run, which has to stay.
        let noted = Error::SignInMoved(format!("{full}; {MAY_HAVE_RUN}"));
        repair_of(&noted, &file);
        let noted = noted.to_string();
        assert!(noted.ends_with(MAY_HAVE_RUN), "the note is lost");
        for told in [refused.to_string(), noted] {
            for part in [base.as_str(), OLD] {
                assert!(!told.contains(part), "a caller learns {part}");
            }
        }
    }
}

/// A damaged record is not a missing one: it is refused and not rewritten.
#[tokio::test]
async fn an_unreadable_record_refuses_the_sign_in() {
    for damaged in ["", "{", "7"] {
        let (_base, _dir, mut client) = shop().await;
        let path = record(&client);
        write_owner_only(&path, damaged).unwrap();
        let refused = client.initialize().await.expect_err("unreadable");
        let text = repair_of(&refused, &path);
        assert!(text.contains(DAMAGED), "refused for another reason");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
        assert!(client.auth_metadata.is_none(), "the document was kept");
    }
}

/// A link that leads nowhere may come back, so it is not "no record".
#[cfg(unix)]
#[tokio::test]
async fn a_record_that_links_to_nowhere_refuses_the_sign_in() {
    let (_base, dir, mut client) = shop().await;
    let path = record(&client);
    let target = dir.path().join("elsewhere.json");
    std::os::unix::fs::symlink(&target, &path).unwrap();

    let refused = client.initialize().await.expect_err("a broken link");
    let text = repair_of(&refused, &path);
    assert!(text.contains(DAMAGED), "refused for another reason");

    let saved = crate::oauth::TokenStorage::save_first(&path, OLD, "sign-in server").await;
    assert!(saved.is_ok(), "the lock was free");
    assert_eq!(std::fs::read_link(&path).unwrap(), target, "replaced");
    assert!(!target.exists(), "written through the link");
    assert!(client.auth_metadata.is_none(), "the document was kept");
}

#[tokio::test]
async fn only_a_lone_trailing_slash_is_overlooked() {
    for (recorded, named, same) in [
        ("https://a.example", "https://a.example/", true),
        ("https://a.example/", "https://a.example", true),
        ("https://a.example/one", "https://a.example/one/", false),
        ("https://a.example/one", "https://a.example/two", false),
        ("https://a.example", "https://A.example", false),
        ("https://a.example", "https://a.example:443", false),
    ] {
        let (_dir, client) = client("https://backend.example", None);
        client.hold_to_issuer(recorded).await.unwrap();
        let held = client.hold_to_issuer(named).await;
        assert_eq!(held.is_ok(), same, "{named}");
    }
}

/// Two gateways on one storage folder sign in for the first time at once and
/// are led to different servers: one server wins, and the client led to the
/// other keeps no document, so it has nowhere to send a credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_first_sign_ins_one_server_wins() {
    for _ in 0..8 {
        let (base, _dir, mut ours) = shop().await;
        let (_other_dir, mut theirs) = client(&base, None);
        theirs.storage = std::sync::Arc::clone(&ours.storage);
        let path = record(&ours);
        assert!(path == record(&theirs), "premise: one record");

        let theirs = tokio::spawn(async move { theirs.hold_to_issuer(OLD).await.is_ok() });
        let won = ours.initialize().await.is_ok();
        assert!(won != theirs.await.unwrap(), "both or neither signed in");
        assert_eq!(ours.auth_metadata.is_some(), won);
        let winner = if won { base.as_str() } else { OLD };
        assert_eq!(ours.recorded_issuer().unwrap().as_deref(), Some(winner));
    }
}

/// A gateway that had to wait for the lock finds a record and leaves it.
#[tokio::test]
async fn a_second_record_does_not_replace_the_first() {
    let (_dir, client) = client("https://backend.example", None);
    let path = record(&client);
    for server in [OLD, "https://late.example"] {
        let saved = crate::oauth::TokenStorage::save_first(&path, server, "sign-in server").await;
        assert!(saved.is_ok(), "no answer for {server}");
        assert_eq!(client.recorded_issuer().unwrap().as_deref(), Some(OLD));
    }
}

/// A record that is gone when it is read back holds nobody to anything, so
/// the sign-in stops.
#[tokio::test]
async fn a_server_record_that_does_not_last_stops_the_sign_in() {
    let (_base, _dir, mut client) = shop().await;
    let path = record(&client);
    client.storage.on_step(move |at| match at {
        Step::RecordSaved => std::fs::remove_file(&path),
        _ => Ok(()),
    });
    let stopped = client.initialize().await.expect_err("nothing is on record");
    let why = "the record of the sign-in server disappeared";
    assert!(stopped.to_string().contains(why), "another reason");
    assert!(client.auth_metadata.is_none(), "the document was kept");
}

/// Without the lock nothing can be recorded, so the sign-in stops and says
/// which file it is about.
#[tokio::test(start_paused = true)]
async fn a_record_that_cannot_be_locked_refuses_the_sign_in() {
    let (_dir, client) = client("https://backend.example", None);
    let path = record(&client);
    let held = crate::fs_lock::ExclusiveFileLock::try_lease(&path.with_extension("lock"));
    let Ok(crate::fs_lock::Attempt::Taken(_held)) = held else {
        panic!("the fresh lock must be free");
    };
    let refused = client.hold_to_issuer(OLD).await.expect_err("locked");
    let text = repair_of(&refused, &path.with_extension("lock"));
    assert!(text.contains("record of the sign-in server"));
    assert!(!text.contains("client_id"), "names the wrong file");
    assert!(!path.exists());
}

/// The way out for a new provider: its own client id starts afresh.
#[tokio::test]
async fn a_new_client_id_is_not_held_to_the_old_server() {
    let (_base, _dir, mut client) = shop().await;
    client.hold_to_issuer(OLD).await.unwrap();
    *client.client_id.write() = Some("id-from-the-new-provider".to_string());
    assert!(client.initialize().await.is_ok());
}

/// A registered id is stored per issuer already. A configured secret is held
/// even when the id is not configured.
#[tokio::test]
async fn a_registered_client_id_needs_no_record() {
    let (_dir, mut client) = client("https://backend.example", None);
    *client.client_id_source.write() = Some(ClientIdSource::Registered);
    assert!(client.issuer_record().is_none());
    client.client_secret = Some("configured-secret".to_string());
    assert!(client.issuer_record().is_some());
}

/// Removing a server that moved: its saved sign-in goes, the record stays, so
/// adding the server again is still refused.
#[cfg(feature = "webui")]
#[tokio::test]
async fn removal_finds_the_sign_in_and_keeps_the_record() {
    use super::super::sign_in::SignInEnd;
    use crate::personal_accounts::{GoogleElsewhere, ProviderOutcome};

    let (_base, dir, mut client) = shop().await;
    // Nobody answers there, so the provider is not asked.
    let gone = "http://127.0.0.1:9";
    client.hold_to_issuer(gone).await.unwrap();
    let key = super::super::storage_key("shop", gone);
    let token = serde_json::from_str(r#"{"access_token":"at-1"}"#).unwrap();
    let resource = client.resource_url.clone();
    client.storage.save(&key, &resource, &token).unwrap();
    assert!(client.initialize().await.is_err(), "premise: it moved");

    let limit = std::time::Duration::from_secs(10);
    let google = GoogleElsewhere::None;
    let end = client.end_recorded_sign_in(limit, google).await;
    let deleted = SignInEnd::Deleted(ProviderOutcome::Unsupported);
    assert!(end == Some(deleted), "not deleted");
    assert!(client.storage.load(&key, &resource).is_none());
    assert!(client.initialize().await.is_err(), "the record is gone");
    drop(dir);
}

/// Nothing is saved under the server named now. Only a client the gateway
/// registered may have signed in under another one without a record of it.
#[cfg(feature = "webui")]
#[tokio::test]
async fn removal_tells_a_registered_client_that_nothing_was_found() {
    use crate::personal_accounts::GoogleElsewhere;

    let (_base, _dir, mut client) = shop().await;
    assert!(client.initialize().await.is_ok());
    let silent = client.end_sign_in(GoogleElsewhere::None).await;
    assert!(silent.is_none(), "{silent:?}");

    *client.client_id_source.write() = Some(ClientIdSource::Registered);
    let told = client.end_sign_in(GoogleElsewhere::None).await;
    let note = told.expect("a word to the user").user_note();
    let place = "at the provider this server names now";
    assert!(note.contains(place), "{note}");
}
