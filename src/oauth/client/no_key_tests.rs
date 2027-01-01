// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The key that encrypts sign-ins cannot be had: a new sign-in is refused, an
//! unencrypted one keeps working, and an encrypted one waits.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use super::super::authorize_tests::{RESOURCE, client, token_endpoint};
use super::super::refresh_flight::{Flight, SaveGate};
use super::{OAuthClient, Renewal};
use crate::fs_lock::ExclusiveFileLock;
use crate::oauth::storage::{MemoryKeys, RefreshState, Step, Stored, TokenInfo, TokenStorage};

/// What a person needs to read to set a key.
const HOW_TO: [&str; 5] = [
    "openssl rand -base64 32",
    "secrets.sign_in_key",
    "file:",
    "env:",
    "sign-in folder",
];

/// A key that cannot be had now.
fn away() -> Arc<MemoryKeys> {
    let keys = MemoryKeys::ready();
    keys.lock();
    keys
}

/// A client of the sign-in server at `issuer`, on a machine with `keys`.
fn on(dir: &Path, issuer: &str, keys: Arc<MemoryKeys>) -> OAuthClient {
    let mut login = client(dir, Some(issuer));
    login.storage = Arc::new(TokenStorage::with_keys(dir.to_path_buf(), keys).unwrap());
    login.auth_metadata.as_mut().unwrap().grant_types_supported =
        vec!["client_credentials".to_string()];
    login
}

fn token(access: &str, refresh: Option<&str>) -> TokenInfo {
    TokenInfo::from_response(
        access.to_string(),
        Some("Bearer".to_string()),
        refresh.map(str::to_string),
        Some(3600),
        None,
    )
}

/// The unencrypted and the encrypted file of `login`'s sign-in.
fn files(login: &OAuthClient) -> (PathBuf, PathBuf) {
    let key = login.credential_key().unwrap();
    (
        login.storage.token_path(&key, RESOURCE),
        login.storage.sealed_sign_in_path(&key, RESOURCE),
    )
}

fn stored(login: &OAuthClient) -> Stored {
    let key = login.credential_key().unwrap();
    login.storage.stored(&key, RESOURCE)
}

/// Save `token` unencrypted, as earlier versions did, and hold it.
fn hold_unencrypted(login: &OAuthClient, dir: &Path, token: &TokenInfo) {
    let key = login.credential_key().unwrap();
    let before = TokenStorage::new(dir.to_path_buf()).unwrap();
    before.save(&key, RESOURCE, token).unwrap();
    *login.current_token.write() = Some(token.clone());
}

/// Save `token` with `login`'s key, and hold it.
fn hold_encrypted(login: &OAuthClient, token: &TokenInfo) {
    let key = login.credential_key().unwrap();
    login.storage.save(&key, RESOURCE, token).unwrap();
    *login.current_token.write() = Some(token.clone());
}

fn ended(mut token: TokenInfo) -> TokenInfo {
    token.expires_at = Some(1);
    token
}

/// A token past its end, with a refresh token.
fn lapsed() -> TokenInfo {
    ended(token("access-old", Some("r1")))
}

/// Both halves of the answer are saved, not only the access token.
fn assert_renewed(saved: &TokenInfo) {
    assert!(saved.access_token == "access-new", "the old access token");
    assert!(
        saved.refresh_token.as_deref() == Some("r-next"),
        "the used refresh token"
    );
}

/// `login`'s token without ever starting a sign-in.
async fn headless(login: &OAuthClient) -> crate::Result<String> {
    crate::oauth::login_gate::non_interactive(login.get_token()).await
}

/// Start a person's sign-in; the answer is why it is refused. Fails if a link
/// is made first.
async fn refused_sign_in(login: &mut OAuthClient) -> String {
    let (link_tx, mut link_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    login.open_browser = Box::new(move |_| link_tx.send(()).is_ok());
    let outcome = tokio::select! {
        outcome = login.authorize() => outcome,
        _ = link_rx.recv() => panic!("a sign-in link was made"),
    };
    let Err(error) = outcome else {
        panic!("the sign-in was not refused");
    };
    error.to_string()
}

/// Stop the next renewal of the sign-in at `plain` between its answer and its
/// save.
fn stop_before_save(plain: &Path) -> Arc<SaveGate> {
    let gate = Arc::new(SaveGate::default());
    *Flight::of(plain).save_gate.lock() = Some(Arc::clone(&gate));
    gate
}

async fn soon<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
    let limit = Duration::from_secs(10);
    let Ok(done) = tokio::time::timeout(limit, wait).await else {
        panic!("{what} did not happen");
    };
    done
}

/// The refusal says what is wrong and names both ways out.
#[tokio::test]
async fn new_sign_in_without_a_key_is_refused_before_a_link_exists() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let mut login = on(dir.path(), &issuer, away());

    let why = refused_sign_in(&mut login).await;

    assert!(why.contains("the keychain is locked"), "no reason");
    assert!(why.contains("try again"), "the first way out is missing");
    for part in HOW_TO {
        assert!(why.contains(part), "the message lacks {part:?}");
    }
    assert!(forms.lock().unwrap().is_empty(), "a token was asked for");
    assert!(matches!(stored(&login), Stored::Missing), "one was saved");
}

/// Let Everyone change what is in `folder`: nothing is saved there.
#[cfg(windows)]
fn open_to_everyone(folder: &Path) {
    use crate::private_fs::test_support::{plant_any, user_sid};
    let user = user_sid();
    let rights = format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;0x1301bf;;;WD)");
    plant_any("sign-ins", folder, &rights);
}

/// Refused for the folder, also where the key is missing too. The path is for
/// administrators only.
#[cfg(windows)]
#[tokio::test]
async fn a_new_sign_in_is_refused_before_a_link_where_everyone_may_change_the_folder() {
    for keys in [MemoryKeys::ready(), away()] {
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _forms) = token_endpoint(Some("access-new")).await;
        let mut login = on(dir.path(), &issuer, keys);
        open_to_everyone(dir.path());
        let folder = dir.path().display().to_string();

        let why = refused_sign_in(&mut login).await;
        assert!(why.contains("saved sign-in files"), "another reason: {why}");
        assert!(!why.contains(&folder), "a caller learns the folder");

        let Err(crate::Error::SignInMoved(repair)) = login.result_can_be_saved() else {
            panic!("no text for administrators");
        };
        assert!(repair.contains(&folder), "the folder is not named");
        assert!(repair.contains("Security settings"), "no way out");
    }
}

/// The provider issues no token that could not be saved.
#[cfg(windows)]
#[tokio::test]
async fn a_grant_is_not_sent_where_everyone_may_change_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, MemoryKeys::ready());
    open_to_everyone(dir.path());

    let allowed = login.issuer_current().unwrap();
    let grant = soon("the refusal", login.try_client_credentials(allowed)).await;

    assert!(matches!(grant, Err(crate::Error::SignInMoved(_))));
    // The log does not ask for a new sign-in, which would be refused too.
    let renewal = login.attempt_background_renewal().await;
    assert_eq!(renewal, Renewal::Deferred);
    assert!(forms.lock().unwrap().is_empty(), "a token was asked for");
}

/// It ends at once and counts as busy, so that it starts no sign-in.
#[cfg(windows)]
#[tokio::test]
async fn a_renewal_ends_at_once_where_everyone_may_change_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, MemoryKeys::ready());
    hold_encrypted(&login, &lapsed());
    open_to_everyone(dir.path());

    let Err(error) = soon("the refusal", headless(&login)).await else {
        panic!("it was renewed");
    };

    assert!(super::super::refresh_flight::is_credential_lock_busy(
        &error
    ));
    let told = error.to_string();
    assert!(told.contains("the folder of its saved sign-ins"), "{told}");
    let folder = dir.path().display().to_string();
    assert!(!told.contains(&folder), "a caller learns the folder");
    assert!(forms.lock().unwrap().is_empty(), "something was sent");
}

/// The refused sign-in leaves the old one as it was, and it still renews.
#[tokio::test]
async fn new_sign_in_beside_an_old_unencrypted_file_is_refused_and_the_file_stays_usable() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, _forms) = token_endpoint(Some("access-new")).await;
    let mut login = on(dir.path(), &issuer, away());
    hold_unencrypted(&login, dir.path(), &lapsed());
    let (plain, _) = files(&login);
    let before = std::fs::read(&plain).unwrap();

    let why = refused_sign_in(&mut login).await;

    assert!(why.contains(HOW_TO[1]), "refused for another reason");
    assert!(std::fs::read(&plain).unwrap() == before, "the file changed");
    let renewed = headless(&login).await.ok();
    assert!(renewed.as_deref() == Some("access-new"), "no renewal");
}

/// The renewal does not wait for the key. The next one with a key encrypts the
/// sign-in. Each request sends the refresh token of the answer before it.
#[tokio::test]
async fn an_unencrypted_sign_in_renews_in_place_until_the_key_is_ready() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let keys = away();
    let login = on(dir.path(), &issuer, Arc::clone(&keys));
    hold_unencrypted(&login, dir.path(), &lapsed());
    let (plain, sealed) = files(&login);

    assert!(headless(&login).await.is_ok(), "no renewal");
    let Stored::Plain(saved) = stored(&login) else {
        panic!("not in the unencrypted file");
    };
    assert_renewed(&saved);
    assert!(!sealed.exists(), "an encrypted file without a key");

    keys.unlock();
    hold_unencrypted(&login, dir.path(), &ended(saved));
    assert!(headless(&login).await.is_ok(), "no second renewal");
    let Stored::Sealed(saved) = stored(&login) else {
        panic!("not taken over");
    };
    assert_renewed(&saved);
    assert!(!plain.exists(), "the unencrypted file stayed");
    let forms = forms.lock().unwrap();
    assert_eq!(forms.len(), 2);
    assert_eq!(forms[0]["refresh_token"], "r1");
    assert!(forms[1]["refresh_token"] == "r-next", "the used one again");
}

#[tokio::test]
async fn an_encrypted_sign_in_sends_the_refresh_token_it_saved() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, MemoryKeys::ready());
    hold_encrypted(&login, &lapsed());
    for _ in 0..2 {
        assert!(headless(&login).await.is_ok(), "no renewal");
        let Stored::Sealed(saved) = stored(&login) else {
            panic!("not in the encrypted file");
        };
        assert_renewed(&saved);
        hold_encrypted(&login, &ended(saved));
    }
    let forms = forms.lock().unwrap();
    assert_eq!(forms[0]["refresh_token"], "r1");
    assert!(forms[1]["refresh_token"] == "r-next", "the used one again");
}

/// The key is gone: what is not encrypted goes on, no key is made for it, and
/// what the lost key encrypted stays as it is.
#[tokio::test]
async fn an_unencrypted_sign_in_renews_in_place_when_the_key_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let keys = MemoryKeys::ready();
    let login = on(dir.path(), &issuer, Arc::clone(&keys));
    login
        .storage
        .save("other", RESOURCE, &token("access-other", None))
        .unwrap();
    let other = login.storage.sealed_sign_in_path("other", RESOURCE);
    let before = std::fs::read(&other).unwrap();
    keys.lose();
    hold_unencrypted(&login, dir.path(), &lapsed());
    let (_, sealed) = files(&login);

    assert!(headless(&login).await.is_ok(), "no renewal");

    let Stored::Plain(saved) = stored(&login) else {
        panic!("not in the unencrypted file");
    };
    assert_renewed(&saved);
    assert!(!sealed.exists(), "a key was made");
    assert!(std::fs::read(&other).unwrap() == before, "it changed");
    assert_eq!(forms.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_grant_without_a_person_is_written_back_in_place_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, away());
    hold_unencrypted(&login, dir.path(), &token("access-old", None));

    assert_eq!(login.attempt_background_renewal().await, Renewal::Renewed);

    let Stored::Plain(saved) = stored(&login) else {
        panic!("not in the unencrypted file");
    };
    assert!(saved.access_token == "access-new", "the old one is saved");
    assert_eq!(forms.lock().unwrap()[0]["grant_type"], "client_credentials");
}

/// Someone deleted the file while the gateway ran: it does not come back, and
/// the token in use serves until it ends.
#[tokio::test]
async fn a_renewal_without_a_key_makes_no_new_unencrypted_file() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, away());
    *login.current_token.write() = Some(token("access-old", None));

    assert_ne!(login.attempt_background_renewal().await, Renewal::Renewed);

    assert!(forms.lock().unwrap().is_empty(), "a grant was sent");
    assert!(matches!(stored(&login), Stored::Missing), "one was saved");
    let held = headless(&login).await.ok();
    assert!(held.as_deref() == Some("access-old"), "it stopped serving");
}

#[tokio::test]
async fn a_sealed_file_stays_byte_for_byte_when_its_key_is_not_available() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let keys = MemoryKeys::ready();
    let login = on(dir.path(), &issuer, Arc::clone(&keys));
    hold_encrypted(&login, &token("access-old", None));
    keys.lock();
    let (plain, sealed) = files(&login);
    let before = std::fs::read(&sealed).unwrap();

    let renewal = login.attempt_background_renewal().await;

    assert_eq!(renewal, Renewal::Deferred);
    assert!(forms.lock().unwrap().is_empty(), "a grant was sent");
    assert!(std::fs::read(&sealed).unwrap() == before, "it changed");
    assert!(!plain.exists(), "saved unencrypted");
    let held = headless(&login).await.ok();
    assert!(held.as_deref() == Some("access-old"), "it stopped serving");
}

/// While a grant is under way, another gateway saves a sign-in with a key this
/// one does not have. Only a person's sign-in on the web page may replace it.
#[tokio::test]
async fn a_grant_replaces_no_sealed_file_that_came_in_between_and_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, MemoryKeys::ready());
    let (plain, sealed) = files(&login);
    let gate = Arc::new(SaveGate::default());
    *Flight::of(&plain).issued_gate.lock() = Some(Arc::clone(&gate));

    let (renewal, before) = soon("the end of the grant", async {
        tokio::join!(login.attempt_background_renewal(), async {
            gate.reached.notified().await;
            let elsewhere = on(dir.path(), &issuer, MemoryKeys::ready());
            hold_encrypted(&elsewhere, &token("access-other", Some("r-other")));
            let text = std::fs::read(&sealed).unwrap();
            let mut file: serde_json::Value = serde_json::from_slice(&text).unwrap();
            file["key_id"] = "0123456789abcdef".into();
            let theirs = file.to_string().into_bytes();
            std::fs::write(&sealed, &theirs).unwrap();
            gate.release.notify_one();
            theirs
        })
    })
    .await;

    assert_eq!(
        forms.lock().unwrap().len(),
        1,
        "premise: the grant was sent"
    );
    assert_ne!(renewal, Renewal::Renewed);
    assert!(std::fs::read(&sealed).unwrap() == before, "it was replaced");
}

/// What a background grant leaves behind when `act` runs between its answer
/// and its save, as another gateway in the same folder.
struct AfterGrant {
    renewal: Renewal,
    saved: Option<TokenInfo>,
    /// What the gateway of the grant uses from then on.
    used: Option<String>,
}

async fn act_during_a_grant(held: Option<TokenInfo>, act: impl FnOnce(&OAuthClient)) -> AfterGrant {
    let folder = tempfile::tempdir().expect("a folder");
    let (server, asked) = token_endpoint(Some("from-the-grant")).await;
    let [ours, theirs] = [(); 2].map(|()| on(folder.path(), &server, MemoryKeys::ready()));
    if let Some(held) = &held {
        hold_encrypted(&ours, held);
    }
    let pause = Arc::new(SaveGate::default());
    let flight = Flight::of(&files(&ours).0);
    *flight.issued_gate.lock() = Some(Arc::clone(&pause));
    let other = async {
        pause.reached.notified().await;
        act(&theirs);
        pause.release.notify_one();
    };
    let both = async { tokio::join!(ours.attempt_background_renewal(), other).0 };
    let renewal = soon("the grant's end", both).await;
    assert_eq!(
        asked.lock().unwrap().len(),
        1,
        "premise: one grant went out"
    );
    AfterGrant {
        renewal,
        saved: stored(&ours).token(),
        used: ours
            .current_token
            .read()
            .as_ref()
            .map(|t| t.access_token.clone()),
    }
}

/// A removal while the grant is under way: its token is not saved, and the
/// provider is asked to end it.
#[tokio::test]
async fn a_grant_that_lost_to_a_removal_is_ended_at_the_provider() {
    let folder = tempfile::tempdir().expect("a folder");
    let (server, asked) = token_endpoint(Some("from-the-grant")).await;
    let mut ours = on(folder.path(), &server, MemoryKeys::ready());
    let meta = ours.auth_metadata.as_mut().unwrap();
    meta.revocation_endpoint = Some(meta.token_endpoint.clone());
    let pause = Arc::new(SaveGate::default());
    *Flight::of(&files(&ours).0).issued_gate.lock() = Some(Arc::clone(&pause));
    let removal = async {
        pause.reached.notified().await;
        let name = ours.credential_key().unwrap();
        let gone = RefreshState {
            removed: Some("a-removal".to_owned()),
            ..RefreshState::default()
        };
        let marker = ours.storage.save_refresh_state(&name, RESOURCE, &gone);
        marker.expect("the marker is written");
        pause.release.notify_one();
    };
    let both = async { tokio::join!(ours.attempt_background_renewal(), removal).0 };
    let renewal = soon("the grant's end", both).await;

    assert_eq!(renewal, Renewal::Deferred);
    assert!(stored(&ours).token().is_none(), "it was saved");
    let asked = asked.lock().unwrap();
    let mut ended = asked.iter().filter_map(|form| form.get("token"));
    assert!(
        ended.any(|token| token == "from-the-grant"),
        "the provider was not asked to end it"
    );
}

/// A person's sign-in can do more than a grant without one: it stays, and the
/// gateway goes on with it.
#[tokio::test]
async fn a_grant_leaves_a_sign_in_that_was_saved_meanwhile() {
    // Some providers give the same access token again, with a new refresh token.
    for (held, access) in [
        (None, "by-a-person"),
        (Some(token("earlier", None)), "by-a-person"),
        (Some(token("earlier", None)), "earlier"),
    ] {
        let after = act_during_a_grant(held, |theirs| {
            hold_encrypted(theirs, &token(access, Some("r-person")));
        })
        .await;
        let saved = after.saved.expect("a saved sign-in");
        assert!(saved.access_token == access, "the grant took over");
        assert_eq!(saved.refresh_token.as_deref(), Some("r-person"));
        assert!(after.used.as_deref() == Some(access), "not in use");
        assert_eq!(after.renewal, Renewal::Renewed);
    }
}

/// Removed with its marker, or the file deleted by hand.
#[tokio::test]
async fn a_grant_does_not_bring_back_a_sign_in_removed_meanwhile() {
    for marked in [true, false] {
        // The marker alone has to do where nothing was saved.
        let held = (!marked).then(|| token("earlier", None));
        let after = act_during_a_grant(held, |theirs| {
            let name = theirs.credential_key().unwrap();
            if marked {
                let gone = RefreshState {
                    removed: Some("a-removal".to_owned()),
                    ..RefreshState::default()
                };
                let marker = theirs.storage.save_refresh_state(&name, RESOURCE, &gone);
                marker.expect("the marker is written");
            }
            theirs.storage.delete(&name, RESOURCE).expect("it goes");
        })
        .await;
        assert!(after.saved.is_none(), "marked: {marked}: it is back");
        assert_eq!(
            after.renewal,
            Renewal::Deferred,
            "a new sign-in is asked for"
        );
    }
}

/// Another gateway removed the sign-in before this one's renewal began: what
/// this one remembers starts no grant. Mutant: the marker is only compared.
#[tokio::test]
async fn a_sign_in_removed_elsewhere_starts_no_grant() {
    // The second is a person's: its failed refresh falls through to the grant.
    for held in [token("earlier", None), lapsed()] {
        let folder = tempfile::tempdir().expect("a folder");
        let (server, asked) = token_endpoint(Some("from-the-grant")).await;
        let ours = on(folder.path(), &server, MemoryKeys::ready());
        hold_encrypted(&ours, &held);
        let name = ours.credential_key().unwrap();
        let gone = RefreshState {
            removed: Some("a-removal".to_owned()),
            ..RefreshState::default()
        };
        let marker = ours.storage.save_refresh_state(&name, RESOURCE, &gone);
        marker.expect("the marker is written");
        ours.storage.delete(&name, RESOURCE).expect("it goes");

        let renewal = ours.attempt_background_renewal().await;

        assert!(asked.lock().unwrap().is_empty(), "something was sent");
        assert!(stored(&ours).token().is_none(), "it is back");
        assert_eq!(renewal, Renewal::Deferred);
    }
}

/// The record of a call calls this refused, as it does a sign-in that moved.
#[test]
fn a_sign_in_without_a_key_counts_as_refused() {
    use crate::oauth::client::destination::is_sign_in_refusal;

    let refused = crate::Error::SignInKeyNeeded("how to set one".to_owned());
    assert!(is_sign_in_refusal(&refused));
    let other = crate::Error::OAuth("the provider said no".to_owned());
    assert!(!is_sign_in_refusal(&other));
}

/// Nothing is sent for an encrypted sign-in past its end, also when an
/// unencrypted one lies beside it.
#[tokio::test]
async fn an_encrypted_sign_in_waits_for_its_key() {
    for beside in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (issuer, forms) = token_endpoint(Some("access-new")).await;
        let keys = MemoryKeys::ready();
        let login = on(dir.path(), &issuer, Arc::clone(&keys));
        hold_encrypted(&login, &lapsed());
        let (plain, sealed) = files(&login);
        if beside {
            let old = serde_json::to_vec(&token("access-older", Some("r0"))).unwrap();
            crate::gateway::test_helpers::write_owner_only(&plain, old).unwrap();
        }
        let before = std::fs::read(&sealed).unwrap();
        keys.lock();

        assert!(headless(&login).await.is_err(), "it was renewed");

        assert!(forms.lock().unwrap().is_empty(), "something was sent");
        assert!(std::fs::read(&sealed).unwrap() == before, "it changed");
        assert_eq!(plain.exists(), beside);
    }
}

/// An encrypted file that cannot be looked at may still be there. Here it is a
/// link to itself, so `exists()` says no and reading fails.
#[cfg(unix)]
#[tokio::test]
async fn a_sealed_file_that_cannot_be_checked_counts_as_there() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, forms) = token_endpoint(Some("access-new")).await;
    let login = on(dir.path(), &issuer, away());
    hold_unencrypted(&login, dir.path(), &lapsed());
    let (plain, sealed) = files(&login);
    let before = std::fs::read(&plain).unwrap();
    std::os::unix::fs::symlink(&sealed, &sealed).unwrap();

    assert!(headless(&login).await.is_err(), "it was renewed");
    let grant = login.attempt_background_renewal().await;
    assert_ne!(grant, Renewal::Renewed);
    let key = login.credential_key().unwrap();
    let saved = login.storage.save(&key, RESOURCE, &token("x", None));
    assert!(saved.is_err(), "a save went beside it");

    assert_eq!(forms.lock().unwrap().len(), 0, "something was sent");
    assert!(std::fs::read(&plain).unwrap() == before, "the file changed");
}

/// Whatever led to the save: the check sits in the storage too.
#[test]
fn a_sealed_file_is_never_replaced_by_an_unencrypted_one() {
    let dir = tempfile::tempdir().unwrap();
    let open = |keys| TokenStorage::with_keys(dir.path().to_path_buf(), keys).unwrap();
    let old = token("access-old", None);
    open(MemoryKeys::ready()).save("b", "url", &old).unwrap();
    let without = open(away());
    let sealed = without.sealed_sign_in_path("b", "url");
    let before = std::fs::read(&sealed).unwrap();

    let saved = without.save("b", "url", &token("access-new", None));

    assert!(saved.is_err(), "the save went through");
    assert!(std::fs::read(&sealed).unwrap() == before, "it changed");
    let plain = without.token_path("b", "url");
    assert!(!plain.exists(), "one lies beside it");
}

/// The key changes its state while the request is under way. The new token is
/// saved all the same, in the form settled before the request.
#[tokio::test]
async fn a_renewal_is_saved_as_settled_before_it_was_sent() {
    for ready_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _forms) = token_endpoint(Some("access-new")).await;
        let keys = if ready_first {
            MemoryKeys::ready()
        } else {
            away()
        };
        let login = Arc::new(on(dir.path(), &issuer, Arc::clone(&keys)));
        hold_unencrypted(&login, dir.path(), &lapsed());
        let (plain, sealed) = files(&login);
        let gate = stop_before_save(&plain);
        let renewing = Arc::clone(&login);
        let task = tokio::spawn(async move { headless(&renewing).await.is_ok() });
        soon("the save", gate.reached.notified()).await;
        if ready_first {
            keys.lock();
        } else {
            keys.unlock();
        }
        gate.release.notify_one();

        assert!(task.await.unwrap(), "ready first: {ready_first}: lost");
        assert_eq!(sealed.exists(), ready_first);
        assert_eq!(plain.exists(), !ready_first);
        keys.unlock();
        assert_renewed(&stored(&login).token().expect("a saved sign-in"));
    }
}

/// A gateway with the key wants to encrypt the file while another renews it in
/// place. It waits for the save, and encrypts the new token.
#[tokio::test]
async fn a_takeover_waits_for_a_renewal_and_encrypts_its_result() {
    let dir = tempfile::tempdir().unwrap();
    let (issuer, _forms) = token_endpoint(Some("access-new")).await;
    let login = Arc::new(on(dir.path(), &issuer, away()));
    hold_unencrypted(&login, dir.path(), &lapsed());
    let (plain, sealed) = files(&login);
    let gate = stop_before_save(&plain);
    let renewing = Arc::clone(&login);
    let renewal = tokio::spawn(async move { headless(&renewing).await.is_ok() });
    soon("the save", gate.reached.notified()).await;

    // Held between processes too, not only in this one.
    let lock = plain.with_extension("refresh.lock");
    let second = ExclusiveFileLock::try_lease(&lock).unwrap().taken();
    assert!(second.is_none(), "another process could take the lock");

    let other = on(dir.path(), &issuer, MemoryKeys::ready());
    let (at_lock, mut there) = tokio::sync::mpsc::unbounded_channel();
    other.storage.on_step(move |step| {
        if step == Step::BeforeLock {
            let _ = at_lock.send(());
        }
        Ok(())
    });
    // The locks are all that a takeover waits for: one step takes it there, or
    // to its end.
    let mut takeover = Box::pin(other.seal_saved_sign_in());
    let first = std::future::poll_fn(|cx| Poll::Ready(takeover.as_mut().poll(cx))).await;
    assert!(there.try_recv().is_ok(), "it did not get to the lock");
    assert!(first.is_pending(), "it did not wait");
    assert!(!sealed.exists(), "it encrypted the used token");

    gate.release.notify_one();
    assert!(renewal.await.unwrap(), "the renewal failed");
    soon("the end of the takeover", takeover).await;
    let Stored::Sealed(saved) = stored(&other) else {
        panic!("not taken over");
    };
    assert_renewed(&saved);
    assert!(!plain.exists(), "the unencrypted file stayed");
}
