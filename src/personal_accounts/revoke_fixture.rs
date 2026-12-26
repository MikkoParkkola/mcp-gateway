// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test-only revoke custody for router-level suites (design §11.1).
//!
//! The REAL store, `CustodyHandle` and `PersonalOAuthRefresh`; only the
//! transport is faked. `post_token` is dispatched with `oneshot` into an
//! in-process axum router whose `/revoke` records every token it receives and
//! answers a scripted status, or a scripted status and body per token type. No socket, no TLS, no new crate.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::routing::post;
use tower::ServiceExt as _;

use super::config::{AccessType, AccountDescriptor, AuthorizeExtra};
use super::provider::{HttpError, HttpResponse, PersonalOAuthRefresh, ProviderHttp, SecretSource};
use super::service::AccountServiceError;
use super::worker::{CustodyError, CustodyHandle};
use super::{
    AccountKey, AccountReleaseAudit, AccountRevocation, GrantRecord, GrantVersion,
    PersonalAccountStore, StoreConfig,
};

#[path = "revoke_fixture_down.rs"]
mod down;
pub(crate) use down::StoreDown;
#[path = "revoke_fixture_google.rs"]
mod google;
#[path = "revoke_fixture_token.rs"]
mod token;

pub(crate) use google::{GOOGLE_CLIENT, GOOGLE_SCOPE};

use token::{FixtureClock, TokenScript};
pub(crate) use token::{expired_grant, minted_grant};

pub(crate) const ISSUER: &str = "https://accounts.fixture.test";
pub(crate) const REVOKE_URL: &str = "https://accounts.fixture.test/revoke";
const SECRET_REF: &str = "env:FIXTURE_CLIENT_SECRET";

/// What `/revoke` received, in order: `(token, token_type_hint)`.
pub(crate) type Received = Arc<Mutex<Vec<(String, String)>>>;

/// `token_type_hint` -> `(status, body)`, overriding the default status.
type ByHint = Arc<Mutex<BTreeMap<String, (u16, String)>>>;

#[derive(Clone)]
struct Script {
    received: Received,
    status: Arc<AtomicU16>,
    by_hint: ByHint,
    // One-shot, parks before the request is recorded (test_pause::Slot).
    hold: Arc<crate::test_pause::Slot>,
    /// Parks an access-token request only: the last call of a revoke.
    last: Arc<crate::test_pause::Slot>,
}

async fn revoke_endpoint(
    State(script): State<Script>,
    Form(form): Form<BTreeMap<String, String>>,
) -> (StatusCode, String) {
    script.hold.pause().await;
    let field = |name: &str| form.get(name).cloned().unwrap_or_default();
    let hint = field("token_type_hint");
    if hint == "access_token" {
        script.last.pause().await;
    }
    script
        .received
        .lock()
        .unwrap()
        .push((field("token"), hint.clone()));
    let scripted = script.by_hint.lock().unwrap().get(&hint).cloned();
    let (status, body) =
        scripted.unwrap_or_else(|| (script.status.load(Ordering::SeqCst), String::new()));
    (StatusCode::from_u16(status).unwrap(), body)
}

/// Metadata is answered directly, and the Google flavour's JWKS at
/// [`google::JWKS_URL`]; credential POSTs go through the router.
pub(crate) struct FakeHttp {
    metadata: String,
    jwks: Option<String>,
    router: Router,
}

impl ProviderHttp for FakeHttp {
    fn get_metadata(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send {
        let body = match &self.jwks {
            Some(jwks) if url == google::JWKS_URL => jwks.clone(),
            _ => self.metadata.clone(),
        };
        std::future::ready(Ok(HttpResponse { status: 200, body }))
    }

    async fn post_token(
        &self,
        url: &str,
        form: &[(String, String)],
    ) -> Result<HttpResponse, HttpError> {
        let path = url.strip_prefix(ISSUER).unwrap_or(url).to_string();
        let body = serde_urlencoded::to_string(form).unwrap();
        let request = axum::http::Request::post(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        Ok(HttpResponse {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }
}

struct FixedSecret;

impl SecretSource for FixedSecret {
    fn resolve(&self, reference: &str) -> Option<String> {
        (reference == SECRET_REF).then(|| "fixture-client-secret".to_string())
    }
}

/// Whether the provider has a revocation endpoint: the metadata names it and
/// the managed descriptor configures it, or neither does.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RevocationEndpoint {
    Configured,
    Absent,
}

/// A managed descriptor pinned to the fake issuer.
pub(crate) fn descriptor(resource: &str, endpoint: RevocationEndpoint) -> AccountDescriptor {
    AccountDescriptor {
        mode: super::config::DescriptorMode::PersonalManaged,
        provider: "fixture".to_string(),
        resource: Some(resource.to_string()),
        issuer: Some(ISSUER.to_string()),
        authorization_endpoint: Some(format!("{ISSUER}/authorize")),
        token_endpoint: Some(format!("{ISSUER}/token")),
        revocation_endpoint: match endpoint {
            RevocationEndpoint::Configured => Some(REVOKE_URL.to_string()),
            RevocationEndpoint::Absent => None,
        },
        client_id: Some("fixture-client".to_string()),
        client_secret_ref: Some(SECRET_REF.to_string()),
        redirect_uri: Some("https://chat.fixture.test/accounts/v1/callback".to_string()),
        scopes: Some(vec!["fixture.read".to_string()]),
        send_resource_parameter: Some(false),
        external_strategy: None,
        authorize_extra: None,
    }
}

/// Consent journeys ask for offline access, so a grant without a refresh
/// token is refused.
fn offline() -> AuthorizeExtra {
    AuthorizeExtra {
        access_type: Some(AccessType::Offline),
        ..AuthorizeExtra::default()
    }
}

/// The state a seeded account is left in before custody starts.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Seed {
    Connected,
    InvalidGrant,
    DescriptorFenced,
    Revoked,
}

type FixtureCustody = CustodyHandle<
    Arc<PersonalOAuthRefresh<FakeHttp, FixtureClock, FixedSecret>>,
    AccountReleaseAudit,
>;

/// Running custody plus what the fake provider saw.
pub(crate) struct RevokeFixture {
    custody: Arc<FixtureCustody>,
    pub(crate) received: Received,
    status: Arc<AtomicU16>,
    by_hint: ByHint,
    revoke_hold: Arc<crate::test_pause::Slot>,
    revoke_last: Arc<crate::test_pause::Slot>,
    pub(crate) token: Arc<TokenScript>,
    /// The descriptors custody bootstrapped, for a gateway config that must
    /// describe the same accounts.
    pub(crate) descriptors: BTreeMap<String, AccountDescriptor>,
    clock: FixtureClock,
    config: StoreConfig,
    /// The Google flavour's ID-token signing key; `None` otherwise.
    id_key: Option<Arc<crate::gateway::oauth::GatewayKeyPair>>,
    /// The `iss` the ID tokens it signs carry.
    id_issuer: String,
    _root: tempfile::TempDir,
}

/// Which provider the fixture's descriptors and metadata describe.
enum Flavour {
    Fixture,
    /// [`Self::Fixture`] whose metadata does not announce S256.
    WithoutS256,
    /// An `https://` scope, and metadata naming the JWKS the fake transport
    /// serves for the signing key. `issuer` is what the descriptors, the
    /// metadata and the ID tokens call the provider; `label` is the
    /// descriptors' free-text `provider`.
    Google {
        key: Arc<crate::gateway::oauth::GatewayKeyPair>,
        issuer: &'static str,
        label: &'static str,
    },
}

impl Flavour {
    /// The issuer the descriptors, the metadata and the ID tokens name.
    fn issuer(&self) -> &str {
        match self {
            Self::Google { issuer, .. } => issuer,
            Self::Fixture | Self::WithoutS256 => ISSUER,
        }
    }

    /// The one PKCE method the metadata announces.
    fn pkce_method(&self) -> &'static str {
        match self {
            Self::WithoutS256 => "plain",
            Self::Fixture | Self::Google { .. } => "S256",
        }
    }
}

fn store_config(base: &std::path::Path) -> StoreConfig {
    StoreConfig {
        instance_id: "revoke-fixture".into(),
        store_dir: base.join("records"),
        authority_dir: base.join("authority"),
        current_key_id: "current".into(),
        keys: BTreeMap::from([("current".into(), vec![7_u8; 32])]),
        max_entries: 64,
        max_authority_bytes: 1 << 20,
    }
}

fn seed(store: &PersonalAccountStore, key: &AccountKey, record: &GrantRecord, how: Seed) {
    store.commit_grant(key, record).unwrap();
    let version = GrantVersion {
        generation: record.generation.clone(),
        token_revision: record.token_revision,
        authorization_epoch: record.authorization_epoch,
        descriptor_revision: record.descriptor_revision.clone(),
    };
    match how {
        Seed::Connected => {}
        Seed::InvalidGrant => {
            store.fence_expected_version(key, &version).unwrap();
        }
        Seed::DescriptorFenced => store.mark_reconnect_required(key, &"1".repeat(64)).unwrap(),
        Seed::Revoked => store.revoke(key).unwrap(),
    }
}

/// The upstream-session binding dispatch mints for `account` at `generation`.
pub(crate) fn account_binding(account: &AccountKey, generation: &str) -> String {
    super::vault::cache_binding_for_test(account, generation)
}

/// A grant whose two tokens are distinct per `label`.
pub(crate) fn grant(label: &str) -> GrantRecord {
    GrantRecord {
        generation: "fedcba9876543210fedcba9876543210".into(),
        token_revision: 1,
        authorization_epoch: 1,
        descriptor_revision: "0".repeat(64),
        scopes: vec!["fixture.read".into()],
        access_token: format!("synthetic-{label}-access-7d1e"),
        refresh_token: Some(format!("synthetic-{label}-refresh-4b2c")),
        token_type: "Bearer".into(),
        expires_at: u64::MAX,
        provider_account_id: None,
        client_id: "fixture-client".into(),
    }
}

impl RevokeFixture {
    /// Seed the store, then start the real custody over the fake transport.
    /// The metadata advertises `/revoke` whatever `endpoint` is, so `Absent`
    /// also proves the gateway never falls back to a discovered endpoint.
    pub(crate) async fn start(
        account_id: &str,
        resource: &str,
        seeds: &[(AccountKey, GrantRecord, Seed)],
        endpoint: RevocationEndpoint,
    ) -> Self {
        Self::start_accounts(&[account_id], resource, seeds, endpoint).await
    }

    /// [`Self::start`] with one managed descriptor per id, all pinned to the
    /// same fake issuer (parallel journeys, T-COOKIE).
    pub(crate) async fn start_accounts(
        account_ids: &[&str],
        resource: &str,
        seeds: &[(AccountKey, GrantRecord, Seed)],
        endpoint: RevocationEndpoint,
    ) -> Self {
        Self::build(
            account_ids,
            resource,
            seeds,
            endpoint,
            None,
            Flavour::Fixture,
        )
        .await
    }

    /// Unseeded custody whose sign-in server does not announce S256.
    pub(crate) async fn start_without_s256(account_ids: &[&str], resource: &str) -> Self {
        Self::build(
            account_ids,
            resource,
            &[],
            RevocationEndpoint::Configured,
            None,
            Flavour::WithoutS256,
        )
        .await
    }

    /// Unseeded custody whose descriptors ask for `access_type=offline`, so a
    /// grant without a refresh token is refused (consent callback rows).
    pub(crate) async fn start_journeys(
        account_ids: &[&str],
        resource: &str,
        endpoint: RevocationEndpoint,
    ) -> Self {
        Self::build(
            account_ids,
            resource,
            &[],
            endpoint,
            Some(offline()),
            Flavour::Fixture,
        )
        .await
    }

    async fn build(
        account_ids: &[&str],
        resource: &str,
        seeds: &[(AccountKey, GrantRecord, Seed)],
        endpoint: RevocationEndpoint,
        extra: Option<AuthorizeExtra>,
        flavour: Flavour,
    ) -> Self {
        let shape = |mut descriptor: AccountDescriptor| {
            descriptor.authorize_extra = extra;
            if let Flavour::Google { issuer, label, .. } = flavour {
                descriptor.provider = label.to_string();
                descriptor.issuer = Some(issuer.to_string());
                descriptor.client_id = Some(GOOGLE_CLIENT.to_string());
                descriptor.scopes = Some(vec![GOOGLE_SCOPE.to_string()]);
            }
            descriptor
        };
        let clock = FixtureClock::default();
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let config = store_config(&base);
        let store = PersonalAccountStore::initialize(config.clone()).unwrap();
        for (key, record, how) in seeds {
            seed(&store, key, record, *how);
        }
        drop(store);
        let received = Received::default();
        let status = Arc::new(AtomicU16::new(200));
        let by_hint = ByHint::default();
        let revoke_hold = Arc::new(crate::test_pause::Slot::default());
        let revoke_last = Arc::new(crate::test_pause::Slot::default());
        let script = Script {
            received: Arc::clone(&received),
            status: Arc::clone(&status),
            by_hint: Arc::clone(&by_hint),
            hold: Arc::clone(&revoke_hold),
            last: Arc::clone(&revoke_last),
        };
        let token = Arc::new(TokenScript::default());
        let router = Router::new()
            .route("/revoke", post(revoke_endpoint))
            .with_state(script)
            .merge(
                Router::new()
                    .route("/token", post(token::token_endpoint))
                    .with_state(Arc::clone(&token)),
            );
        let (jwks_field, jwks) = match &flavour {
            Flavour::Google { key, .. } => (
                format!(r#","jwks_uri":"{}""#, google::JWKS_URL),
                Some(serde_json::to_string(&key.jwks()).unwrap()),
            ),
            Flavour::Fixture | Flavour::WithoutS256 => (String::new(), None),
        };
        let method = flavour.pkce_method();
        let named = flavour.issuer();
        let advertised = match endpoint {
            RevocationEndpoint::Configured => format!(r#""revocation_endpoint":"{REVOKE_URL}","#),
            RevocationEndpoint::Absent => String::new(),
        };
        let metadata = format!(
            r#"{{"issuer":"{named}","authorization_endpoint":"{ISSUER}/authorize",
                "token_endpoint":"{ISSUER}/token",{advertised}
                "code_challenge_methods_supported":["{method}"]{jwks_field}}}"#
        );
        let descriptors: BTreeMap<String, AccountDescriptor> = account_ids
            .iter()
            .map(|id| ((*id).to_string(), shape(descriptor(resource, endpoint))))
            .collect();
        let http = FakeHttp {
            metadata,
            jwks,
            router,
        };
        let provider =
            PersonalOAuthRefresh::bootstrap(descriptors.clone(), http, clock.clone(), FixedSecret)
                .await
                .expect("fixture descriptor bootstraps");
        let custody =
            CustodyHandle::start(config.clone(), Arc::new(provider), AccountReleaseAudit, 4)
                .unwrap();
        Self {
            custody: Arc::new(custody),
            received,
            status,
            by_hint,
            revoke_hold,
            revoke_last,
            token,
            descriptors,
            clock,
            config,
            id_issuer: flavour.issuer().to_owned(),
            id_key: match flavour {
                Flavour::Google { key, .. } => Some(key),
                Flavour::Fixture | Flavour::WithoutS256 => None,
            },
            _root: root,
        }
    }

    /// The handles the router is given.
    pub(crate) fn handles(&self) -> super::AccountHandles {
        super::AccountHandles {
            revocation: Arc::clone(&self.custody) as Arc<dyn AccountRevocation>,
            journeys: Arc::clone(&self.custody) as Arc<dyn super::JourneyService>,
        }
    }

    /// Script the next `/revoke` answers.
    pub(crate) fn answer(&self, status: u16) {
        self.status.store(status, Ordering::SeqCst);
    }

    /// Park the next `/revoke` before it is recorded, until released.
    pub(crate) fn hold_revoke(&self) -> token::Hold {
        let (entered, release) = self.revoke_hold.arm();
        token::Hold { entered, release }
    }

    /// Park the next access-token `/revoke`, a revoke's final call, until
    /// released; a refresh-token request before it passes.
    pub(crate) fn hold_final_revoke(&self) -> token::Hold {
        let (entered, release) = self.revoke_last.arm();
        token::Hold { entered, release }
    }

    /// Takes `key`'s consent-callback lock, after everyone already queued for
    /// it (the lock is first come, first served), and changes nothing else.
    pub(crate) async fn account_turn(&self, key: &AccountKey) -> tokio::sync::OwnedMutexGuard<()> {
        self.custody
            .callback_turn(key, super::ProviderFamily::Other)
            .await
    }

    /// Signalled when a consent callback waits for another one on the same
    /// account to finish.
    pub(crate) fn callback_queued(&self) -> Arc<tokio::sync::Notify> {
        self.custody.callback_queued()
    }

    /// Close custody as a gateway stop does: refuse new work, let the work
    /// under way finish, release the store.
    pub(crate) async fn close(&self) {
        self.custody.shutdown().await.expect("custody closes");
    }

    /// Script the `/revoke` answer for one `token_type_hint`, body included.
    pub(crate) fn answer_hint(&self, hint: &str, status: u16, body: &str) {
        self.by_hint
            .lock()
            .unwrap()
            .insert(hint.to_string(), (status, body.to_string()));
    }

    /// Durable state, read through the live custody (`resolve` never mints).
    pub(crate) async fn state(&self, key: &AccountKey) -> &'static str {
        match self.custody.resolve(key).await {
            Ok(_) => "connected",
            Err(CustodyError::Account(AccountServiceError::Revoked)) => "revoked",
            Err(CustodyError::Account(AccountServiceError::ReconnectRequired)) => "reconnect",
            Err(CustodyError::Account(AccountServiceError::ConnectOffer)) => "absent",
            Err(_) => "error",
        }
    }

    pub(crate) fn received(&self) -> Vec<(String, String)> {
        self.received.lock().unwrap().clone()
    }

    /// The same custody as the dispatch strategies' credential source, so an
    /// offer and the refusal it answers read one store.
    pub(crate) fn custody(&self) -> Arc<dyn super::AccountCustody> {
        Arc::clone(&self.custody) as Arc<dyn super::AccountCustody>
    }
}
