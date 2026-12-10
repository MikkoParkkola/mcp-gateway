// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The gateway controls every event payload passes (design §3.6-3.7): the
//! live access re-check, the response firewall, tenant attribution, the
//! budget and the attributed audit record. Handed over once at startup.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use super::records::{ApiKeyRef, LiveBinding, Subscription};
use crate::config_reload::{Generation, LiveConfig};
use crate::security::TransparencyLogger;

/// What the hub borrows from the rest of the gateway.
pub(crate) struct Services {
    /// The published config: API-key scopes are re-read from it per check.
    pub live: Arc<LiveConfig>,
    #[cfg(feature = "firewall")]
    pub firewall: Option<Arc<crate::security::firewall::Firewall>>,
    pub audit: Option<Arc<TransparencyLogger>>,
    /// The provenance signer, when stamping is on.
    pub provenance: Option<Arc<crate::attestation::BnautAttestationSigner>>,
    /// The public (Ed25519) provenance signer (MIK-8398).
    pub(crate) public_provenance:
        Option<Arc<crate::trust::provenance_public::ProvenancePublicSigner>>,
    #[cfg(feature = "cost-governance")]
    pub budget: Option<(
        Arc<crate::cost_accounting::enforcer::BudgetEnforcer>,
        Arc<crate::cost_accounting::registry::CostRegistry>,
    )>,
    /// What the credentials that are not API keys are re-checked against.
    pub credentials: LiveCredentials,
    /// The process's record key (MIK-8697 §16.12), from the `MetaMcp` that
    /// built these services.
    pub(crate) record_key: Option<Arc<crate::gateway::record_principal::RecordPrincipalKey>>,
}

/// The live authorities behind the credentials that are not API keys (design
/// F9, MIK-7769). The key server and the static bearer are fixed at startup
/// (`key_server` is a restart-required section), exactly as the request path
/// sees them.
#[derive(Default)]
pub(crate) struct LiveCredentials {
    pub key_server: Option<Arc<crate::key_server::KeyServer>>,
    /// `principal_of` the resolved static bearer, when one is configured.
    pub bearer_principal: Option<String>,
    /// The SHA-256 of the resolved static bearer (the full digest the
    /// re-check compares; the principal above is only a log fingerprint).
    pub bearer_sha256: Option<String>,
    pub dashboard: Option<Arc<crate::gateway::auth::DashboardBootstrap>>,
}

impl LiveCredentials {
    /// The static-bearer pair for the running bearer: the log fingerprint and
    /// the full digest the re-check compares.
    pub(crate) fn static_bearer(bearer: Option<&str>) -> (Option<String>, Option<String>) {
        (
            bearer.map(|token| {
                crate::gateway::auth::principal_of(token)
                    .storage_form()
                    .to_owned()
            }),
            bearer.map(|token| crate::hashing::sha256_hex(token.as_bytes())),
        )
    }
}

/// The firewall's judgement of one payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scan {
    /// Deliverable, with any redaction applied in place.
    Pass,
    /// Refused: dead-letter `firewall_blocked`.
    Block,
}

/// Who an event is for and what it is, for the firewall's audit labels.
#[cfg_attr(
    not(feature = "firewall"),
    allow(dead_code, reason = "only the firewall reads the labels")
)]
pub(crate) struct Subject<'a> {
    pub event_id: &'a str,
    pub principal: &'a str,
    pub backend: &'a str,
    pub name: &'a str,
}

impl Services {
    /// The record key every event record is keyed with.
    ///
    /// # Panics
    ///
    /// When these services were not built by `MetaMcp::events_services`.
    pub(crate) fn record_key(&self) -> &crate::gateway::record_principal::RecordPrincipalKey {
        // Services are built only by MetaMcp::events_services, which passes
        // the MetaMcp key that build_meta_mcp installs (row G-META).
        self.record_key
            .as_deref()
            // invariant: events_services hands every Services the MetaMcp key.
            .expect("events services carry the MetaMcp record key")
    }

    /// The handle a subscriber and every record see for the stored id
    /// `stored_id`: its keyed alias (MIK-8697 §13). The store keeps the id.
    pub(crate) fn alias(&self, stored_id: &str) -> String {
        crate::gateway::record_principal::subscription_alias(self.record_key(), stored_id)
    }
}

/// Whose API key an admission judges.
#[derive(Clone, Copy)]
enum KeyCheck<'a> {
    /// A holder opened with that key: it names the secret that opened it,
    /// which must still be valid; one that names none is refused.
    Holder(&'a ApiKeyRef),
    /// The caller of the request being answered now, whose secret its own
    /// match just proved.
    ThisRequest { name: &'a str, principal: &'a str },
}

/// What an access check reads of a holder, whichever kind it is: a stored
/// subscription's row, or the credential a live stream was opened with.
struct Held<'a> {
    /// `None` only for a row stored before the kind was recorded.
    kind: Option<crate::security::audit::CredentialKind>,
    api_key: Option<&'a ApiKeyRef>,
    /// A row from before keys were bound to their secret: always refused.
    legacy_key: bool,
    binding: Option<&'a LiveBinding>,
    principal: Option<&'a str>,
}

impl<'a> Held<'a> {
    fn of_row(sub: &'a Subscription) -> Self {
        Self {
            kind: sub.credential_kind,
            api_key: sub.api_key.as_ref(),
            legacy_key: sub.legacy_api_key_name.is_some(),
            binding: sub.binding.as_ref(),
            principal: sub.credential_principal.as_deref(),
        }
    }

    fn of_credential(credential: &'a super::records::Credential) -> Self {
        Self {
            kind: Some(credential.kind),
            api_key: credential.api_key.as_ref(),
            legacy_key: false,
            binding: credential.binding.as_ref(),
            principal: Some(credential.principal.as_str()),
        }
    }
}

/// Whether the secret fingerprinted `tag` still authenticates as key `k`:
/// it is the key's current digest, or its previous one before the grace ends
/// (ADR-022). A rotation that drops the old secret at once leaves no digest
/// with that fingerprint, so whatever that secret opened stops here. A key
/// whose digest is a reference this config read cannot resolve matches no
/// fingerprint (fail closed).
fn secret_still_valid(
    k: &crate::config::ApiKeyConfig,
    tag: &str,
    now: Result<DateTime<Utc>, crate::clock::ClockBeforeEpoch>,
) -> bool {
    let digest = |spec: Option<&str>| spec.and_then(crate::config::parse_api_key_digest);
    let current = digest(k.key_sha256.as_deref());
    let previous = digest(k.previous_key_sha256.as_deref()).zip(k.previous_expires_at);
    crate::gateway::auth::tag_still_valid(
        tag,
        current.as_ref(),
        previous.as_ref().map(|(d, end)| (d, *end)),
        |end| now.is_ok_and(|now| !crate::config::api_key_expired(Some(end), now)),
    )
}

impl Services {
    /// Whether a holder opened with API key `key` (a subscription, a watch)
    /// may still see `backend` under the live config. A key that left the
    /// config, expired, or was replaced under the same name sees nothing,
    /// and nor does a holder whose secret the key no longer accepts, or one
    /// that names no secret (fail closed). A principal without an API key has
    /// no live scope to re-read, so its subscribe-time check stands.
    pub(crate) fn admits(&self, key: Option<&ApiKeyRef>, backend: &str) -> bool {
        self.admits_grant(
            key.map(KeyCheck::Holder),
            Some(backend),
            crate::clock::utc_now(),
        )
    }

    /// Whether the API key `name` under `principal`, which authenticated the
    /// request being answered now, may see `backend`: the one check with no
    /// holder behind it, so no secret binding to judge (the request's own
    /// match just proved the secret).
    pub(crate) fn admits_this_request(&self, name: &str, principal: &str, backend: &str) -> bool {
        self.admits_grant(
            Some(KeyCheck::ThisRequest { name, principal }),
            Some(backend),
            crate::clock::utc_now(),
        )
    }

    /// As [`Self::admits`]; `None` asks only that the key be live, for
    /// owner-scoped events that need no backend grant.
    /// A key with an expiry is judged on `now`, and refused on a clock that
    /// cannot be read, so a recovering clock cannot expire a live key.
    /// A CLI key stands only while its approver does.
    fn admits_grant(
        &self,
        key: Option<KeyCheck<'_>>,
        backend: Option<&str>,
        now: Result<DateTime<Utc>, crate::clock::ClockBeforeEpoch>,
    ) -> bool {
        let generation = self.live.generation();
        Self::admits_grant_in_generation(&generation, key, backend, now)
    }

    /// The file key and its approval binding must belong to one generation.
    fn admits_grant_in_generation(
        generation: &Generation,
        key: Option<KeyCheck<'_>>,
        backend: Option<&str>,
        now: Result<DateTime<Utc>, crate::clock::ClockBeforeEpoch>,
    ) -> bool {
        let Some(key) = key else {
            return true;
        };
        let (name, principal) = match key {
            KeyCheck::Holder(r) => (r.name.as_str(), r.principal.as_str()),
            KeyCheck::ThisRequest { name, principal } => (name, principal),
        };
        generation
            .config()
            .auth
            .api_keys
            .iter()
            .find(|k| k.name == name)
            .filter(|k| k.expires_at.is_none() || now.is_ok_and(|now| !k.is_expired_at(now)))
            .filter(|k| {
                k.key_sha256
                    .as_deref()
                    .and_then(crate::config::parse_api_key_digest)
                    .is_some_and(|digest| k.principal_for(&digest).storage_form() == principal)
            })
            .filter(|k| match key {
                KeyCheck::Holder(r) => r
                    .digest_tag
                    .as_deref()
                    .is_some_and(|tag| secret_still_valid(k, tag, now)),
                KeyCheck::ThisRequest { .. } => true,
            })
            // Match the resolved identity as well as the name so another
            // key's approval binding cannot authorize this holder.
            .filter(|k| {
                k.approved_by.is_none()
                    || generation.auth().api_keys().iter().any(|resolved| {
                        resolved.name == k.name
                            && resolved.principal().storage_form() == principal
                            && generation.auth().binding_live(resolved, now.ok())
                    })
            })
            .is_some_and(|k| {
                backend.is_none_or(|backend| k.backends.iter().any(|b| b == "*" || b == backend))
            })
    }

    /// Whether stored subscription `sub` may still receive an event of
    /// `backend`: the check fan-out and every delivery attempt run. An API
    /// key is re-read from live config; any other credential must still be
    /// live where it was issued (design F9). A row stored before keys were
    /// bound to their secret, or a bound kind without its binding, is
    /// refused. A refusal the clock may have caused is told apart from one
    /// that stands (MIK-8202). The clock is read once,
    /// and every expiry the check judges (an API key, a delegated bearer's
    /// age, a key-server token, a dashboard session) is judged on that one
    /// reading: a clock that fails and recovers inside the check cannot turn
    /// into a standing refusal. Nothing destructive (a revocation) may follow
    /// [`AccessVerdict::Undated`].
    pub(crate) async fn admission(
        &self,
        sub: &Subscription,
        backend: Option<&str>,
    ) -> AccessVerdict {
        self.admission_held(&Held::of_row(sub), backend).await
    }

    /// [`Self::admission`] for the credential a live stream was opened
    /// with: the one rule, so a stream and a stored subscription cannot be
    /// judged differently.
    pub(crate) async fn admission_of(
        &self,
        credential: &super::records::Credential,
        backend: Option<&str>,
    ) -> AccessVerdict {
        self.admission_held(&Held::of_credential(credential), backend)
            .await
    }

    async fn admission_held(&self, held: &Held<'_>, backend: Option<&str>) -> AccessVerdict {
        #[cfg(test)]
        if let Some(verdict) = forced_verdict::forced() {
            return verdict;
        }
        let Ok(now) = crate::clock::utc_now() else {
            return AccessVerdict::Undated;
        };
        if self.admits_at(held, backend, now).await {
            AccessVerdict::Admits
        } else {
            AccessVerdict::Refuses
        }
    }

    async fn admits_at(&self, held: &Held<'_>, backend: Option<&str>, now: DateTime<Utc>) -> bool {
        use crate::security::audit::CredentialKind as Kind;
        match held.kind {
            // A stored row must name the secret that opened it: one stored
            // before holders were bound carries no fingerprint and is refused
            // by the holder check.
            None | Some(Kind::ApiKey) => {
                !held.legacy_key
                    && held.api_key.is_some()
                    && self.admits_grant(held.api_key.map(KeyCheck::Holder), backend, Ok(now))
            }
            // No credential was presented: authentication is off.
            Some(Kind::None | Kind::LocalTransport) => true,
            Some(kind) => match held.binding {
                // The binding must be the one this kind is re-checked by.
                Some(binding) if binding.kind() == kind => {
                    self.binding_live(binding, held.principal, backend, now)
                        .await
                }
                _ => false,
            },
        }
    }

    async fn binding_live(
        &self,
        binding: &LiveBinding,
        credential_principal: Option<&str>,
        backend: Option<&str>,
        now: DateTime<Utc>,
    ) -> bool {
        let credentials = &self.credentials;
        match binding {
            LiveBinding::KeyServerToken { jti } => match &credentials.key_server {
                // Judged on the admission's one reading (MIK-8202).
                Some(ks) => match u64::try_from(now.timestamp()) {
                    Ok(now) => ks.store.live_jti(jti, now).await,
                    Err(_) => false,
                },
                None => false,
            },
            LiveBinding::OidcBearer {
                issuer,
                issued_at,
                provider_sha256,
                ..
            } => credentials.key_server.as_ref().is_some_and(|ks| {
                // A binding that names no one never stays live (MIK-8286).
                let Some(identity) = binding.oidc_identity() else {
                    return false;
                };
                // The provider must still accept what it accepted, and the
                // bearer must still be young enough for the running max age.
                let provider_same = provider_sha256.is_some()
                    && crate::gateway::auth::live::provider_fingerprint(ks, issuer)
                        == *provider_sha256;
                // The verifier requires `iat`, so a binding without one is
                // refused rather than exempt. `now` is the check's one reading
                // of a clock that could be read (MIK-8202).
                let young = issued_at.is_some_and(|iat| {
                    u64::try_from(now.timestamp()).is_ok_and(|now| {
                        iat.saturating_add(ks.config.max_oidc_token_age_secs) > now
                    })
                });
                ks.config.delegated_bearer
                    && provider_same
                    && young
                    && ks
                        .policy
                        .resolve_scopes(
                            &identity,
                            &crate::key_server::policy::RequestedScopes::default(),
                        )
                        .is_ok_and(|scopes| {
                            backend.is_none_or(|backend| {
                                scopes.backends.iter().any(|b| b == "*" || b == backend)
                            })
                        })
            }),
            // A row from before the digest was kept: the log fingerprint is all it has.
            LiveBinding::StaticBearer => credentials
                .bearer_principal
                .as_deref()
                .is_some_and(|live| credential_principal == Some(live)),
            LiveBinding::StaticBearerSha256 { bearer_sha256 } => {
                use subtle::ConstantTimeEq as _;
                credentials
                    .bearer_sha256
                    .as_deref()
                    .is_some_and(|live| live.as_bytes().ct_eq(bearer_sha256.as_bytes()).into())
            }
            LiveBinding::DashboardSession { session_sha256 } => {
                credentials.dashboard.as_ref().is_some_and(|dashboard| {
                    let limits = crate::gateway::auth::SessionLimits::from(
                        &self.live.get().auth.dashboard_session,
                    );
                    // The admission's one wall reading; the monotonic half
                    // is not a wall clock and is read here (MIK-8202).
                    let now = crate::gateway::auth::Now {
                        mono: std::time::Instant::now(),
                        wall: std::time::SystemTime::from(now),
                    };
                    // No request here: the key table current at delivery
                    // judges the session's minting key (K13).
                    let generation = self.live.generation();
                    dashboard.live_digest(session_sha256, now, &limits, generation.auth())
                })
            }
        }
    }

    /// The provenance receipt for one occurrence, as `_meta` carries it:
    /// signed when stamping is on, the bare receipt otherwise (§3.6).
    pub(crate) fn provenance(
        &self,
        backend: &str,
        name: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Value {
        let receipt =
            crate::trust::RuntimeProvenanceReceipt::event(backend, name, now.to_rfc3339());
        match &self.provenance {
            Some(signer) => {
                let stamped = receipt.sign(signer);
                match &self.public_provenance {
                    Some(public) => crate::trust::provenance_public::provenance_value(
                        &stamped,
                        Some((public, None)),
                    ),
                    None => serde_json::to_value(stamped).unwrap_or(Value::Null),
                }
            }
            None => serde_json::to_value(json!({ "receipt": receipt })).unwrap_or(Value::Null),
        }
    }

    /// Run the response firewall over `data`, redacting in place.
    #[cfg(feature = "firewall")]
    pub(crate) fn scan(&self, data: &mut Value, subject: &Subject<'_>) -> Scan {
        use crate::security::response_policy::{
            ResponseArtifactKind, ResponseCorrelation, ResponseMutationPolicy, ResponsePolicyTarget,
        };
        let Some(firewall) = &self.firewall else {
            return Scan::Pass;
        };
        let targets = [ResponsePolicyTarget {
            server: subject.backend.to_owned(),
            tool: subject.name.to_owned(),
            origin: crate::security::response_policy::TargetOrigin::Routed,
        }];
        // The firewall audit names the caller: a subscription owner is keyed
        // for that record (MIK-8697 §16.12).
        let caller =
            crate::gateway::record_principal::record_owner(subject.principal, self.record_key());
        let correlation = ResponseCorrelation {
            session_id: subject.event_id,
            caller: &caller,
            external_server: subject.backend,
            external_tool: subject.name,
            subject: None,
            trace_id: None,
            // The subscription holds its owner's record principal, not an API
            // key name, so the key is not known here: the strongest outcome
            // over every named key applies, which can only block more.
            key: crate::security::response_policy::KeyOf::NotKnown,
        };
        let generation = self.live.generation();
        match firewall.check_response_artifact(
            generation.firewall_policy(),
            data,
            &targets,
            &correlation,
            ResponseArtifactKind::EventPayload,
            ResponseMutationPolicy::Redact,
        ) {
            Ok(verdict) if verdict.allowed => Scan::Pass,
            _ => Scan::Block,
        }
    }

    /// Without the firewall feature there is nothing to scan with.
    #[cfg(not(feature = "firewall"))]
    pub(crate) fn scan(&self, data: &mut Value, subject: &Subject<'_>) -> Scan {
        let _ = (self, data, subject);
        Scan::Pass
    }

    /// The firewall the read verdict judges deliveries on: the gateway's own,
    /// so an event shares the caller's read history with its answers.
    #[cfg_attr(
        not(feature = "firewall"),
        allow(clippy::unused_self, reason = "only the firewall build reads self")
    )]
    pub(crate) fn guard(&self) -> Option<&crate::gateway::outbound::Guard> {
        #[cfg(feature = "firewall")]
        {
            self.firewall.as_deref()
        }
        #[cfg(not(feature = "firewall"))]
        {
            None
        }
    }

    /// The `arg_keys` an attribution is taken under now.
    pub(crate) fn attribution_keys(&self) -> Vec<String> {
        crate::gateway::outbound::attribution_keys(self.guard())
    }

    /// What `data` names before the event firewall redacts it (MIN.2 E1);
    /// `None` when the verdict is off.
    pub(crate) fn attribute(
        &self,
        data: &Value,
    ) -> Option<crate::security::tenant_reads::ReadAttribution> {
        crate::gateway::outbound::raw_attribution(self.guard(), data)
    }

    /// The hashed tenants `data` names (MIN.1 attribution), sorted.
    pub(crate) fn tenants(&self, data: &Value) -> Vec<String> {
        #[cfg(feature = "firewall")]
        if let Some(firewall) = &self.firewall {
            return firewall
                .response_tenants(data)
                .into_iter()
                .map(|id| crate::security::hash_argument(&Value::String(id)))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        let _ = (self, data);
        Vec::new()
    }

    /// Charge one attempt to `key`'s budgets under `events:<name>`; `false`
    /// when a budget refuses it (dead-letter `budget`).
    #[cfg(feature = "cost-governance")]
    pub(crate) fn charge(&self, name: &str, key: Option<&str>, cost: f64) -> bool {
        let Some((enforcer, registry)) = &self.budget else {
            return true;
        };
        if cost <= 0.0 {
            return true;
        }
        let tool = format!("events:{name}");
        registry.register_from_capability(&tool, cost);
        // Not request-scoped: one generation per charge, for the check and the
        // settlement alike.
        let generation = self.live.generation();
        let governance = enforcer.governance(Some(&generation));
        let verdict = enforcer.check_under(governance, &tool, key);
        if verdict.allowed {
            // Spent and released in one step (MIK-7903).
            let hold = verdict.hold.as_deref();
            enforcer.settle_under(governance, hold, (&tool, key), verdict.cost_usd);
        }
        verdict.allowed
    }

    /// Without cost governance no budget applies.
    #[cfg(not(feature = "cost-governance"))]
    pub(crate) fn charge(&self, name: &str, key: Option<&str>, cost: f64) -> bool {
        let _ = (self, name, key, cost);
        true
    }
}

/// The status of the record written before a POST (SAFETY.2): the attempt is
/// on record before its bytes leave; its outcome follows as its own record.
pub(crate) const SENDING: &str = "sending";

/// One delivery attempt, as the attributed audit record states it: never
/// the body, the secret or the callback path.
/// What a subscription's access check concluded (MIK-8202).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccessVerdict {
    Admits,
    /// Refused on a clock that could be read: the refusal stands.
    Refuses,
    /// Refused, but the clock could not be read: the refusal may be the
    /// clock's, so the row is kept and nothing is sent.
    Undated,
}

pub(crate) struct Attempt<'a> {
    pub subscription_id: &'a str,
    pub event_id: &'a str,
    pub name: &'a str,
    pub backend: &'a str,
    pub number: u32,
    pub principal: &'a str,
    pub api_key_name: Option<&'a str>,
    pub credential_kind: crate::security::audit::CredentialKind,
    pub credential_principal: Option<&'a str>,
    pub tenants: &'a [String],
    pub callback_host: &'a str,
    pub status: &'a str,
    /// SHA-256 of the body on the wire; empty when the attempt ended before
    /// a body was built (no body was sent).
    pub body_sha256: &'a str,
    /// What the firewall decided about the payload at fan-out: `pass`,
    /// `redacted`, `block`, `none`, or `unrecorded` for a record written
    /// before fan-out stamped it.
    pub firewall: &'a str,
    pub delivered: bool,
    /// The read verdict on this delivery (MIN.2), when it had one.
    pub cross_tenant_read: Option<crate::security::tenant_reads::ReadVerdict>,
}

impl Services {
    /// Write one MIN.1 attributed record for `attempt`, on the bounded
    /// blocking pool.
    ///
    /// # Errors
    ///
    /// The log's refusal. A caller about to send writes this record first
    /// and does not send when it fails (SAFETY.2).
    pub(crate) async fn audit_attempt(&self, attempt: &Attempt<'_>) -> std::io::Result<()> {
        use crate::security::audit::{
            AuditEnvelope, AuditOutcome, AuditWho, InvocationRoute, InvocationTarget,
        };
        use crate::security::transparency_log::{CorrelationKey, CorrelationSource};
        // No logger means no record, and so no POST (MIK-7802): delivery
        // needs the audit trail it promises.
        let Some(log) = &self.audit else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no audit log",
            ));
        };
        let mut extra = Map::new();
        extra.insert(
            "subscription_id".into(),
            self.alias(attempt.subscription_id).into(),
        );
        extra.insert("event_id".into(), attempt.event_id.into());
        extra.insert("attempt".into(), attempt.number.into());
        let key = self.record_key();
        // A credential-derived owner, keyed for the record (MIK-8697 §16.12).
        let owner = crate::gateway::record_principal::record_owner(attempt.principal, key);
        extra.insert("principal".into(), owner.clone().into());
        extra.insert("callback_host".into(), attempt.callback_host.into());
        extra.insert("status".into(), attempt.status.into());
        extra.insert("body_sha256".into(), attempt.body_sha256.into());
        extra.insert("firewall_verdict".into(), attempt.firewall.into());
        // Present even when empty: the record says it was attributed.
        extra.insert("tenants".into(), json!(attempt.tenants));
        let envelope = AuditEnvelope {
            trace_id: None,
            otel_trace_id: None,
            outcome: if attempt.delivered || attempt.status == SENDING {
                AuditOutcome::Ok
            } else {
                AuditOutcome::Error(super::types::CALLBACK_ENDPOINT_ERROR)
            },
            who: AuditWho::from_parts(
                attempt.credential_kind,
                crate::gateway::record_principal::InternalPrincipal::new(
                    attempt.credential_principal.unwrap_or_default().to_owned(),
                )
                .record_form(key),
                attempt.api_key_name.or(Some(owner.as_str())),
                None,
                // A stored subscriber's delivery: no request matched a secret.
                false,
            ),
        };
        let (event_id, backend, name, body_hash) = (
            attempt.event_id.to_owned(),
            attempt.backend.to_owned(),
            attempt.name.to_owned(),
            attempt.body_sha256.to_owned(),
        );
        let written = log
            .append_bounded(move |log| {
                log.log_invocation_attributed(
                    CorrelationKey {
                        id: &event_id,
                        source: CorrelationSource::TraceId,
                    },
                    &envelope,
                    InvocationTarget {
                        route: InvocationRoute::EventDelivery,
                        server: &backend,
                        tool: Some(&name),
                    },
                    // The request this record is about is the body sent.
                    &body_hash,
                    None,
                    extra,
                    // A delivery its subscription made, not a call any gate
                    // decided: it carries no decision object.
                    None,
                )
            })
            .await;
        if let Err(error) = &written {
            tracing::warn!(%error, "events: delivery audit record not written");
        }
        written
    }

    /// How an attempt already recorded as [`SENDING`] ended. Best effort: the
    /// attempt itself is on record, and the POST has been made.
    pub(crate) async fn audit_outcome(&self, attempt: &Attempt<'_>) {
        let Some(log) = &self.audit else {
            return;
        };
        let mut fields = Map::new();
        fields.insert("action".into(), "events.delivery_outcome".into());
        crate::clock::stamp_audit_row(&mut fields);
        fields.insert("event_id".into(), attempt.event_id.into());
        fields.insert(
            "subscription_id".into(),
            self.alias(attempt.subscription_id).into(),
        );
        fields.insert("outcome_of_attempt".into(), attempt.number.into());
        fields.insert("status".into(), attempt.status.into());
        fields.insert("delivered".into(), attempt.delivered.into());
        if let Some(verdict) = attempt.cross_tenant_read {
            fields.insert("cross_tenant_read".into(), json!(verdict));
        }
        let envelope = crate::security::audit::AuditEnvelope {
            outcome: if attempt.delivered {
                crate::security::audit::AuditOutcome::Ok
            } else {
                crate::security::audit::AuditOutcome::Error(super::types::CALLBACK_ENDPOINT_ERROR)
            },
            ..crate::security::audit::AuditEnvelope::gateway()
        };
        let written = log
            .append_bounded(move |log| log.append_event(fields, &envelope).map(|_| ()))
            .await;
        if let Err(error) = written {
            tracing::warn!(%error, "events: delivery outcome audit record not written");
        }
    }

    /// One governance record per evicted dead letter (design §3.8).
    pub(crate) async fn audit_evictions(&self, evicted: Vec<super::outbox::Evicted>) {
        let Some(log) = &self.audit else {
            return;
        };
        for e in evicted {
            let mut fields = Map::new();
            fields.insert("action".into(), "events.dead_letter_evicted".into());
            crate::clock::stamp_audit_row(&mut fields);
            fields.insert("event_id".into(), e.event_id.into());
            fields.insert(
                "subscription_id".into(),
                self.alias(&e.subscription_id).into(),
            );
            fields.insert("reason".into(), e.reason.into());
            let envelope = crate::security::audit::AuditEnvelope::gateway();
            let written = log
                .append_bounded(move |log| log.append_event(fields, &envelope).map(|_| ()))
                .await;
            if let Err(error) = written {
                tracing::warn!(%error, "events: eviction audit record not written");
            }
        }
    }
}

/// Test-only: this thread's access checks answer a fixed verdict, so a
/// caller's handling of each [`AccessVerdict`] is tested on its own.
#[cfg(test)]
pub(crate) mod forced_verdict {
    use std::cell::Cell;

    use super::AccessVerdict;

    thread_local! {
        static FORCED: Cell<Option<AccessVerdict>> = const { Cell::new(None) };
    }

    pub(super) fn forced() -> Option<AccessVerdict> {
        FORCED.with(Cell::get)
    }

    /// Restores the real check when dropped.
    #[must_use]
    pub(crate) struct Forced(());

    impl Drop for Forced {
        fn drop(&mut self) {
            FORCED.with(|f| f.set(None));
        }
    }

    /// Every access check on this thread answers `verdict` until the guard drops.
    pub(crate) fn answer(verdict: AccessVerdict) -> Forced {
        FORCED.with(|f| f.set(Some(verdict)));
        Forced(())
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "services_tests.rs"]
mod tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "services_audit_tests.rs"]
mod audit_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "services_admission_of_tests.rs"]
mod admission_of_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "one_generation_tests.rs"]
mod one_generation_tests;
