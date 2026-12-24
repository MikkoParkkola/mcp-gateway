// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The verified identity a valid OIDC token yields, and everything that
//! touches its fields: the checked constructor every production source goes
//! through, the stable actor id, and the read-only accessors.
//! Re-exported as `crate::key_server::oidc::VerifiedIdentity`.

/// Verified identity extracted from a valid OIDC ID token.
///
/// Nothing can read one back from bytes, since bytes are not a verification,
/// and nothing writes one out: audit records carry its keyed hash form
/// instead (`SafeIdentity`), never the raw identity:
///
/// ```compile_fail,E0277
/// fn read(bytes: &str) -> mcp_gateway::key_server::oidc::VerifiedIdentity {
///     serde_json::from_str(bytes).expect("an identity")
/// }
/// ```
///
/// nor write one out:
///
/// ```compile_fail,E0277
/// fn write(identity: &mcp_gateway::key_server::oidc::VerifiedIdentity) -> String {
///     serde_json::to_string(identity).expect("an identity")
/// }
/// ```
///
/// Reading it through its accessors compiles:
///
/// ```
/// fn subject(identity: &mcp_gateway::key_server::oidc::VerifiedIdentity) -> &str {
///     identity.subject()
/// }
/// ```
///
/// Nor can code outside this module build one without the checked
/// constructor, by a struct literal:
///
/// ```compile_fail,E0451
/// fn mint() -> mcp_gateway::key_server::oidc::VerifiedIdentity {
///     mcp_gateway::key_server::oidc::VerifiedIdentity {
///         subject: String::new(),
///         email: String::new(),
///         name: None,
///         groups: Vec::new(),
///         issuer: String::new(),
///     }
/// }
/// ```
///
/// or by copying another identity with one field changed:
///
/// ```compile_fail,E0451
/// use mcp_gateway::key_server::oidc::VerifiedIdentity;
///
/// fn relabel(other: VerifiedIdentity) -> VerifiedIdentity {
///     VerifiedIdentity {
///         subject: String::new(),
///         ..other
///     }
/// }
/// ```
///
/// Its fields are read through the accessors only:
///
/// ```compile_fail,E0616
/// fn subject(identity: &mcp_gateway::key_server::oidc::VerifiedIdentity) -> &str {
///     &identity.subject
/// }
/// ```
///
/// and never changed after it was built:
///
/// ```compile_fail,E0616
/// fn rename(identity: &mut mcp_gateway::key_server::oidc::VerifiedIdentity) {
///     identity.subject = String::new();
/// }
/// ```
#[derive(Clone)]
pub struct VerifiedIdentity {
    /// OIDC `sub` claim (opaque user ID).
    subject: String,
    /// Email address from the token claims.
    email: String,
    /// Display name (optional).
    name: Option<String>,
    /// Group memberships (from custom claims).
    groups: Vec<String>,
    /// Issuer URL.
    issuer: String,
    /// The address the email-trust rule accepted, normalised. Only the OIDC
    /// verifier decides it; a delegated-bearer event binding may carry it
    /// back as a [`TrustedAddress`], which only this decision can mint.
    trusted_email: Option<String>,
}

/// An address the OIDC verifier's email-trust rule accepted, as a stored
/// delegated-bearer binding carries it. Its field is private: crate code gets
/// one only from a verified identity ([`TrustedAddress::of`]) or by reading
/// the events store back, never from a plain string.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub(crate) struct TrustedAddress(String);

impl TrustedAddress {
    /// The address `identity`'s verifier trusted, if any.
    pub(crate) fn of(identity: &VerifiedIdentity) -> Option<Self> {
        identity.trusted_email.clone().map(Self)
    }
}

#[cfg(test)]
impl TrustedAddress {
    /// An address for the crate's own tests, which have no verifier run.
    pub(crate) fn for_test(address: &str) -> Self {
        Self(address.to_owned())
    }
}

/// Names the email, name and groups only by presence, as `IdTokenClaims`
/// does: a stray `?identity` cannot log them.
impl std::fmt::Debug for VerifiedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = super::shown;
        f.debug_struct("VerifiedIdentity")
            .field("subject", &self.subject)
            .field("email", &shown(!self.email.is_empty()))
            .field("name", &shown(self.name.is_some()))
            .field("groups", &shown(!self.groups.is_empty()))
            .field("issuer", &self.issuer)
            .field("trusted_email", &shown(self.trusted_email.is_some()))
            .finish()
    }
}

impl VerifiedIdentity {
    /// The only way production code builds a caller's verified identity:
    /// `None` when the issuer or the subject is empty, since such
    /// an identity names nobody and its actor id would merge every such
    /// caller at the issuer. It checks only that the identity names someone
    /// (a non-empty, non-blank issuer and subject). The first argument is the proof that
    /// the source's own checks ran: only the module that ran them can make it.
    pub(crate) fn checked(
        provenance: Provenance,
        issuer: String,
        subject: String,
        email: String,
        name: Option<String>,
        groups: Vec<String>,
    ) -> Option<Self> {
        // A received gateway assertion stored before 4.0.0 under the bare
        // issuer named whoever shared its `sub`: every stored read of one
        // reads back as no one.
        if provenance.reads_own_store()
            && issuer == crate::key_server::email_trust::ASSERTION_ISSUER
        {
            return None;
        }
        crate::identity_grants::names_someone(&issuer, &subject).then_some(Self {
            subject,
            email,
            name,
            groups,
            issuer,
            trusted_email: None,
        })
    }

    /// This identity with the address the verifier's email-trust rule
    /// accepted. Visible only to the OIDC verifier's module.
    pub(super) fn with_trusted_email(mut self, trusted: Option<String>) -> Self {
        self.trusted_email = trusted;
        self
    }

    /// A stored OIDC identity read back with the address the verifier
    /// trusted when it was stored. Only the events store can mint the token
    /// this takes, so nothing else gains a route to a trusted address; the
    /// store vouches for the email and groups beside it the same way.
    pub(crate) fn from_own_store(
        token: crate::events::ReadFromOwnStore,
        issuer: String,
        subject: String,
        email: String,
        groups: Vec<String>,
        trusted_email: Option<TrustedAddress>,
    ) -> Option<Self> {
        Self::checked(
            Provenance::OwnStore(token),
            issuer,
            subject,
            email,
            None,
            groups,
        )
        .map(|identity| identity.with_trusted_email(trusted_email.map(|t| t.0)))
    }

    /// The address authorization may decide with: present only when the
    /// OIDC verifier's email-trust rule accepted it. Normalised: the domain
    /// is lowercase without a trailing dot; the local part is as signed.
    #[must_use]
    pub fn trusted_email(&self) -> Option<&str> {
        self.trusted_email.as_deref()
    }

    /// The domain of [`Self::trusted_email`].
    #[must_use]
    pub fn trusted_domain(&self) -> Option<&str> {
        crate::key_server::email_trust::domain_of(self.trusted_email()?)
    }

    /// The actor id an identity with this `issuer` and `subject` would have,
    /// without building one: `None` when the pair names no one.
    pub(crate) fn stable_actor_id_for(issuer: &str, subject: &str) -> Option<String> {
        crate::identity_grants::names_someone(issuer, subject).then(|| actor_id(issuer, subject))
    }

    /// Stable, collision-safe actor identifier derived from `issuer` + `subject`.
    ///
    /// A naive `format!("oidc:{issuer}:{subject}")` collides when an issuer
    /// contains `:` — e.g. issuer `https://idp/a` + subject `b:c` vs issuer
    /// `https://idp/a:b` + subject `c` both render `oidc:https://idp/a:b:c`.
    /// Length-prefixing each component makes the boundary
    /// unambiguous, so distinct (issuer, subject) pairs always map to distinct
    /// ids. Not a role-escalation path (roles come from the verified identity,
    /// not the id), but it prevents audit / user-identity row collisions.
    #[must_use]
    pub fn stable_actor_id(&self) -> String {
        actor_id(&self.issuer, &self.subject)
    }

    /// The OIDC `sub` claim (opaque user id).
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The email address from the token claims.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// The display name, when the token carried one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Group memberships, from custom claims.
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// The issuer URL.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// Test construction, which bypasses [`VerifiedIdentity::checked`] so a row
/// can hold an identity that names nobody. Compiled only into the crate's own
/// tests and visible only inside the crate: no build and no other crate can
/// make an identity this way.
#[cfg(test)]
impl VerifiedIdentity {
    /// An identity from its five parts, in field order, its email trusted
    /// as if the verifier had accepted it.
    pub(crate) fn for_test(
        subject: impl Into<String>,
        email: impl Into<String>,
        name: Option<String>,
        groups: Vec<String>,
        issuer: impl Into<String>,
    ) -> Self {
        let email = email.into();
        let trusted_email = crate::key_server::email_trust::normalize_email(&email);
        Self {
            subject: subject.into(),
            email,
            name,
            groups,
            issuer: issuer.into(),
            trusted_email,
        }
    }

    /// This identity with another subject.
    #[must_use]
    pub(crate) fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// This identity with another email, trusted as [`Self::for_test`] does.
    #[must_use]
    pub(crate) fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = email.into();
        self.trusted_email = crate::key_server::email_trust::normalize_email(&self.email);
        self
    }

    /// This identity with no trusted email, as every source other than the
    /// OIDC verifier yields it.
    #[must_use]
    pub(crate) fn untrusted(mut self) -> Self {
        self.trusted_email = None;
        self
    }

    /// This identity with another issuer.
    #[must_use]
    pub(crate) fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = issuer.into();
        self
    }

    /// This identity with another display name.
    #[must_use]
    pub(crate) fn with_name(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }

    /// This identity with other groups.
    #[must_use]
    pub(crate) fn with_groups(mut self, groups: Vec<String>) -> Self {
        self.groups = groups;
        self
    }
}

/// Where an identity's fields were checked, as a token only that checker can
/// build: each source variant needs its source's token, and each token has a
/// private field, so naming a variant opens no way in. A new source is a new
/// variant here. `Test` holds no token and exists only in test builds.
pub(crate) enum Provenance {
    /// An OIDC id token whose signature and claims the key server checked.
    OidcToken(super::OidcTokenChecked),
    /// An `OpenWebUI` assertion the adapter decoded and judged.
    OpenWebUiAssertion(crate::gateway::AssertionChecked),
    /// A browser session the session endpoint answered for.
    BrowserSession(crate::gateway::SessionConfirmed),
    /// Fields this gateway stored itself and read back.
    OwnStore(crate::events::ReadFromOwnStore),
    /// The crate's own tests, which cannot build another module's token.
    #[cfg(test)]
    Test,
}

#[cfg(test)]
impl Provenance {
    /// The provenance test rows pass to [`VerifiedIdentity::checked`].
    pub(crate) const fn for_test() -> Self {
        Self::Test
    }
}

impl Provenance {
    /// Whether the fields came back from this gateway's own store. Takes the
    /// proof by value: [`VerifiedIdentity::checked`] spends it here.
    fn reads_own_store(self) -> bool {
        matches!(self, Self::OwnStore(_))
    }
}

/// The one formula behind both actor-id functions, so they cannot drift.
fn actor_id(issuer: &str, subject: &str) -> String {
    format!("oidc:{}:{issuer}:{}:{subject}", issuer.len(), subject.len())
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "verified_tests.rs"]
mod tests;
