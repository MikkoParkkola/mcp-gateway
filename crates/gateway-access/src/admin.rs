// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which credentials make an admin.

#[cfg(verus_only)]
use vstd::prelude::*;

/// What a request presented, once it was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Credential {
    /// Nothing: authentication is off.
    AuthOff,
    /// Nothing: the path is open to everyone.
    PublicPath,
    /// Nothing: the person who started this process speaks to it directly, on
    /// its standard input or its command line.
    LocalOperator,
    /// The operator's own bearer token.
    OperatorBearer,
    /// A live dashboard session, opened with an admin credential.
    Dashboard,
    /// An API key.
    ApiKey {
        /// The operator marked this key as an admin key.
        marked_admin: bool,
    },
    /// A verified sign-in identity.
    Identity {
        /// The role mapping in force gives this identity the admin role.
        mapped_admin: bool,
    },
}

#[cfg(verus_only)]
verus! {

/// The credentials that carry admin rights, one by one.
pub open spec fn is_admin_credential(credential: Credential) -> bool {
    ||| credential == Credential::LocalOperator
    ||| credential == Credential::OperatorBearer
    ||| credential == Credential::Dashboard
    ||| credential == (Credential::ApiKey { marked_admin: true })
    ||| credential == (Credential::Identity { mapped_admin: true })
}

}

/// Whether this credential makes its holder an admin.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == is_admin_credential(credential),
))]
pub fn makes_admin(credential: Credential) -> bool {
    match credential {
        Credential::AuthOff | Credential::PublicPath => false,
        Credential::LocalOperator | Credential::OperatorBearer | Credential::Dashboard => true,
        Credential::ApiKey { marked_admin } => marked_admin,
        Credential::Identity { mapped_admin } => mapped_admin,
    }
}
