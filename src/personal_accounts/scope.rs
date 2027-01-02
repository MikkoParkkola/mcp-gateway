// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one Google scope rule, shared by consent and refresh.
//!
//! A Google grant must hold exactly the scopes its CURRENT descriptor
//! configures. Identity scopes are ignored on both sides: Google adds and
//! drops `openid`, `email` and `profile`, and answers either spelling of the
//! last two. Any other scope must start with the literal prefix `https://`,
//! the form every Google API scope takes; nothing else about it is parsed or
//! validated as a URL. A scope without that prefix is refused and logged
//! rather than guessed at.
//!
//! Only descriptors whose provider is `google` follow this rule. Other
//! providers keep their own consent and refresh rules: an exact comparison
//! there would disconnect working users of a provider that adds a scope such
//! as `offline_access` on its own.

use std::collections::BTreeSet;

use super::config::AccountDescriptor;

/// Identity scopes, in every spelling Google answers with.
const IDENTITY: [&str; 5] = [
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
];

/// How a granted scope set compares with the configured one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScopeComparison {
    Equal,
    /// A configured scope was not granted.
    Short,
    /// Everything configured was granted, plus more.
    Extra,
    /// A scope on either side cannot be mapped to a Google API scope.
    Unmapped,
}

/// Whether the descriptor follows the Google scope rule: how scopes are named,
/// and nothing else. Whose grant it is, and so who consented, is
/// [`is_google_grant`](super::config::is_google_grant)'s question.
pub(crate) fn is_google(descriptor: &AccountDescriptor) -> bool {
    descriptor.provider == "google"
}

/// The scopes that carry API access, identity scopes dropped. `None` when a
/// scope is neither an identity scope nor starts with `https://` (a literal
/// prefix check, not URL validation).
fn normalised(scopes: &[String]) -> Option<BTreeSet<&str>> {
    let mut kept = BTreeSet::new();
    for scope in scopes {
        let scope = scope.as_str();
        if IDENTITY.contains(&scope) {
            continue;
        }
        if !scope.starts_with("https://") {
            // A scope name is configuration, never a credential.
            tracing::warn!(scope, "refused a Google scope that maps to no API scope");
            return None;
        }
        kept.insert(scope);
    }
    Some(kept)
}

/// Compare a granted set with the configured one under the Google rule.
pub(crate) fn compare_google(granted: &[String], configured: &[String]) -> ScopeComparison {
    let (Some(granted), Some(configured)) = (normalised(granted), normalised(configured)) else {
        return ScopeComparison::Unmapped;
    };
    if !configured.is_subset(&granted) {
        ScopeComparison::Short
    } else if granted.len() > configured.len() {
        ScopeComparison::Extra
    } else {
        ScopeComparison::Equal
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "scope_tests.rs"]
mod scope_tests;
