// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a config write would move to the secret store, worked out before any store is opened: the field names (never
//! a value) and, for an adoption, each offered server's outcome.
//!
//! RED-STAGE STUB: it holds the field list and the outcomes only, and its `Debug` is derived (row D16's red). The
//! green adds the in-memory literals `apply` stores, and a `Debug` that prints field names only.

use crate::cli_support::Outcome;

/// The literal values a write would move to the secret store, by field.
#[derive(Debug, Default)]
pub struct SecretPlan {
    fields: Vec<String>,
    outcomes: Vec<Outcome>,
}

impl SecretPlan {
    /// A plan that stores nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Each field bound for the store, as `backends.<name>.env.KEY` or a header, never a value.
    #[must_use]
    pub fn fields(&self) -> &[String] {
        &self.fields
    }

    /// Each offered server's outcome, in input order; empty unless the plan came from an adoption.
    #[must_use]
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }
}
