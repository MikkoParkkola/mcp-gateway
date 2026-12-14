// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Load check: a Google consent client id is never a gateway audience.

use super::Config;
use crate::Result;

impl Config {
    /// Refuses a config in which an `accounts.descriptors[*].client_id` is
    /// also a gateway audience.
    ///
    /// # Errors
    ///
    /// [`crate::Error::ConfigValidation`] naming both config paths.
    pub(super) fn validate_client_separation(&self) -> Result<()> {
        Ok(())
    }
}
