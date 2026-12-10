// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The response-shaping transform seam used by the meta-tool dispatch.
//!
//! [`Transform`] is the one trait; [`transforms::ResponseTransform`] is its
//! implementation, wrapping a backend's configured response pipeline.

pub(crate) mod transforms;

use async_trait::async_trait;
use serde_json::Value;

use crate::Result;

// ============================================================================
// Transform trait
// ============================================================================

/// A transform shapes a tool's answer.
#[async_trait]
pub trait Transform: Send + Sync + 'static {
    /// Transform the invocation result.
    ///
    /// # Errors
    ///
    /// Returns an error if result transformation fails.
    async fn transform_result(&self, tool: &str, result: Value) -> Result<Value>;
}
