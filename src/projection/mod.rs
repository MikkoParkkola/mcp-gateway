// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Projection layer for the gateway proxy surface (MIK-3530).
//!
//! The gateway exposes the union of many heterogeneous backend tool surfaces.
//! The projection layer absorbs that churn by:
//!
//! 1. Mapping backend responses onto a small **canonical schema** (actor,
//!    subject, `env_time`, url, body) through a [`ProjectionSpec`] of per-field
//!    source paths, always preserving the original payload under `_raw`.
//! 2. Tagging tools with a [`Role`] (selector / extractor / enricher / action)
//!    so discovery can be filtered by intent.

pub mod engine;
pub mod mode;
pub mod role;
pub mod schema;

pub use engine::project;
pub use mode::{
    AbRecord, ProjectionMode, ab_classification, projection_decision, projection_key_suffix,
};
pub use role::Role;
pub use schema::ProjectionSpec;
