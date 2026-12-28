// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `OpenAPI` to Capability converter
//!
//! Generates capability YAML definitions from `OpenAPI` specifications.
//! Supports `OpenAPI` 3.0 and 3.1.
//!
//! # Usage
//!
//! ```ignore
//! let converter = OpenApiConverter::new();
//! let capabilities = converter.convert_file("api.yaml")?;
//! for cap in capabilities {
//!     cap.write_to_file("capabilities/")?;
//! }
//! ```

mod auth;

mod convert;

mod generated;

mod model;

mod refs;

mod sanitize;

mod schemas;

pub use convert::OpenApiConverter;
#[cfg(any(feature = "discovery", feature = "webui"))]
pub(crate) use convert::SPEC_LIMIT;

#[cfg(feature = "webui")]
pub(crate) use generated::is_name_taken;
pub(crate) use generated::name_taken;
pub use generated::{AuthTemplate, CacheTemplate, GeneratedCapability};

#[cfg(test)]
pub(crate) use sanitize::sanitize_description;

#[cfg(tp5)]
#[cfg(test)]
mod key_name_tests;
#[cfg(tp5)]
#[cfg(test)]
mod limits_tests;
#[cfg(tp5)]
#[cfg(test)]
mod tests;
