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

mod access;
mod auth;

mod body;

mod convert;

mod document;

mod generated;

mod inputs;

mod model;
mod names;

mod refs;

mod report;

mod sanitize;

mod schemas;

mod servers;

mod sign_in;

mod swagger;

#[cfg(feature = "webui")]
pub(crate) use access::holds_name;
pub(crate) use access::{
    Access, Entry, Folder, Import, Listed, NoSwitch, held_by, is_safe_method, refusal, several,
};
pub(crate) use auth::{is_absolute, is_own_name};
pub use convert::OpenApiConverter;
#[cfg(any(feature = "discovery", feature = "webui"))]
pub(crate) use convert::SPEC_LIMIT;

#[cfg(feature = "webui")]
pub(crate) use generated::is_name_taken;
pub(crate) use generated::name_taken;
pub use generated::{AuthTemplate, CacheTemplate, GeneratedCapability};

#[cfg(any(feature = "discovery", feature = "webui"))]
pub(crate) use report::Converted;
#[cfg(feature = "webui")]
pub(crate) use report::Servers;
#[cfg(feature = "discovery")]
pub(crate) use report::left_out;
pub(crate) use report::{NotImported, ServerAndKey, counted, some_names};

#[cfg(test)]
pub(crate) use sanitize::sanitize_description;
#[cfg(any(feature = "discovery", feature = "webui"))]
pub(crate) use servers::Source;

#[cfg(tp5)]
#[cfg(test)]
mod access_tests;
#[cfg(tp5)]
#[cfg(test)]
mod address_tests;
#[cfg(tp5)]
#[cfg(test)]
mod amazon_tests;

#[cfg(tp5)]
#[cfg(test)]
mod document_tests;
#[cfg(tp5)]
#[cfg(test)]
mod input_tests;
#[cfg(tp5)]
#[cfg(test)]
mod key_name_tests;
#[cfg(tp5)]
#[cfg(test)]
mod limits_tests;
#[cfg(tp5)]
#[cfg(all(test, target_os = "linux"))]
mod memory_tests;
#[cfg(tp5)]
#[cfg(test)]
mod name_tests;
#[cfg(tp5)]
#[cfg(test)]
mod reference_tests;
#[cfg(tp5)]
#[cfg(test)]
mod report_tests;
#[cfg(tp5)]
#[cfg(test)]
mod server_tests;
#[cfg(tp5)]
#[cfg(test)]
mod tests;
