// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Moves a company from another MCP gateway to mcp-gateway.
//!
//! [`read::read`] turns the old gateway's own files into one model
//! ([`model::OldGateway`]); [`plan::plan`] works out the change to
//! `gateway.yaml` and proves over every tool name, tools added tomorrow
//! included, that nobody can call more than before; [`yaml_edit::edit`] lays
//! the change over the file without touching its other lines.
//!
//! The crate reads texts it is handed and returns texts. It opens no file,
//! starts nothing and connects nowhere, so the old gateway cannot be changed
//! from here.

pub mod compile;
pub mod dest;
pub mod expr;
pub mod model;
pub mod names;
pub mod obj;
pub mod plan;
pub mod read;
pub mod report;
pub mod values;
pub mod yaml_edit;

/// Reads YAML text into a tree. The error must not quote the text.
pub type ParseYaml<'a> = &'a dyn Fn(&str) -> Result<serde_json::Value, String>;
