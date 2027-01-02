// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Generated capability output types.
//!
//! Single responsibility: the public `GeneratedCapability` and its auth/cache
//! templates emitted by the converter.

use std::fs;
use std::io::{self, Write as _};
use std::path::Path;

use serde::Serialize;
use tracing::info;

use crate::capability::CapabilityDefinition;
use crate::{Error, Result};

/// Template for auth configuration
#[derive(Debug, Clone)]
pub struct AuthTemplate {
    /// Auth type (oauth, `api_key`, bearer)
    pub auth_type: String,
    /// Credential key reference
    pub key: String,
    /// Description
    pub description: String,
}

/// Template for cache configuration
#[derive(Debug, Clone)]
pub struct CacheTemplate {
    /// Cache strategy
    pub strategy: String,
    /// TTL in seconds
    pub ttl: u64,
}

/// Generated capability definition (ready to write as YAML)
#[derive(Debug, Clone, Serialize)]
pub struct GeneratedCapability {
    /// Capability name
    pub name: String,
    /// YAML content
    pub yaml: String,
}

/// What an import says for a tool whose capability file is already there:
/// the file is kept as it was, and the sentence names the way forward.
pub(crate) fn name_taken(name: &str) -> String {
    format!(
        "a capability named {name} already exists and was left unchanged; \
         remove that capability or rename the operation, then import again"
    )
}

/// Whether `error` is [`GeneratedCapability::write_to_file`]'s refusal of a
/// name whose capability file is already there. Callers that answer that
/// case on its own ask this, never the message text.
#[cfg(feature = "webui")]
pub(crate) fn is_name_taken(error: &Error) -> bool {
    matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::AlreadyExists)
}

impl GeneratedCapability {
    /// The tool as the gateway would load it, or why it would not. The
    /// loader's own words can repeat the document's text, so only its code is
    /// told.
    pub(super) fn loaded(&self) -> std::result::Result<CapabilityDefinition, &'static str> {
        const REFUSED: &str = "the gateway would not load its file";
        let path = format!("{}.yaml", self.name);
        let tool = crate::capability::parse_capability(&self.yaml).map_err(|_| REFUSED)?;
        let issues = crate::capability::unloadable_issues(&tool, Path::new(&path));
        let issues = issues.map_err(|_| REFUSED)?;
        let Some(issue) = issues.first() else {
            return Ok(tool);
        };
        Err(match issue.code {
            "CAP-001" => "the gateway would not load its file (CAP-001)",
            "CAP-003" => "the gateway would not load its file (CAP-003)",
            "CAP-004" => "the gateway would not load its file (CAP-004)",
            "CAP-005" => "the gateway would not load its file (CAP-005)",
            "CAP-006" => "the gateway would not load its file (CAP-006)",
            "CAP-008" => "the gateway would not load its file (CAP-008)",
            "CAP-016" => "the gateway would not load its file (CAP-016)",
            _ => REFUSED,
        })
    }

    /// Write capability to a file in the specified directory, never over a
    /// file already there.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created or the file cannot
    /// be written, or if the tool's text carries a hidden instruction
    /// (CAP-016); then nothing is written. When `directory` already holds this
    /// name, as `<name>.yaml` or as `<name>.yml` (the loader reads both), or a
    /// tool of that name is there but off, the write is refused with an
    /// [`Error::Io`] of kind `AlreadyExists` (`is_name_taken` tells it apart)
    /// and the existing file is left byte-identical.
    pub fn write_to_file(&self, directory: &str) -> Result<()> {
        self.write_as(directory, &format!("{}.yaml", self.name), &self.yaml)
    }

    /// [`Self::write_to_file`] with the file's name and text as an import
    /// wants them.
    pub(super) fn write_as(&self, directory: &str, filename: &str, yaml: &str) -> Result<()> {
        crate::capability::check_import(yaml)?;
        let dir = Path::new(directory);
        if !dir.exists() {
            fs::create_dir_all(dir)
                .map_err(|e| Error::Config(format!("Failed to create directory: {e}")))?;
        }

        let path = dir.join(filename);
        let failed = |e: io::Error| Error::Config(format!("Failed to write capability file: {e}"));
        let taken = || {
            let e = io::Error::new(io::ErrorKind::AlreadyExists, name_taken(&self.name));
            Error::Io(e)
        };

        // The loader reads `.yml` too, and a tool that is off keeps its name,
        // so a file (or link) of these names holds the name as well. Best
        // effort: unlike the create below, one made by another process after
        // this look is not seen.
        if super::access::holds_name(dir, &self.name) {
            return Err(taken());
        }
        // Created only if absent, in one step: no check made before the write
        // can be passed by two writers at once.
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(taken()),
            Err(e) => return Err(failed(e)),
        };
        // Never removed on failure: by then the path may name another
        // writer's file. The message says a partial file may be left.
        file.write_all(yaml.as_bytes()).map_err(|e| {
            Error::Config(format!(
                "Failed to write capability file: {e}; a partial {} may be left, remove it before importing again",
                path.display()
            ))
        })?;

        info!(capability = %self.name, path = %path.display(), "Wrote capability file");
        Ok(())
    }
}
