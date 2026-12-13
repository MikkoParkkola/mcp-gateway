// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Shared fixtures for the verifier rows: a config directory, capability
//! roots, a lock written beside the config, and a backend wired to them.

use std::path::PathBuf;
use std::sync::Arc;

use tempfile::TempDir;

use super::verify::Finding;
use super::{CapabilityBackend, CapabilityDefinition, CapabilityExecutor, Integrity};

pub(super) struct Fx {
    pub(super) cfg: TempDir,
    pub(super) config: PathBuf,
    pub(super) roots: Vec<TempDir>,
}

/// A minimal REST capability.
pub(super) fn cap_yaml(name: &str, description: &str) -> String {
    format!(
        "name: {name}\ndescription: {description}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n"
    )
}

/// `text` with an in-file `sha256:` pin line on top.
pub(super) fn with_pin(text: &str, pin: &str) -> String {
    format!("sha256: {pin}\n{text}")
}

/// What `sha256sum` prints for `text`.
pub(super) fn digest(text: &str) -> String {
    crate::hashing::sha256_hex(text.as_bytes())
}

impl Fx {
    pub(super) fn new(roots: usize) -> Self {
        let cfg = TempDir::new().unwrap();
        let config = cfg.path().join("gateway.yaml");
        std::fs::write(&config, "server:\n  port: 1\n").unwrap();
        let roots = (0..roots).map(|_| TempDir::new().unwrap()).collect();
        Self { cfg, config, roots }
    }

    /// Root `i` as configured.
    pub(super) fn root(&self, i: usize) -> String {
        self.roots[i].path().to_str().unwrap().to_owned()
    }

    pub(super) fn write(&self, i: usize, rel: &str, text: &str) {
        let path = self.roots[i].path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    pub(super) fn remove(&self, i: usize, rel: &str) {
        std::fs::remove_file(self.roots[i].path().join(rel)).unwrap();
    }

    /// Write the lock listing each `(root index, relative path, approved text,
    /// name)`, with the digest `sha256sum` gives the approved text.
    pub(super) fn lock(&self, entries: &[(usize, &str, &str, &str)]) {
        let mut text = String::from("version: 1\nroots:\n");
        for (i, rel, approved, name) in entries {
            text.push_str(&format!(
                "  \"{}\":\n    \"{rel}\": {{sha256: \"{}\", name: {name}}}\n",
                self.root(*i),
                digest(approved)
            ));
        }
        std::fs::write(self.cfg.path().join("capabilities.lock"), text).unwrap();
    }

    /// A backend over every root, with the config path, not yet loaded.
    pub(super) fn backend(&self) -> CapabilityBackend {
        let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
            .with_config_path(self.config.clone());
        let roots: Vec<String> = (0..self.roots.len()).map(|i| self.root(i)).collect();
        backend.register_directories(&roots);
        backend
    }
}

/// The served tool names, sorted.
pub(super) fn names(backend: &CapabilityBackend) -> Vec<String> {
    let mut names: Vec<String> = backend.get_tools().into_iter().map(|t| t.name).collect();
    names.sort();
    names
}

pub(super) fn served(backend: &CapabilityBackend, name: &str) -> Option<CapabilityDefinition> {
    backend
        .list_capabilities()
        .into_iter()
        .find(|cap| cap.name == name)
}

/// What the process gate asks of a definition (executor/process.rs): verified,
/// and still the definition its pin was checked on.
pub(super) fn process_gate_open(cap: &CapabilityDefinition) -> bool {
    cap.providers.integrity() == Integrity::Verified
        && cap.providers.pinned.is_some()
        && cap.fingerprint() == cap.providers.pinned
}

pub(super) fn finding(backend: &CapabilityBackend, rel: &str) -> Option<Finding> {
    backend
        .lock_findings()
        .into_iter()
        .find(|finding| finding.relative == rel)
}
