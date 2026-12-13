// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Shared fixtures for the verifier rows: a config directory, capability
//! roots, a lock written beside the config, and a backend wired to them.

use std::path::PathBuf;
use std::sync::Arc;

use tempfile::TempDir;

use super::verify::Finding;
use super::{CapabilityBackend, CapabilityDefinition, CapabilityExecutor};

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
        let entries: Vec<(String, &str, &[u8], &str)> = entries
            .iter()
            .map(|(i, rel, text, name)| (self.root(*i), *rel, text.as_bytes(), *name))
            .collect();
        self.lock_as(&entries);
    }

    /// The lock for entries given by root string as configured and approved
    /// bytes, each root written once with all its paths.
    pub(super) fn lock_as(&self, entries: &[(String, &str, &[u8], &str)]) {
        let mut by_root: Vec<(String, String)> = Vec::new();
        for (root, rel, approved, name) in entries {
            let line = format!(
                "    \"{rel}\": {{sha256: \"{}\", name: {name}}}\n",
                crate::hashing::sha256_hex(approved)
            );
            match by_root.iter_mut().find(|(seen, _)| seen == root) {
                Some((_, lines)) => lines.push_str(&line),
                None => by_root.push((root.clone(), line)),
            }
        }
        let mut text = String::from("version: 1\nroots:\n");
        for (root, lines) in by_root {
            text.push_str(&format!("  \"{root}\":\n{lines}"));
        }
        std::fs::write(self.cfg.path().join("capabilities.lock"), text).unwrap();
    }

    /// Write raw bytes, not necessarily text.
    pub(super) fn write_bytes(&self, i: usize, rel: &str, bytes: &[u8]) {
        let path = self.roots[i].path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    /// Root `i` with a trailing separator, as an operator may write it.
    pub(super) fn root_slash(&self, i: usize) -> String {
        format!("{}/", self.root(i))
    }

    /// A backend over every root, with the config path, not yet loaded.
    pub(super) fn backend(&self) -> CapabilityBackend {
        self.backend_with(Arc::new(CapabilityExecutor::new()))
    }

    /// [`Self::backend`] with the given executor.
    pub(super) fn backend_with(&self, executor: Arc<CapabilityExecutor>) -> CapabilityBackend {
        let backend =
            CapabilityBackend::new("caps", executor).with_config_path(self.config.clone());
        let roots: Vec<String> = (0..self.roots.len()).map(|i| self.root(i)).collect();
        backend.register_directories(&roots);
        backend
    }
}

/// An executor whose process policy allows `python3`, so the production
/// process gate can be asked about a `cli` capability.
pub(super) fn gate_executor() -> Arc<CapabilityExecutor> {
    let mut executor = CapabilityExecutor::new();
    executor.process_policy.commands = vec![crate::config::ProcessCommand {
        command: "python3".to_owned(),
        args_prefix: Vec::new(),
    }];
    Arc::new(executor)
}

/// A capability that runs a local process, so the process gate applies.
pub(super) fn cli_yaml(name: &str) -> String {
    format!(
        "name: {name}\ndescription: runs a process\nproviders:\n  primary:\n    service: cli\n    config:\n      command: python3\n      args: ['-c', 'pass']\n"
    )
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

pub(super) fn finding(backend: &CapabilityBackend, rel: &str) -> Option<Finding> {
    backend
        .lock_findings()
        .into_iter()
        .find(|finding| finding.relative == rel)
}
