// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! After an accept: turn off every served definition the lock in force would
//! not admit, so nothing it refuses answers once the accept has answered,
//! whatever happens to the reload.

use super::super::lock::Lock;
use super::CapabilityBackend;

impl CapabilityBackend {
    /// Judge every served definition that came from a file by its own file's
    /// key and bytes under the lock in force, as a load would admit it, and
    /// remove those it would not. Returns the files turned off.
    ///
    /// Under the refresh guard, then the catalogue lock: the documented order.
    /// A definition registered with no file is left alone.
    pub(crate) async fn sweep_refused(&self) -> Vec<String> {
        let _refresh = self.hold_lock_refresh().await;
        // No lock in force admits everything, so nothing is refused.
        let Some(lock) = self.lock_in_force() else {
            return Vec::new();
        };
        let roots = self.directories.read().clone();
        let mut caps = self.capabilities.write();
        let slots = std::mem::take(&mut caps.entries)
            .into_iter()
            .zip(std::mem::take(&mut caps.sources));
        let (kept, gone): (Vec<_>, Vec<_>) = slots.partition(|(definition, source)| {
            source
                .as_ref()
                .is_none_or(|source| admits(&lock, &roots, &definition.name, source))
        });
        let refused: std::collections::HashSet<String> =
            gone.iter().map(|(cap, _)| cap.name.clone()).collect();
        let (kept, more): (Vec<_>, Vec<_>) =
            kept.into_iter().partition(|(cap, _)| !refused.contains(&cap.name));
        let gone: Vec<_> = gone.into_iter().chain(more).collect();
        caps.install(kept);
        if gone.is_empty() {
            return Vec::new();
        }
        let names: Vec<String> = gone.iter().map(|(cap, _)| cap.name.clone()).collect();
        for name in &names {
            if !caps.contains(name) {
                caps.unloaded.insert(name.clone());
            }
        }
        // Published with the catalogue lock still held, as an unload is: no
        // reader sees the removal under the old epoch.
        self.executor.bump_policy_epoch();
        for name in &names {
            self.executor.bump_mcp_generation(name);
        }
        self.bump_catalogue_generation(&caps);
        drop(caps);
        self.catalogue_changed();
        let running = |loaded: &str| !names.iter().any(|name| name == loaded);
        self.executor.stop_unloaded_mcp(&running);
        let paths = gone.into_iter().filter_map(|(_, source)| source);
        paths.map(|source| source.path).collect()
    }

    /// Drop the held finding an accept just answered: the one for this key
    /// with these bytes. A newer finding for the same file stays.
    pub(crate) fn retire_finding(&self, root: &str, relative: &str, digest: &str) {
        let answered = |found: &super::super::verify::Finding| {
            found.root == root && found.relative == relative && found.digest == digest
        };
        self.findings.lock().retain(|found| !answered(found));
    }
}

/// Whether `lock` admits the definition `name`, served from `source`, by the
/// same decision a load makes. A file under no configured root is not.
///
/// Not repeated here: the reload's second gate, which refuses a route to a
/// listed file through another root. A definition the written lock refuses
/// only that way stays served until the next reload, and the owner sees it
/// listed as served meanwhile; that reload's commit check refuses it then.
fn admits(lock: &Lock, roots: &[String], name: &str, source: &super::ServedSource) -> bool {
    let Some(key) = super::super::reader::split_root(roots, &source.path) else {
        return false;
    };
    let (_, said) = super::super::verify::lock_admits(lock, key, &source.sha256, name);
    said.is_ok()
}
