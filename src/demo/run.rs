// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The demo's start: its pack, its state folder and its configuration, joined
//! to the ordinary stdio session.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::check::Demo;
use super::manifest::{Entry, Manifest};
use crate::capability::{CapabilityBackend, CapabilityDefinition, CapabilityExecutor};
use crate::config::{Config, LiveEnv};
use crate::gateway::Gateway;
use crate::{Error, Result};

/// The name the demo's tools are served under.
pub(crate) const BACKEND: &str = "demo";

/// The tools the program carries.
pub(crate) const PACK: &str = include_str!("pack.json");

/// A pack as written: the reviewed entries, and each tool's file.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pack {
    entries: BTreeMap<String, Entry>,
    files: BTreeMap<String, String>,
}

impl Pack {
    pub(crate) fn read(text: &str) -> Result<Self> {
        let pack: Self = serde_json::from_str(text)
            .map_err(|error| Error::Config(format!("the demo's pack cannot be read: {error}")))?;
        Ok(pack)
    }
}

/// A pack that is ready to serve.
pub(crate) struct Loaded {
    pub(crate) list: Arc<Demo>,
    pub(crate) tools: Vec<CapabilityDefinition>,
    /// Stands in for the start's executor, for rows with a local server.
    #[cfg(test)]
    pub(crate) executor: parking_lot::Mutex<Option<CapabilityExecutor>>,
}

impl Loaded {
    pub(crate) fn open(pack: Pack) -> Result<Self> {
        let manifest = Manifest {
            entries: pack.entries.into_iter().collect(),
        };
        let mut good = Vec::new();
        for file in pack.files {
            match Demo::open(manifest.clone(), std::slice::from_ref(&file)) {
                Ok(_) => good.push(file),
                Err(refusal) => {
                    tracing::warn!(tool = %refusal.tool, why = %refusal.why, "a demo tool was skipped");
                }
            }
        }
        let (list, tools) = Demo::open(manifest, &good)
            .map_err(|refusal| Error::Config(format!("{}: {}", refusal.tool, refusal.why)))?;
        Ok(Self {
            list: Arc::new(list),
            tools,
            #[cfg(test)]
            executor: parking_lot::Mutex::new(seams::EXECUTOR.lock().take()),
        })
    }

    /// Hold every call `executor` makes to the reviewed list.
    pub(crate) fn hold(&self, executor: &mut CapabilityExecutor) {
        #[cfg(test)]
        if let Some(stand_in) = self.executor.lock().take() {
            *executor = stand_in;
        }
        executor.demo = Some(Arc::clone(&self.list));
    }

    /// Add the tools to `backend`.
    pub(crate) fn install(&self, backend: &CapabilityBackend) -> Result<()> {
        self.tools
            .iter()
            .try_for_each(|tool| backend.register_capability(tool.clone()))
    }
}

/// The demo's whole configuration; nothing of it comes from outside.
pub(crate) fn preset(state: &Path) -> Config {
    let mut config = Config::default();
    config.code_mode.enabled = true;
    BACKEND.clone_into(&mut config.capabilities.name);
    config.capabilities.directories.clear();
    config.tasks.store_dir = state.join("tasks").to_string_lossy().into_owned();
    config
}

/// A new folder for this run's state.
fn state_folder() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mcp-gateway-demo-{}", crate::ids::new_v4()));
    if let Err(error) = std::fs::create_dir_all(&dir) {
        tracing::warn!(%error, "Failed to create data directory");
    }
    dir
}

/// `mcp-gateway demo`.
pub(crate) async fn command() -> Result<()> {
    serve(PACK).await
}

/// Serve `pack` on stdin and stdout.
pub(crate) async fn serve(pack: &str) -> Result<()> {
    let state = state_folder();
    crate::config_persistence::keep_state_in(state.clone())?;
    #[cfg(test)]
    seams::before_the_pack().await;
    let loaded = Loaded::open(Pack::read(pack)?)?;
    let gateway = Gateway::new_evaluated(preset(&state), Arc::new(LiveEnv::default()), None)
        .await?
        .with_demo(loaded);
    Box::pin(gateway.run_stdio()).await
}

/// What a child process of the rows sets before it calls [`serve`].
#[cfg(test)]
#[path = "run_seams_tests.rs"]
pub(crate) mod seams;
