// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The demo's start: its pack, its state folder and its configuration, joined
//! to the ordinary stdio session.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use super::check::Demo;
use super::manifest::{Entry, Manifest};
use crate::capability::{CapabilityBackend, CapabilityDefinition, CapabilityExecutor};
use crate::commands::{CliExit, fail};
use crate::config::{
    AuthConfig, CapabilityConfig, CodeModeConfig, Config, EventsConfig, LiveEnv, PlaybooksConfig,
    ProcessExecution, SecurityConfig, TasksConfig, WebhookConfig,
};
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
        let missing = |tool: &&String| !pack.files.contains_key(*tool);
        if let Some(tool) = manifest.entries.keys().filter(missing).min() {
            return Err(Error::Config(format!("{tool}: it has no file")));
        }
        let files: Vec<(String, String)> = pack.files.into_iter().collect();
        let (list, tools) = Demo::open(manifest, &files)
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

/// The demo's whole configuration; nothing of it comes from outside. Every
/// section is named, so that a new one does not compile until it is decided.
#[allow(
    clippy::default_trait_access,
    reason = "the section's name says which default it is"
)]
pub(crate) fn preset(state: &Path) -> Config {
    let mut security = SecurityConfig::default();
    security.transparency_log.enabled = Some(false);
    Config {
        env_files: Vec::new(),
        environment: None,
        server: Default::default(),
        auth: AuthConfig {
            enabled: false,
            ..Default::default()
        },
        meta_mcp: Default::default(),
        streaming: Default::default(),
        failsafe: Default::default(),
        error_budget: Default::default(),
        backends: HashMap::new(),
        capabilities: CapabilityConfig {
            enabled: true,
            name: BACKEND.to_owned(),
            directories: Vec::new(),
            process_execution: ProcessExecution::Disabled,
            ..Default::default()
        },
        cache: Default::default(),
        idempotency: Default::default(),
        playbooks: PlaybooksConfig {
            enabled: Some(false),
            directories: Vec::new(),
        },
        security,
        secrets: Default::default(),
        webhooks: WebhookConfig {
            enabled: false,
            ..Default::default()
        },
        routing_profiles: HashMap::new(),
        default_routing_profile: "default".to_owned(),
        code_mode: CodeModeConfig { enabled: true },
        mtls: Default::default(),
        key_server: Default::default(),
        agent_auth: Default::default(),
        runtime: Default::default(),
        control_plane: Default::default(),
        #[cfg(feature = "cost-governance")]
        cost_governance: crate::cost_accounting::config::CostGovernanceConfig {
            enabled: Some(false),
            ..Default::default()
        },
        tasks: TasksConfig {
            store_dir: state.join("tasks").to_string_lossy().into_owned(),
            ..Default::default()
        },
        events: EventsConfig {
            enabled: Some(false),
            ..Default::default()
        },
        accounts: None,
    }
}

/// This run's state folder. It goes away with this value, however the run ends.
struct StateFolder(PathBuf);

impl StateFolder {
    /// A new folder under a name nobody can guess, for its owner only on Unix.
    /// On Windows it lies in the user's own temp folder.
    fn create() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("mcp-gateway-demo-{}", crate::ids::new_v4()));
        match crate::events::create_private_dir(&dir) {
            Ok(()) => Ok(Self(dir)),
            Err(error) => Err(Error::Config(format!(
                "the state folder {} cannot be made: {error}",
                dir.display()
            ))),
        }
    }
}

impl Drop for StateFolder {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            let dir = self.0.display();
            tracing::warn!(%error, %dir, "the demo's state folder could not be removed");
        }
    }
}

/// `mcp-gateway demo`.
pub(crate) async fn command() -> ExitCode {
    ended(serve(PACK).await)
}

/// What stopped the demo, by where it came from: that decides the advice.
#[derive(Debug)]
pub(crate) enum Stopped {
    /// The tools this program carries were refused.
    Pack(Error),
    /// The state folder could not be made.
    Folder(Error),
    Other(Error),
}

impl From<Error> for Stopped {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

impl Stopped {
    /// The error, and what its reader can do about it.
    pub(super) fn told(&self) -> (&Error, &'static str) {
        match self {
            Self::Pack(error) => (
                error,
                concat!(
                    "The fault is in this version of mcp-gateway, not on your computer. ",
                    "Update mcp-gateway; if it stays, report it at ",
                    env!("CARGO_PKG_REPOSITORY"),
                    "/issues."
                ),
            ),
            Self::Folder(error) => (
                error,
                "Check that the temporary folder can be written, then start the demo again.",
            ),
            Self::Other(error) => (
                error,
                concat!(
                    "Start the demo again; if it stays, report it at ",
                    env!("CARGO_PKG_REPOSITORY"),
                    "/issues."
                ),
            ),
        }
    }
}

/// Say how the session ended.
pub(crate) fn ended(session: std::result::Result<(), Stopped>) -> ExitCode {
    let Err(stopped) = session else {
        return ExitCode::SUCCESS;
    };
    let (error, advice) = stopped.told();
    fail(
        CliExit::LocalFailure,
        &format!("The demo stopped: {error}"),
        advice,
    )
}

/// Serve `pack` on stdin and stdout.
pub(crate) async fn serve(pack: &str) -> std::result::Result<(), Stopped> {
    // Caught before there is a folder to leave behind, and kept for the session.
    let mut stop = Gateway::stop_signal();
    let state = StateFolder::create().map_err(Stopped::Folder)?;
    crate::config_persistence::keep_state_in(state.0.clone())?;
    let gateway = tokio::select! {
        biased;
        () = &mut stop => return Ok(()),
        // Boxed: with the start inside, this future would be over 16 KB.
        ready = Box::pin(prepared(pack, &state.0)) => ready?,
    };
    Ok(Box::pin(gateway.stopped_by(stop).run_stdio()).await?)
}

/// The gateway for `pack`, ready to run.
async fn prepared(pack: &str, state: &Path) -> std::result::Result<Gateway, Stopped> {
    #[cfg(test)]
    seams::before_the_pack().await;
    let loaded = Pack::read(pack)
        .and_then(Loaded::open)
        .map_err(Stopped::Pack)?;
    let env = Arc::new(LiveEnv::default());
    let gateway = Gateway::new_evaluated(preset(state), env, None).await?;
    Ok(gateway.with_demo(loaded))
}

/// What a child process of the rows sets before it calls [`serve`].
#[cfg(test)]
#[path = "run_seams_tests.rs"]
pub(crate) mod seams;
