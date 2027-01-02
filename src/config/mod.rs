// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Configuration management.
//!
//! The top-level [`Config`] struct is loaded via figment (YAML + env vars).
//! Feature-specific types live in the [`features`] sub-module and are
//! re-exported here so callers use `crate::config::KeyServerConfig`, etc.

pub(crate) mod account_bindings;
mod account_refs;
mod applied_inputs;
pub(crate) mod backend_add;
mod backend_config;
mod backend_debug;
mod backend_ownership;
mod backend_transport;
mod client_separation;
mod config_file;
pub(crate) mod configured_secrets;
mod env_overlay;
mod env_provider;
pub(crate) mod secret_rules;
use env_provider::{EnvFileConfig, Expansion, OverlayEnv, Tolerance};
mod features;
pub(crate) mod load_error;
pub(crate) use features::DEFAULT_TASK_TTL_MS;
pub(crate) mod display;
pub use display::secret_slot;
mod flagged_tools;
mod input_schema;
pub(crate) mod keychain;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod keychain_child;
#[cfg(target_os = "linux")]
mod keychain_linux;
#[cfg(target_os = "macos")]
mod keychain_macos;
#[cfg(windows)]
mod keychain_windows;
pub(crate) mod log_once;
mod meta_mcp_config;
mod pattern_grammar;
mod per_user_headers_posture;
pub(crate) mod presence;
mod record_key;
pub(crate) use record_key::publish_new_file;
mod remote_provenance_posture;
mod secret_file;
pub(crate) mod secret_ref;
pub(crate) mod secret_values;
mod server_config;
mod strict_keys;
pub(crate) use strict_keys::is_retired_key;
mod validation;
pub(crate) use validation::CLEARTEXT_REFUSAL;
// The web UI's key routes ask the shared name rule; without the UI nothing outside config does.
#[cfg(feature = "webui")]
pub(crate) use validation::name_refusal;
mod ws_backend;

use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    time::Duration,
};

use figment::Figment;
use serde::{Deserialize, Serialize};

use crate::config_reload::revision::RawInputs;
use crate::mtls::MtlsConfig;
use crate::routing_profile::RoutingProfileConfig;
use crate::security::{posture, verify_remote_server_provenance};
use crate::{Error, Result};
pub(crate) use backend_transport::transport_key_for;
use config_file::ConfigFile;
pub(crate) use config_file::{PENDING_SLOT_PREFIX, reserved_slot_reference};
#[cfg(feature = "webui")]
pub(crate) use pattern_grammar::check_backend_allowed_tools;
pub(crate) use pattern_grammar::{QualifiedTool, tool_deny_matches, tool_pattern_matches};

pub(crate) use env_overlay::StartupSlot;
pub use env_overlay::{EnvOverlay, Evaluated, HomeResolver, LiveEnv, ResolvedEnvFiles, SystemHome};
use env_overlay::{SecretFileDigests, SecretRefsRead, digest};
pub use input_schema::InputSchemaEnforcement;
pub(crate) use record_key::{read_record_key_text, resolve_record_key_text};
use secret_ref::SecretRef;
pub(crate) use secret_ref::{is_keychain_name, is_reference, is_template_syntax};

// New items (F18): the one mode-checked read for files outside `config`.
pub(crate) use secret_file::read_recovery_journal_v2;
pub(crate) use secret_file::{
    CheckedFile, UnreadConfig, canonical_or_parent, read_checked_bytes, read_checked_file,
    read_checked_text, read_config_text, read_recovery_text,
};
#[cfg(windows)]
pub(crate) use secret_file::{Protects, check_is_the_config};

// Re-export all feature config types so external code needs only `crate::config::Foo`.
pub(crate) use features::MIN_SECRET_LEN;
pub use features::{
    AgentAuthConfig, AgentDefinitionConfig, AgentIdentityConfig, ApiKeyBinding, ApiKeyConfig,
    ApiKeyKind, AuthConfig, CacheConfig, CapabilityConfig, CapabilityErrorBudgetSection, ChainEmit,
    ChainMode, CircuitBreakerConfig, CodeModeConfig, ContextIntegrityConfig,
    ContextIntegrityPresetConfig, DEFAULT_MAX_WORKERS, DashboardSessionConfig, ErrorBudgetSection,
    FailsafeConfig, FileRoots, HealthCheckConfig, IdempotencyConfig, IdempotencyReadOnlyTool,
    IdentityGrantsConfig, KeyServerConfig, KeyServerOidcConfig, KeyServerPolicyConfig,
    KeyServerProviderConfig, PlaybooksConfig, PolicyMatchConfig, PolicyScopesConfig,
    ProcessCommand, ProcessExecution, RateLimitConfig, RecordPrincipalKeyRef,
    RemoteServerSigningConfig, ResponseContractConfig, RetryConfig, RuntimeConfig,
    RuntimeProfileConfig, SecretStoreChoice, SecretsConfig, SecurityConfig, SignatureChainConfig,
    StreamingConfig, TasksConfig, ToolContractConfig, WebhookConfig, api_key_digest_spec,
};
pub use features::{
    EventsConfig, EventsRateLimit, EventsScheduleConfig, EventsSourcesConfig, EventsWatchConfig,
};
pub(crate) use features::{api_key_expired, api_key_expired_now, parse_api_key_digest, parse_cidr};

// Personal-account custody DTO only — not the rest of `personal_accounts`.
pub use crate::personal_accounts::config::{AccountsConfig, AccountsLimits};

/// A YAML null (an empty section) as the type's default.
fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ── Root config ───────────────────────────────────────────────────────────────

/// Top-level gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct Config {
    /// Environment files to load before processing config.
    /// Paths support ~ expansion. Loaded in order, later files override earlier.
    pub env_files: Vec<String>,
    /// This environment's name (`staging`, `prod`) for the UI; applies on reload (ADR-023).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Server configuration.
    pub server: ServerConfig,
    /// Authentication configuration.
    pub auth: AuthConfig,
    /// Meta-MCP configuration.
    pub meta_mcp: MetaMcpConfig,
    /// Streaming configuration (for real-time notifications).
    pub streaming: StreamingConfig,
    /// Failsafe configuration.
    pub failsafe: FailsafeConfig,
    /// Error-budget / kill-switch thresholds (GH #475).
    pub error_budget: ErrorBudgetSection,
    /// Backend configurations. An empty `backends:` section, which is what a
    /// section with every entry commented out reads as, is no backends rather
    /// than a load error (MIK-8299).
    #[serde(deserialize_with = "null_as_default")]
    pub backends: HashMap<String, BackendConfig>,
    /// Capability configuration (direct REST API integration).
    pub capabilities: CapabilityConfig,
    /// Cache configuration.
    pub cache: CacheConfig,
    /// Operator-owned read-only exceptions to execution admission.
    pub idempotency: IdempotencyConfig,
    /// Playbook configuration.
    pub playbooks: PlaybooksConfig,
    /// Security policy configuration.
    pub security: SecurityConfig,
    /// Where secrets saved through the gateway are written (ADR-028).
    #[serde(skip_serializing_if = "SecretsConfig::is_default")]
    pub secrets: SecretsConfig, // ci-allow-secret-debug: its Debug shows no value
    /// Webhook receiver configuration.
    pub webhooks: WebhookConfig,
    /// Routing profiles for session-scoped tool access control.
    #[serde(default)]
    pub routing_profiles: HashMap<String, RoutingProfileConfig>,
    /// Name of the routing profile applied to new sessions.
    #[serde(default = "default_routing_profile")]
    pub default_routing_profile: String,
    /// Code Mode configuration (search+execute pattern).
    #[serde(default)]
    pub code_mode: CodeModeConfig,
    /// Mutual TLS configuration for transport-layer certificate authentication.
    #[serde(default)]
    pub mtls: MtlsConfig,
    /// Key Server — OIDC identity to temporary scoped API keys.
    #[serde(default)]
    pub key_server: KeyServerConfig,
    /// Agent Auth — OAuth 2.0 agent-scoped tool permissions.
    #[serde(default)]
    pub agent_auth: AgentAuthConfig,
    /// `RuntimeProvider` planning and isolation profiles.
    #[serde(default)]
    pub runtime: RuntimeConfig,
    /// Enterprise control-plane governance (identity-to-role mapping, MIK-6688).
    #[serde(default)]
    pub control_plane: crate::control_plane::ControlPlaneConfig,
    /// Cost governance — per-tool budget enforcement and alerting.
    #[cfg(feature = "cost-governance")]
    #[serde(default)]
    pub cost_governance: crate::cost_accounting::config::CostGovernanceConfig,
    /// Durable tasks extension: store directory, worker cap, record limits.
    #[serde(default)]
    pub tasks: TasksConfig,
    /// MCP Events (MIK-7630): webhook-delivered event subscriptions.
    pub events: EventsConfig,
    /// Optional managed personal-account custody. Omitted enables none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<AccountsConfig>,
}

fn default_routing_profile() -> String {
    "default".to_string()
}

fn default_prompts_resources_fetch_timeout() -> Duration {
    Duration::from_secs(10)
}

impl Config {
    /// Candidate config file locations searched when `--config` is not specified.
    ///
    /// Checked in order; the first existing file wins.
    const FALLBACK_PATHS: &'static [&'static str] = &[
        "gateway.yaml",
        "config.yaml",
        // XDG / home-relative entries are generated at runtime by
        // [`Config::fallback_config_path`].
    ];

    /// Discover the config file to load when none is explicitly provided.
    ///
    /// Search order:
    /// 1. `./gateway.yaml`
    /// 2. `./config.yaml`
    /// 3. `~/.config/mcp-gateway/gateway.yaml`
    /// 4. `/etc/mcp-gateway/gateway.yaml`
    ///
    /// Returns `None` if none of the candidates exist (caller uses defaults).
    #[must_use]
    pub fn fallback_config_path() -> Option<PathBuf> {
        let found = Self::fallback_candidates().into_iter().find(|p| p.exists());
        if let Some(p) = &found {
            tracing::debug!("Auto-discovered config: {}", p.display());
        }
        found
    }

    /// The locations [`Config::fallback_config_path`] searches, in order: the
    /// relative ones, the home-relative one (absent without a home
    /// directory), then the system-wide one.
    #[must_use]
    pub(crate) fn fallback_candidates() -> Vec<PathBuf> {
        let home = crate::home_dir::home_dir().map(|h| h.join(".config/mcp-gateway/gateway.yaml"));
        Self::FALLBACK_PATHS
            .iter()
            .map(PathBuf::from)
            .chain(home)
            .chain([PathBuf::from("/etc/mcp-gateway/gateway.yaml")])
            .collect()
    }

    /// Load configuration from file and environment.
    ///
    /// When `path` is `None`, the loader checks common locations in order
    /// (see [`Config::fallback_config_path`]).  If no file is found anywhere,
    /// it falls back to compiled-in defaults plus environment overrides.
    ///
    /// # Errors
    ///
    /// Returns an error if an explicit `path` is supplied but does not exist,
    /// or if the config file cannot be parsed.
    /// Select the config file and prove it is readable before any load.
    ///
    /// Shared by every entry point so that "no such file" and "cannot read it"
    /// stay one diagnostic rather than one per loader.
    fn prepare(path: Option<&Path>) -> Result<Option<ConfigFile>> {
        // Resolve the config file: explicit path takes priority; otherwise
        // search well-known fallback locations.
        let resolved: Option<PathBuf> = match path {
            Some(p) => {
                if !p.exists() {
                    return Err(Error::Config(format!(
                        "Config file not found: {}",
                        p.display()
                    )));
                }
                Some(p.to_path_buf())
            }
            None => Self::fallback_config_path(),
        };

        if let Some(config_path) = resolved.as_deref()
            && let Err(error) = std::fs::File::open(config_path)
        {
            let detail = match error.kind() {
                #[cfg(unix)]
                std::io::ErrorKind::PermissionDenied => {
                    "The current process must be able to read the file itself: an owner-only file (mode 600 or 400) is readable only by its owner, so it must be owned by the process user (a mode 000 file, or a root-owned mode 600 file read by a non-root process, is refused here; `chmod 600` it or `chown` it to that user), or the process must run as root. Every containing directory must permit traversal. The official container runs as UID/GID 1001; create an owner-only deployment copy before transferring it with `install -m 600 <source> <deployment-copy>` and `chown 1001:1001 <deployment-copy>`; the owner must be that user or root. Do not make a credential-bearing config world-readable."
                }
                #[cfg(not(unix))]
                std::io::ErrorKind::PermissionDenied => {
                    "The current process needs read access to the selected config; grant it narrowly through the platform ACL. Do not make a credential-bearing config readable by unrelated users."
                }
                _ => {
                    "The selected config must be readable by the current process and must still exist after path selection."
                }
            };
            return Err(Error::Config(format!(
                "Cannot read config file {}: {error}. {detail}",
                config_path.display()
            )));
        }

        // Read once, through the handle the mode check ran on; every later
        // stage parses these bytes rather than reopening the path.
        resolved.map(ConfigFile::read).transpose()
    }

    /// The text of the config at `path`, read through the guarded reader and
    /// not validated: for a diagnostic that must still describe a config the
    /// loader refuses for an unrelated reason.
    ///
    /// # Errors
    ///
    /// As the guarded read: a missing, unreadable or non-regular file.
    pub(crate) fn guarded_text(path: &Path) -> Result<crate::wiped_bytes::WipedText> {
        Ok(config_file::ConfigFile::read(path.to_path_buf())?.into_text())
    }

    /// Load the config, warning on (rather than refusing) a malformed env file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the file is missing, unreadable or does
    /// not parse, and [`Error::ConfigValidation`] when it parses but is invalid.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let resolved = Self::prepare(path)?;
        Ok(Self::evaluate(
            resolved.as_ref(),
            &SystemHome,
            Tolerance::Warn,
            Expansion::Resolve,
        )?
        .config)
    }

    /// Load the config exactly as it is written, leaving `env:` references and
    /// `${VAR}` patterns unexpanded.
    ///
    /// Every read-modify-write of the config file goes through this. A loader
    /// that resolves secrets in memory turns the next write into a plaintext
    /// dump of every credential the file merely referenced, because the whole
    /// struct is serialised back.
    ///
    /// # Errors
    ///
    /// As [`Config::load`].
    pub fn load_literal(path: Option<&Path>) -> Result<Self> {
        Self::literal(path, Tolerance::Warn)
    }

    /// As [`Config::load_literal`], refusing a config whose env file does not
    /// read: the load a write starts from, since the write decides each
    /// feature's switch from the file merged with the environment.
    pub(crate) fn load_literal_checked(path: Option<&Path>) -> Result<Self> {
        Self::literal(path, Tolerance::Fail)
    }

    fn literal(path: Option<&Path>, tolerance: Tolerance) -> Result<Self> {
        let resolved = Self::prepare(path)?;
        Ok(Self::evaluate(
            resolved.as_ref(),
            &SystemHome,
            tolerance,
            Expansion::Literal,
        )?
        .config)
    }

    /// The overlay this config's own `env_files` produce.
    ///
    /// Lets a config that was never evaluated — one built in memory, or loaded
    /// literally — still be validated against the environment it declares.
    #[must_use]
    pub fn env_overlay(&self) -> EnvOverlay {
        // invariant: a tolerant read warns on a file it cannot use; it never fails.
        self.overlay_with(Tolerance::Warn).expect("tolerant")
    }

    /// As [`Config::env_overlay`], with `tolerance` choosing what a file that
    /// does not read does: `Fail` makes it the error, for a write, which must
    /// not decide the switches on part of the environment.
    fn overlay_with(&self, tolerance: Tolerance) -> Result<EnvOverlay> {
        let mut overlay = EnvOverlay::none();
        for entry in &self.env_files {
            let resolved = Self::expand_home(entry, &overlay, &SystemHome);
            match tolerance {
                Tolerance::Fail => overlay.apply_file(&resolved)?,
                Tolerance::Warn => overlay.apply_file_tolerant(&resolved),
            }
        }
        // No load follows to read the bytes, so none are kept.
        overlay.drop_source_texts();
        Ok(overlay)
    }

    /// Load a config together with the environment it was evaluated against.
    ///
    /// The fallible sibling of [`Config::load`]: a malformed env file is an
    /// error here, where the caller can refuse to start, rather than a warning
    /// that leaves the gateway running against half an env file.
    pub fn load_evaluated(path: Option<&Path>) -> Result<Evaluated> {
        Self::load_evaluated_with_home(path, &SystemHome)
    }

    /// The built-in defaults plus the environment, with no config file and no search for one:
    /// for a serve whose one resolution found no file (K1), so a file that appears later is
    /// never loaded.
    pub(crate) fn load_evaluated_defaults() -> Result<Evaluated> {
        Self::evaluate(None, &SystemHome, Tolerance::Fail, Expansion::Resolve)
    }

    /// As [`Config::load_evaluated`], with `~` resolved through `home`.
    pub fn load_evaluated_with_home(
        path: Option<&Path>,
        home: &dyn HomeResolver,
    ) -> Result<Evaluated> {
        let resolved = Self::prepare(path)?;
        Self::evaluate(resolved.as_ref(), home, Tolerance::Fail, Expansion::Resolve)
            .inspect(Evaluated::log_env_files)
    }

    /// Re-evaluate against env files the running process already recorded.
    ///
    /// Takes `env_paths` rather than the config's raw `env_files` spellings on
    /// purpose: `~` resolved once, at startup, and a reload that resolved again
    /// could silently open a different file. The overlay is built from those
    /// files alone — nothing carries over from the overlay it replaces, so a
    /// deleted assignment stops resolving when the reload lands.
    pub(crate) fn load_with_overlay(
        path: Option<&Path>,
        env_paths: &ResolvedEnvFiles,
    ) -> Result<Evaluated> {
        let resolved = Self::prepare(path)?;
        let overlay = EnvOverlay::from_paths_checked(env_paths.as_paths())?;
        Self::finish(
            resolved.as_ref(),
            overlay,
            env_paths.clone(),
            Expansion::Resolve,
        )
    }

    /// The env files a load of `path` uses: the file's `env_files`, or the
    /// `MCP_GATEWAY_*` variable that replaces them. One chooser for the
    /// loader and for the presence tree of a load that skips the environment.
    fn chosen_env_files(path: Option<&ConfigFile>) -> Result<EnvFileConfig> {
        let spec: EnvFileConfig = Self::figment(path, &EnvOverlay::none())
            .extract()
            .map_err(load_error::from_figment)?;
        Ok(spec)
    }

    /// Resolve `~` and apply env files in sequence, then build the config.
    ///
    /// Sequential by construction: each entry is applied to the overlay before
    /// the next entry's `~` is expanded, so a `HOME` assignment in one file
    /// moves where the next file is looked for. Resolving the whole list up
    /// front would agree with itself and read a file nothing watches.
    fn evaluate(
        path: Option<&ConfigFile>,
        home: &dyn HomeResolver,
        tolerance: Tolerance,
        expansion: Expansion,
    ) -> Result<Evaluated> {
        let spec = Self::chosen_env_files(path)?;

        let mut overlay = EnvOverlay::none();
        let mut paths = Vec::with_capacity(spec.env_files.len());
        let tilde = spec
            .env_files
            .iter()
            .any(|e| crate::home_dir::tilde_rest(e).is_some());
        for entry in &spec.env_files {
            let resolved = Self::expand_home(entry, &overlay, home);
            match tolerance {
                Tolerance::Fail => overlay.apply_file(&resolved)?,
                Tolerance::Warn => overlay.apply_file_tolerant(&resolved),
            }
            paths.push(resolved);
        }
        Self::finish(
            path,
            overlay,
            ResolvedEnvFiles::new(paths, tilde),
            expansion,
        )
    }

    /// Substitutes a leading `~` with the home in force at this point in the
    /// sequence. A home that cannot be determined leaves the entry verbatim,
    /// which then simply does not exist and is skipped.
    fn expand_home(entry: &str, so_far: &EnvOverlay, home: &dyn HomeResolver) -> PathBuf {
        let Some(rest) = crate::home_dir::tilde_rest(entry) else {
            return PathBuf::from(entry);
        };
        match home.home_dir(so_far) {
            Some(dir) => dir.join(rest),
            None => PathBuf::from(entry),
        }
    }

    fn finish(
        path: Option<&ConfigFile>,
        mut overlay: EnvOverlay,
        env_paths: ResolvedEnvFiles,
        expansion: Expansion,
    ) -> Result<Evaluated> {
        // The three in-load readers of the env text below need it present.
        overlay.require_source_texts()?;
        // Both entry points funnel through here, so the refusal lives here
        // rather than at each of them: startup accepted a cross-file
        // substitution silently for as long as only the reload path checked.
        //
        // `dotenvy` expands a reference against the process environment and the
        // keys already read from the same file. Nothing writes the process
        // environment now, so a reference to a key another env file defines
        // expands to nothing and the value is lost without an edit.
        if let Some((path, key)) = overlay.substitution_naming_owned_key() {
            return Err(Error::Config(format!(
                "Refusing to load config: env file {} substitutes {key}, a key only another \
                 env file defines. Each env file is expanded on its own, so that reference is \
                 resolved from the process environment, which the gateway does not write: it \
                 would expand to nothing and the value would be lost without an edit. Inline \
                 the value, or move the assignment into this same file above the reference.",
                path.display()
            )));
        }

        // The config writer's pending slot names resolve only inside its own
        // validation; an env file assigning one could stand in for a secret.
        if let Some(key) =
            (overlay.owned_keys().iter()).find(|k| k.starts_with(PENDING_SLOT_PREFIX))
        {
            let at = match overlay.assignment_of(key) {
                Some((file, line)) => format!("env file {} line {line}", file.display()),
                None => "an env file".to_owned(),
            };
            return Err(Error::Config(format!(
                "Refusing to load config: {at} assigns {key}; names starting \
                 {PENDING_SLOT_PREFIX} are reserved for the gateway's config writer, so rename it"
            )));
        }
        let figment = match expansion {
            Expansion::Resolve => Self::figment(path, &overlay),
            // A rewrite path round-trips the FILE. Merging `MCP_GATEWAY_*`
            // here would materialise onto the struct a value nothing spells in
            // YAML, and the next write would persist it: the same defect as a
            // resolved secret, arriving through the prefix rather than through
            // `env:`.
            Expansion::Literal => Self::yaml(path),
        };
        let mut config: Self = figment.extract().map_err(load_error::from_figment)?;
        // Switches: a spelled bool from the tree the values came from (the
        // file alone on Literal, which takes no value from the environment);
        // presence always from the file merged with the environment, so a
        // literal load, the writers' load, keeps an environment-configured
        // feature unswitched rather than writing it off.
        let merged = match expansion {
            Expansion::Resolve => None,
            Expansion::Literal => Some(Self::figment(path, &overlay)),
        };
        presence::decide(&mut config, &figment, merged.as_ref().unwrap_or(&figment));
        // Before any validation, so a misspelt key is reported rather than the
        // validation error its absence causes.
        strict_keys::refuse_unrecognised_keys(path, &figment)?;
        // After the file-only strict check: this catches a pair the env makes.
        backend_transport::refuse_two_transports(&figment)?;
        // ORDER MATTERS, AND IT DID NOT BEFORE.
        //
        // `expand_env_vars` below INLINES `auth.bearer_token` and
        // `auth.api_keys[].key_sha256`, so the structural alias check inside
        // `validate_with_env` would compare an adapter's `env:SHARED` reference
        // against plaintext and never match (silent with a DISABLED store).
        // Running it here, before any inlining, is the only point on this path
        // where BOTH sides are still references. The call inside
        // `validate_with_env` stays for callers that never inline; re-running a
        // text-only check costs nothing.
        // The API key digest check sits here for the same reason: an `env:`
        // variable holding plaintext must be refused by NAME, before inlining.
        config.auth.validate_api_key_material(&overlay)?;
        {
            let gateway_credentials = config.gateway_credentials();
            crate::personal_accounts::config::validate_adapter_gateway_reference_separation(
                config.accounts.as_ref(),
                &gateway_credentials,
            )
            .map_err(|error| Error::ConfigValidation(error.to_string()))?;
        }
        let (mut secret_refs, mut files, configured) = match expansion {
            Expansion::Resolve => {
                // Before references become values: a stored token is not measured.
                config
                    .auth
                    .enforce_bearer_floor(config.security.posture, &overlay)?;
                let (mut refs, configured) = config.expand_env_vars(&overlay)?;
                posture::resolve(&mut config, posture::FirewallBuild::CURRENT)?;
                let auth_enabled = config.auth.enabled;
                let log = &mut config.security.transparency_log;
                log.resolve_secret(auth_enabled, &overlay, &mut refs)?;
                config.security.message_signing =
                    config.security.message_signing.resolve_with_env(&overlay)?;
                let chain = &mut config.security.signature_chain;
                SignatureChainConfig::resolve_section(chain, &overlay)?;
                (refs.0, refs.1, configured)
            }
            Expansion::Literal => (
                BTreeSet::new(),
                SecretFileDigests::new(),
                configured_secrets::ConfiguredByBackend::new(),
            ),
        };
        config.validate_with_env(&overlay)?;
        // Account secrets are recorded only once the block has passed
        // validation, and not at all when nothing will read them (#2248).
        if expansion == Expansion::Resolve {
            let (names, account_files) = config.record_account_refs();
            secret_refs.extend(names);
            files.extend(account_files);
        }
        // Before the digests move into the overlay: they are the `file:`
        // secrets this evaluation read.
        let inputs = match expansion {
            Expansion::Resolve => {
                config.raw_inputs(path, &overlay, &env_paths, &secret_refs, &files)
            }
            Expansion::Literal => RawInputs::default(),
        };
        // The drop point: every reader of the env files' bytes has run (the
        // substitution scan and the line lookup above, `raw_inputs` just
        // now), so the overlay keeps only digests and values from here on.
        overlay.drop_source_texts();
        if expansion == Expansion::Resolve {
            overlay.record_secret_files(files);
        }
        Ok(Evaluated {
            config,
            overlay: std::sync::Arc::new(overlay),
            env_paths,
            secret_refs,
            inputs,
            configured,
            startup_session: env_overlay::StartupSlot::default(),
        })
    }

    /// The config file alone, with no environment layered over it.
    fn yaml(path: Option<&ConfigFile>) -> Figment {
        let mut figment = Figment::new();
        if let Some(path) = path {
            figment = figment.merge(path);
        }
        figment
    }

    fn figment(path: Option<&ConfigFile>, overlay: &EnvOverlay) -> Figment {
        Self::yaml(path).merge(OverlayEnv::new(overlay))
    }

    /// Expand `${VAR}` and `${VAR:-default}` patterns in config values.
    ///
    /// An unset variable with no default is refused (C4) for enabled backends
    /// and `capabilities.directories`. An enabled backend's whole-value
    /// `env:`, `file:` or `keychain:` resolves once instead, and an unresolved
    /// one is refused the same way. A disabled backend keeps its text
    /// verbatim: auth validation skips it too, and enabling it goes through
    /// reload, which runs this again.
    fn expand_env_vars(
        &mut self,
        overlay: &EnvOverlay,
    ) -> Result<(SecretRefsRead, configured_secrets::ConfiguredByBackend)> {
        // Every unresolved reference in one error: fixing them one restart at a
        // time is the experience this replaces.
        let mut unresolved = Vec::new();
        let mut configured = configured_secrets::ConfiguredByBackend::new();
        secret_ref::evaluate_backends(
            &mut self.backends,
            overlay,
            &mut unresolved,
            &mut configured,
        );
        // Before validation compares these ids with the audiences the gateway
        // accepts: a reference's spelling would never match one.
        let accounts = self.accounts.as_mut().filter(|accounts| accounts.enabled);
        for (key, account) in accounts
            .and_then(|accounts| accounts.descriptors.as_mut())
            .into_iter()
            .flatten()
        {
            let Some(id) = account.client_id.as_mut() else {
                continue;
            };
            let field = format!("accounts.descriptors.{key}.client_id");
            match secret_ref::evaluate_backend_value(&field, id, overlay) {
                Ok(evaluated) => *id = evaluated,
                Err(message) => unresolved.push(message),
            }
        }
        let mut expand = |field: String, value: &mut String| match secret_ref::expand_field(
            &field, value, overlay,
        ) {
            Ok(expanded) => *value = expanded,
            Err(message) => unresolved.push(message),
        };
        for (i, dir) in self.capabilities.directories.iter_mut().enumerate() {
            expand(format!("capabilities.directories[{i}]"), dir);
        }
        if !unresolved.is_empty() {
            // The env: secrets are checked later, in validation; report them
            // here too so one load names every unresolved reference.
            unresolved.extend(self.required_reference_errors(overlay));
            return Err(Self::unresolved_error(&unresolved, overlay));
        }

        Ok((self.resolve_secret_refs(overlay), configured))
    }

    /// Every secret slot the loader substitutes (the metrics token is only
    /// read by name, never substituted). The one list: evaluation resolves
    /// these and the restart checkpoint checks them, so a new slot added
    /// here reaches both.
    pub(crate) fn secret_slots_mut(&mut self) -> impl Iterator<Item = &mut String> {
        self.auth
            .bearer_token
            .iter_mut()
            .chain(
                self.auth
                    .api_keys
                    .iter_mut()
                    .flat_map(ApiKeyConfig::digest_specs_mut),
            )
            .chain(
                self.agent_auth
                    .agents
                    .iter_mut()
                    .filter_map(|agent| agent.hs256_secret.as_mut()),
            )
            .chain(self.key_server.admin_token.iter_mut())
    }

    /// Substitute `env:NAME` secret references with the value the overlay holds.
    ///
    /// Done here, once, rather than at each holder's construction: an env file
    /// no longer reaches the process environment, so a holder built from a bare
    /// `AuthConfig` has nothing to look the name up in. Resolving at evaluation
    /// time also makes the startup-only nature of these secrets explicit — the
    /// value a holder captured is the value the file held when the process
    /// started, and a reload cannot revise it.
    ///
    /// A reference that does not resolve (unset or empty) is left verbatim.
    /// `validate_with_env` reports it, which is a better diagnostic than a
    /// silently empty secret.
    fn resolve_secret_refs(&mut self, overlay: &EnvOverlay) -> SecretRefsRead {
        let mut seen = BTreeSet::new();
        let mut files = SecretFileDigests::new();
        // Records the reference and returns the value it resolves to. A file is
        // read once: the digest reload compares is of the bytes substituted.
        let mut record = |slot: &str, seen: &mut BTreeSet<String>| match SecretRef::parse(slot) {
            SecretRef::Env(name) => {
                seen.insert(name.to_string());
                SecretRef::Env(name).resolve("", overlay).ok()
            }
            SecretRef::File(path) => {
                let value = secret_ref::read_file_ref("", path).ok();
                files.insert(path.to_path_buf(), value.as_deref().map(digest));
                value
            }
            SecretRef::Keychain(name) => secret_ref::read_keychain_ref("", name, overlay).ok(),
            SecretRef::Literal(_) => None,
        };
        // Literals stay (empty ones are `validate_with_env`'s); a value that reads
        // as a reference is not written back, or it would be followed twice.
        let mut subst = |slot: &mut String, seen: &mut BTreeSet<String>| {
            let value = record(slot, seen);
            if let Some(v) = value.filter(|v| matches!(SecretRef::parse(v), SecretRef::Literal(_)))
            {
                *slot = v;
            }
        };

        for slot in self.secret_slots_mut() {
            subst(slot, &mut seen);
        }
        // Names and digests only: `resolve_metrics_token` reads the reference
        // itself, so the spelling stays. Without this a rotated token was
        // never reported and the route kept the one it was built with (#2251).
        if let Some(token) = &self.server.metrics_token {
            let _names_only = record(token, &mut seen);
        }
        (seen, files)
    }

    /// Get enabled backends only.
    pub fn enabled_backends(&self) -> impl Iterator<Item = (&String, &BackendConfig)> {
        self.backends.iter().filter(|(_, b)| b.enabled)
    }
}

fn remote_transport_identity(transport: &TransportConfig) -> Option<(&'static str, &str)> {
    match transport {
        TransportConfig::Http { http_url, .. } => Some((transport.transport_type(), http_url)),
        #[cfg(feature = "a2a")]
        TransportConfig::A2a { a2a_url, .. } => Some((transport.transport_type(), a2a_url)),
        TransportConfig::WebSocket { ws_url, .. } => Some((transport.transport_type(), ws_url)),
        TransportConfig::Stdio { .. } => None,
    }
}

use backend_config::default_true;
pub use backend_config::{BackendConfig, OAuthConfig, TransportConfig};
pub use meta_mcp_config::{MetaMcpConfig, SurfacedToolConfig};
pub use server_config::{CleartextHttp, IdempotencyKeyMode, ProtocolRevisionWindow, ServerConfig};

// ── humantime_serde ───────────────────────────────────────────────────────────

/// Custom humantime serde module for `Duration`.
pub mod humantime_serde;

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(tp3)]
#[cfg(test)]
mod backend_owner_tests;
#[cfg(tp3)]
#[cfg(test)]
mod backend_refs_tests;
#[cfg(tp3)]
#[cfg(test)]
mod backend_url_tests;
#[cfg(tp3)]
#[cfg(test)]
mod keychain_confirm_tests;
#[cfg(tp3)]
#[cfg(all(test, target_os = "linux"))]
mod keychain_linux_tests;
#[cfg(tp3)]
#[cfg(test)]
mod keychain_load_tests;
#[cfg(tp3)]
#[cfg(all(test, target_os = "macos"))]
mod keychain_macos_tests;
#[cfg(tp3)]
#[cfg(test)]
mod keychain_ref_tests;
#[cfg(tp3)]
#[cfg(all(test, target_os = "macos"))]
mod keychain_security_tests;
#[cfg(tp3)]
#[cfg(test)]
mod keychain_test_build_tests;
#[cfg(tp3)]
#[cfg(all(test, target_os = "macos"))]
mod keychain_update_tests;
#[cfg(tp3)]
#[cfg(all(test, windows))]
mod keychain_windows_tests;
#[cfg(tp3)]
#[cfg(test)]
mod oauth_reference_tests;
#[cfg(tp3)]
#[cfg(test)]
mod oauth_rewrite_latch_tests;
#[cfg(tp3)]
#[cfg(test)]
mod presence_switch_tests;
#[cfg(tp3)]
#[cfg(test)]
mod presence_writer_tests;
#[cfg(tp3)]
#[cfg(test)]
mod secret_file_ref_tests;
#[cfg(tp3)]
#[cfg(test)]
mod secret_files_store_tests;
#[cfg(tp3)]
#[cfg(test)]
mod secret_ref_tests;
#[cfg(tp3)]
#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "cwe532_debug_redaction_tests.rs"]
mod cwe532_debug_redaction;

#[cfg(test)]
#[path = "cleartext_credential_guard_tests.rs"]
mod cleartext_credential_guard;

#[cfg(all(test, feature = "a2a"))]
#[path = "a2a_secrets_tests.rs"]
mod a2a_secrets;

#[cfg(tp3)]
#[cfg(test)]
#[path = "account_custody_tests.rs"]
mod account_custody_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "account_secret_order_tests.rs"]
mod account_secret_order_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "account_consumer_config_tests.rs"]
mod account_consumer_config_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "client_separation_tests.rs"]
mod client_separation_tests;
#[cfg(tp3)]
#[cfg(test)]
#[path = "descriptor_config_tests.rs"]
mod descriptor_config_tests;
