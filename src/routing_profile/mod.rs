// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Routing profiles for session-scoped tool access control.
//!
//! A routing profile defines named allow/deny rules (both backend-level and
//! tool-level) that restrict which tools are visible and invocable within a
//! session.  The operator declares profiles in `config.yaml`; sessions bind
//! to one profile at a time via `gateway_set_profile` and can query the
//! current profile via `gateway_get_profile`.
//!
//! ## Glob pattern semantics
//!
//! Both tool and backend filter lists support a glob subset:
//! - `"brave_*"` — prefix match (anything starting with `brave_`)
//! - `"*_write"` — suffix match (anything ending with `_write`)
//! - `"*search*"` — contains match (anything containing `search`)
//! - `"*"` — wildcard (matches everything)
//! - `"write_file"` — exact match
//!
//! Evaluation order (mirrors [`crate::security::policy`]):
//! 1. `allow_tools` / `allow_backends`: if **Some** and the tool/backend is
//!    **not** in the list → denied.
//! 2. `deny_tools` / `deny_backends`: if the tool/backend matches → denied.
//! 3. Otherwise → allowed.

use std::collections::HashMap;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::security::tool_spelling::respelled;

// ============================================================================
// Configuration types (deserialized from YAML)
// ============================================================================

/// Per-profile configuration declared in `config.yaml`.
///
/// All filter fields are optional; `None` means "no restriction" for that
/// dimension.
///
/// ```yaml
/// routing_profiles:
///   research:
///     description: "Web research — brave, arxiv, wikipedia only"
///     allow_tools: ["brave_*", "wikipedia_*", "arxiv_*"]
///   coding:
///     description: "Software development — no social or email tools"
///     deny_tools: ["gmail_*", "slack_*"]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingProfileConfig {
    /// Human-readable description shown by `gateway_list_profiles`.
    #[serde(default)]
    pub description: String,

    /// If `Some`, only backends whose names match are accessible.
    /// Supports glob patterns (`"mybackend_*"`, `"*_internal"`, `"*search*"`).
    #[serde(default)]
    pub allow_backends: Option<Vec<String>>,

    /// If `Some`, backends whose names match are blocked.
    /// Evaluated after `allow_backends`.
    #[serde(default)]
    pub deny_backends: Option<Vec<String>>,

    /// If `Some`, only tools whose names match are accessible.
    /// Supports glob patterns (`"brave_*"`, `"*_read"`, `"*search*"`).
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,

    /// If `Some`, tools whose names match are blocked.
    /// Evaluated after `allow_tools`.
    #[serde(default)]
    pub deny_tools: Option<Vec<String>>,
}

// ============================================================================
// Compiled profile (efficient runtime evaluation)
// ============================================================================

/// A compiled routing profile ready for O(1) / O(k) lookup.
#[derive(Debug, Clone)]
pub struct RoutingProfile {
    /// Human-readable profile name (e.g. `"research"`).
    pub name: String,
    /// Human-readable description (e.g. `"Web research tools only"`).
    pub description: String,
    /// Compiled backend filter.
    backend_filter: PatternFilter,
    /// Compiled tool filter.
    tool_filter: PatternFilter,
}

impl RoutingProfile {
    /// Compile a named profile from its configuration.
    #[must_use]
    pub fn from_config(name: &str, config: &RoutingProfileConfig) -> Self {
        Self {
            name: name.to_string(),
            description: config.description.clone(),
            backend_filter: PatternFilter::new(
                config.allow_backends.as_deref(),
                config.deny_backends.as_deref(),
            ),
            tool_filter: PatternFilter {
                deny_respelled: config.deny_tools.clone().unwrap_or_default(),
                ..PatternFilter::new(config.allow_tools.as_deref(), config.deny_tools.as_deref())
            },
        }
    }

    /// A permissive profile that allows every backend and tool.
    ///
    /// Used as the default when no profile is configured.
    #[must_use]
    pub fn allow_all(name: &str) -> Self {
        Self {
            name: name.to_string(),
            description: "All tools (unrestricted)".to_string(),
            backend_filter: PatternFilter::allow_all(),
            tool_filter: PatternFilter::allow_all(),
        }
    }

    /// Check whether `(backend, tool)` is accessible under this profile.
    ///
    /// Returns `Ok(())` when allowed, `Err(message)` when denied.
    ///
    /// # Errors
    ///
    /// Returns `Err(String)` with a human-readable message when the backend or
    /// tool is blocked by this profile's allow/deny rules.
    pub fn check(&self, backend: &str, tool: &str) -> Result<(), String> {
        if !self.backend_filter.is_allowed(backend) {
            return Err(format!(
                "Backend '{backend}' is not available in the '{}' routing profile",
                self.name
            ));
        }
        if !self.tool_filter.is_allowed(tool) {
            return Err(format!(
                "Tool '{tool}' is not available in the '{}' routing profile",
                self.name
            ));
        }
        Ok(())
    }

    /// Check whether `backend` passes the backend-level filter alone.
    ///
    /// Useful for list/search operations that want to skip entire backends
    /// before iterating their tools.
    #[must_use]
    pub fn backend_allowed(&self, backend: &str) -> bool {
        self.backend_filter.is_allowed(backend)
    }

    /// Check whether `tool` passes the tool-level filter alone.
    #[must_use]
    pub fn tool_allowed(&self, tool: &str) -> bool {
        self.tool_filter.is_allowed(tool)
    }

    /// Whether this profile can remove a backend or tool from discovery.
    #[must_use]
    pub fn is_restrictive(&self) -> bool {
        !self.backend_filter.is_unrestricted() || !self.tool_filter.is_unrestricted()
    }

    /// Human-readable summary of what this profile allows/denies.
    #[must_use]
    pub fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "description": self.description,
            "backend_filter": self.backend_filter.describe(),
            "tool_filter": self.tool_filter.describe(),
        })
    }
}

// ============================================================================
// Pattern filter (allow/deny list with full glob support)
// ============================================================================

/// Compiled allow + deny pattern lists for a single dimension (tools or backends).
#[derive(Debug, Clone)]
struct PatternFilter {
    /// `None` = no allowlist (everything passes the allow stage).
    /// `Some(patterns)` = only items matching at least one pattern pass.
    allow: Option<Vec<Pattern>>,
    /// `None` = no denylist.
    /// `Some(patterns)` = items matching at least one pattern are rejected.
    deny: Option<Vec<Pattern>>,
    /// The deny patterns that also hold for other spellings, as written: the
    /// tool names'. Empty for backends, whose names are exact.
    deny_respelled: Vec<String>,
}

impl PatternFilter {
    /// Build a filter from raw pattern strings.
    fn new(allow: Option<&[String]>, deny: Option<&[String]>) -> Self {
        Self {
            allow: allow.map(compile_patterns),
            deny: deny.map(compile_patterns),
            deny_respelled: Vec::new(),
        }
    }

    /// A filter that allows everything (no restrictions).
    fn allow_all() -> Self {
        Self {
            allow: None,
            deny: None,
            deny_respelled: Vec::new(),
        }
    }

    fn is_unrestricted(&self) -> bool {
        let allow_all = self.allow.as_ref().is_none_or(|patterns| {
            patterns
                .iter()
                .any(|pattern| matches!(pattern, Pattern::Wildcard))
        });
        let deny_nothing = self.deny.as_ref().is_none_or(Vec::is_empty);
        allow_all && deny_nothing
    }

    /// Return `true` if `name` passes both the allow and deny stages.
    fn is_allowed(&self, name: &str) -> bool {
        // Allow stage: must match at least one allowlist pattern (if list exists).
        if let Some(ref allow_patterns) = self.allow
            && !allow_patterns.iter().any(|p| p.matches(name))
        {
            return false;
        }
        // Deny stage: must not match any denylist pattern.
        if let Some(ref deny_patterns) = self.deny
            && deny_patterns.iter().any(|p| p.matches(name))
        {
            return false;
        }
        !self.deny_respelled.iter().any(|p| respelled(p, name))
    }

    /// Human-readable description of this filter.
    fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "allow": self.allow.as_ref().map(|ps| ps.iter().map(Pattern::raw).collect::<Vec<_>>()),
            "deny":  self.deny.as_ref().map(|ps| ps.iter().map(Pattern::raw).collect::<Vec<_>>()),
        })
    }
}

// ============================================================================
// Pattern (full glob subset: exact, prefix, suffix, contains, wildcard)
// ============================================================================

#[derive(Debug, Clone)]
enum Pattern {
    /// Matches any string — compiled from `"*"`.
    Wildcard,
    /// Exact name match — compiled from `"exact_name"`.
    Exact(String),
    /// Prefix match — compiled from `"prefix_*"`.
    Prefix(String),
    /// Suffix match — compiled from `"*_suffix"`.
    Suffix(String),
    /// Substring match — compiled from `"*substring*"`.
    Contains(String),
}

impl Pattern {
    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Exact(exact) => name == exact,
            Self::Prefix(prefix) => name.starts_with(prefix.as_str()),
            Self::Suffix(suffix) => name.ends_with(suffix.as_str()),
            Self::Contains(inner) => name.contains(inner.as_str()),
        }
    }

    fn raw(&self) -> String {
        match self {
            Self::Wildcard => "*".to_string(),
            Self::Exact(s) => s.clone(),
            Self::Prefix(s) => format!("{s}*"),
            Self::Suffix(s) => format!("*{s}"),
            Self::Contains(s) => format!("*{s}*"),
        }
    }
}

/// Compile a raw glob string into a [`Pattern`].
///
/// Handles five forms:
/// - `"*"` → `Wildcard`
/// - `"prefix_*"` → `Prefix("prefix_")`
/// - `"*_suffix"` → `Suffix("_suffix")`
/// - `"*contains*"` → `Contains("contains")`
/// - `"exact"` → `Exact("exact")`
fn compile_pattern(s: &str) -> Pattern {
    let starts_star = s.starts_with('*');
    let ends_star = s.ends_with('*');

    match (starts_star, ends_star) {
        _ if s == "*" => Pattern::Wildcard,
        (true, true) => {
            // Strip leading and trailing '*'
            let inner = &s[1..s.len() - 1];
            if inner.is_empty() {
                Pattern::Wildcard
            } else {
                Pattern::Contains(inner.to_string())
            }
        }
        (true, false) => Pattern::Suffix(s[1..].to_string()),
        (false, true) => Pattern::Prefix(s[..s.len() - 1].to_string()),
        (false, false) => Pattern::Exact(s.to_string()),
    }
}

/// Compile a slice of raw pattern strings into [`Pattern`] values.
fn compile_patterns(raw: &[String]) -> Vec<Pattern> {
    raw.iter().map(|s| compile_pattern(s)).collect()
}

// ============================================================================
// Profile registry (immutable, built once at startup)
// ============================================================================

/// Immutable registry of all named routing profiles, built once at startup.
///
/// Provides O(1) lookup by name and a fallback allow-all profile.
#[derive(Debug)]
pub struct ProfileRegistry {
    /// Shared, not cloned per lookup: a request resolves its profile several
    /// times, and a clone copied every pattern and the description (#613).
    profiles: HashMap<String, std::sync::Arc<RoutingProfile>>,
    /// The profile of a session that chose none, built once: the configured
    /// one of that name, else an allow-all one. Read-only behind its `Arc`.
    default: std::sync::Arc<RoutingProfile>,
}

impl ProfileRegistry {
    /// Build the registry from the configuration map.
    ///
    /// `default_profile` is the profile name used for new sessions. If the
    /// name does not correspond to a configured profile, a permissive
    /// allow-all profile is created for that name.
    #[must_use]
    pub fn from_config(
        configs: &HashMap<String, RoutingProfileConfig>,
        default_profile: &str,
    ) -> Self {
        let profiles: HashMap<String, std::sync::Arc<RoutingProfile>> = configs
            .iter()
            .map(|(name, cfg)| {
                (
                    name.clone(),
                    std::sync::Arc::new(RoutingProfile::from_config(name, cfg)),
                )
            })
            .collect();

        let default = profiles.get(default_profile).map_or_else(
            || std::sync::Arc::new(RoutingProfile::allow_all(default_profile)),
            std::sync::Arc::clone,
        );
        Self { profiles, default }
    }

    /// Return the default profile name.
    #[must_use]
    pub fn default_name(&self) -> &str {
        &self.default.name
    }

    /// The profile of a session that chose none.
    pub(crate) fn default_shared(&self) -> std::sync::Arc<RoutingProfile> {
        std::sync::Arc::clone(&self.default)
    }

    /// Look up a profile by name.
    ///
    /// Returns the allow-all profile named `name` when the name is unknown.
    #[must_use]
    pub fn get(&self, name: &str) -> RoutingProfile {
        self.profiles
            .get(name)
            .map_or_else(|| RoutingProfile::allow_all(name), |p| (**p).clone())
    }

    /// As [`Self::get`], shared rather than copied: the per-request path reads
    /// the active profile several times per call (#613).
    pub(crate) fn get_shared(&self, name: &str) -> std::sync::Arc<RoutingProfile> {
        self.profiles.get(name).map_or_else(
            || std::sync::Arc::new(RoutingProfile::allow_all(name)),
            std::sync::Arc::clone,
        )
    }

    /// Return `true` if a profile with this name exists.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.profiles.contains_key(name)
    }

    /// Return `true` if the operator configured any profile at all.
    ///
    /// Distinct from `contains`: `get` answers every name with an allow-all
    /// fallback, so "this name resolves" is true even for an empty registry.
    /// The profile meta-tools have something to describe only when this is
    /// true.
    #[must_use]
    pub fn has_configured_profiles(&self) -> bool {
        !self.profiles.is_empty()
    }

    /// Return the names of all configured profiles.
    #[must_use]
    pub fn profile_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Return a JSON summary of every configured profile, sorted alphabetically.
    ///
    /// Each entry contains `"name"` and `"description"` fields.
    #[must_use]
    pub fn profile_summaries(&self) -> Vec<serde_json::Value> {
        let mut summaries: Vec<serde_json::Value> = self
            .profiles
            .values()
            .map(|p| {
                serde_json::json!({
                    "name": p.name,
                    "description": p.description,
                })
            })
            .collect();
        summaries.sort_by(|a, b| {
            let na = a["name"].as_str().unwrap_or("");
            let nb = b["name"].as_str().unwrap_or("");
            na.cmp(nb)
        });
        summaries
    }
}

impl Default for ProfileRegistry {
    fn default() -> Self {
        Self::from_config(&HashMap::new(), "default")
    }
}

// ============================================================================
// Per-session profile store
// ============================================================================

/// Thread-safe store that maps session IDs to their active profile name.
///
/// New sessions automatically receive the registry's default profile.
#[derive(Debug, Default)]
pub struct SessionProfileStore {
    /// `session_id` → `profile_name`
    sessions: RwLock<HashMap<String, String>>,
}

impl SessionProfileStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Get the active profile name for a session.
    ///
    /// Returns `default_name` when the session has no explicit assignment.
    #[must_use]
    pub fn get_profile_name(&self, session_id: &str, default_name: &str) -> String {
        self.chosen(session_id)
            .unwrap_or_else(|| default_name.to_string())
    }

    /// The profile name this session chose, `None` when it chose none.
    pub(crate) fn chosen(&self, session_id: &str) -> Option<String> {
        self.sessions.read().get(session_id).cloned()
    }

    /// Assign a profile to a session.
    pub fn set_profile(&self, session_id: &str, profile_name: &str) {
        self.sessions
            .write()
            .insert(session_id.to_string(), profile_name.to_string());
    }

    /// Remove a session (called on session teardown).
    pub fn remove_session(&self, session_id: &str) {
        self.sessions.write().remove(session_id);
    }

    /// Sessions holding a profile, for the store-bound tests.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.sessions.read().len()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(tp2)]
#[cfg(test)]
mod tests;
