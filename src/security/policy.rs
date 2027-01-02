// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Tool allow/deny policies for the gateway.
//!
//! Provides configurable per-tool access control that blocks high-risk
//! tools by default and allows operators to customize access.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::config::QualifiedTool;
use crate::{Error, Result};

/// Default tools blocked for security reasons.
/// These are tools commonly associated with filesystem write access,
/// arbitrary code execution, or destructive operations.
const DEFAULT_DENIED_PATTERNS: &[&str] = &[
    // Filesystem mutation tools (common in MCP servers)
    "write_file",
    "delete_file",
    "move_file",
    "create_directory",
    // Shell/code execution
    "run_command",
    "execute_command",
    "shell_exec",
    "run_script",
    "eval",
    // Database mutation
    "drop_table",
    "drop_database",
    "truncate_table",
    // System administration
    "kill_process",
    "shutdown",
    "reboot",
];

/// Tool access policy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolPolicyConfig {
    /// Enable tool policy enforcement.
    pub enabled: bool,
    /// Default action when a tool matches neither allow nor deny.
    pub default_action: PolicyAction,
    /// Explicit allow list (takes precedence over deny).
    /// Exact names or a trailing `prefix*`; any other `*` is refused at load
    /// (MIK-8298).
    pub allow: Vec<String>,
    /// Explicit deny list. Each entry also holds for the other spellings of
    /// the names it matches (`write_file` for `writeFile`).
    /// Exact names or a trailing `prefix*`; any other `*` is refused at load
    /// (MIK-8298).
    pub deny: Vec<String>,
    /// Whether to include default deny patterns for high-risk tools.
    pub use_default_deny: bool,
    /// Log denied tool invocations (for auditing).
    pub log_denied: bool,
}

impl ToolPolicyConfig {
    /// The built-in deny patterns `use_default_deny` adds, in order: for the
    /// Policies screen, which lists them beside the configured entries.
    #[cfg(feature = "webui")]
    pub(crate) fn default_denies() -> &'static [&'static str] {
        DEFAULT_DENIED_PATTERNS
    }
}

impl Default for ToolPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_action: PolicyAction::Allow,
            allow: Vec::new(),
            deny: Vec::new(),
            use_default_deny: true,
            log_denied: true,
        }
    }
}

/// What to do when a tool is not explicitly allowed or denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    /// Allow the tool invocation.
    Allow,
    /// Deny the tool invocation.
    Deny,
}

/// Compiled tool policy for efficient runtime evaluation.
#[derive(Debug)]
pub struct ToolPolicy {
    /// Whether policy enforcement is active.
    enabled: bool,
    /// Default action for unmatched tools.
    default_action: PolicyAction,
    /// Exact allow set.
    allow_exact: HashSet<String>,
    /// Allow prefix patterns (from `pattern*` entries).
    allow_prefixes: Vec<String>,
    /// Exact deny set.
    deny_exact: HashSet<String>,
    /// Deny prefix patterns (from `pattern*` entries).
    deny_prefixes: Vec<String>,
    /// Every deny entry as written, configured before built-in: what the
    /// other spellings of a name are matched against.
    denies: Vec<(List, String)>,
    /// Whether an exact entry holds a `:`, so may be a `server:tool`; without
    /// one no lookup needs the joined name.
    exact_joined: bool,
    /// Whether to log denied invocations.
    log_denied: bool,
    /// Each entry's keyed id, on a policy compiled with a rule key.
    ids: Option<Box<PolicyIds>>,
}

/// Which list an entry was configured in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    Allow,
    Deny,
    BuiltinDeny,
}

impl List {
    const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::BuiltinDeny => "builtin_deny",
        }
    }
}

/// One prefix entry: its list, the prefix with its star stripped, where it
/// was configured, and its id.
#[derive(Debug)]
struct PrefixEntry {
    list: List,
    prefix: String,
    at: usize,
    id: crate::security::rule_id::RuleId,
}

/// The ids of a keyed policy, kept beside the match sets: the sets decide,
/// these only name what decided. Exact patterns are looked up by name, as the
/// match sets look them up, and only the prefixes are scanned, as the match
/// sets scan them; `at` is the configured position, so a tie resolves to the
/// entry configured first.
#[derive(Debug)]
struct PolicyIds {
    /// Exact patterns by name: each name's entries across the lists.
    exact: std::collections::HashMap<String, Vec<(List, usize, crate::security::rule_id::RuleId)>>,
    prefixes: Vec<PrefixEntry>,
    default_action: crate::security::rule_id::RuleId,
}

impl ToolPolicy {
    /// The id of the entry of `list` that decides `tool`: an exact match
    /// before a prefix, a longer prefix before a shorter one, then configured
    /// order. `None` on a policy compiled without a key.
    fn deciding(
        &self,
        list: List,
        tool: &QualifiedTool<'_>,
    ) -> Option<&crate::security::rule_id::RuleId> {
        let ids = self.ids.as_deref()?;
        let joined = self.exact_joined.then(|| tool.joined());
        let exact = std::iter::once(tool.tool)
            .chain(joined)
            .filter_map(|name| ids.exact.get(name))
            .flatten()
            .filter(|(of, _, _)| *of == list)
            .min_by_key(|(_, at, _)| *at);
        if let Some((_, _, id)) = exact {
            return Some(id);
        }
        ids.prefixes
            .iter()
            .filter(|e| e.list == list && tool.starts_with(&e.prefix))
            .min_by_key(|e| (std::cmp::Reverse(e.prefix.len()), e.at))
            .map(|e| &e.id)
    }

    /// Compile a policy from configuration.
    #[must_use]
    pub fn from_config(config: &ToolPolicyConfig) -> Self {
        let mut deny_exact = HashSet::new();
        let mut deny_prefixes = Vec::new();
        let mut allow_exact = HashSet::new();
        let mut allow_prefixes = Vec::new();

        // Add default deny patterns if enabled
        if config.use_default_deny {
            for pattern in DEFAULT_DENIED_PATTERNS {
                deny_exact.insert((*pattern).to_string());
            }
        }

        // Add configured deny patterns
        for pattern in &config.deny {
            if let Some(prefix) = pattern.strip_suffix('*') {
                deny_prefixes.push(prefix.to_string());
            } else {
                deny_exact.insert(pattern.clone());
            }
        }

        // Add configured allow patterns
        for pattern in &config.allow {
            if let Some(prefix) = pattern.strip_suffix('*') {
                allow_prefixes.push(prefix.to_string());
            } else {
                allow_exact.insert(pattern.clone());
            }
        }

        let configured = config.deny.iter().map(|p| (List::Deny, p.clone()));
        let builtin = DEFAULT_DENIED_PATTERNS
            .iter()
            .filter(|_| config.use_default_deny)
            .map(|p| (List::BuiltinDeny, (*p).to_string()));

        Self {
            enabled: config.enabled,
            default_action: config.default_action,
            denies: configured.chain(builtin).collect(),
            exact_joined: allow_exact
                .iter()
                .chain(&deny_exact)
                .any(|p| p.contains(':')),
            allow_exact,
            allow_prefixes,
            deny_exact,
            deny_prefixes,
            log_denied: config.log_denied,
            ids: None,
        }
    }

    /// Check whether a tool invocation is allowed.
    ///
    /// Evaluation order:
    /// 1. If policy is disabled, always allow.
    /// 2. If tool is in explicit allow list, allow (takes precedence).
    /// 3. If tool is in deny list, deny.
    /// 4. Fall back to default action.
    ///
    /// # Errors
    ///
    /// Returns `Error::Protocol` if the tool is denied by policy.
    pub fn check(&self, server: &str, tool: &str) -> Result<()> {
        self.check_explained(server, tool)
            .map(|_| ())
            .map_err(|(error, _)| error)
    }

    /// The policy compiled with rule ids under `key`: the entry that decided a
    /// call can then be named in its decision record.
    #[must_use]
    pub(crate) fn from_config_keyed(
        config: &ToolPolicyConfig,
        key: &crate::security::rule_id::RuleKey,
    ) -> Self {
        let id = |list: &str, pattern: &str| {
            // invariant: a pair of strings always serialises.
            let bytes = serde_json::to_vec(&(list, pattern)).expect("a pair of strings serialises");
            crate::security::rule_id::RuleId::of("tool_policy", key, &bytes)
        };
        let mut exact: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
        let mut prefixes = Vec::new();
        let builtin = DEFAULT_DENIED_PATTERNS.iter().map(|p| (*p).to_string());
        let lists = config
            .allow
            .iter()
            .cloned()
            .map(|p| (List::Allow, p))
            .chain(config.deny.iter().cloned().map(|p| (List::Deny, p)))
            .chain(
                builtin
                    .filter(|_| config.use_default_deny)
                    .map(|p| (List::BuiltinDeny, p)),
            );
        for (at, (list, pattern)) in lists.enumerate() {
            // The pattern is hashed as written, before its star is stripped.
            let rule = id(list.name(), &pattern);
            match pattern.strip_suffix('*') {
                Some(prefix) => prefixes.push(PrefixEntry {
                    list,
                    prefix: prefix.to_string(),
                    at,
                    id: rule,
                }),
                None => exact.entry(pattern).or_default().push((list, at, rule)),
            }
        }
        let action = match config.default_action {
            PolicyAction::Allow => "allow",
            PolicyAction::Deny => "deny",
        };
        Self {
            ids: Some(Box::new(PolicyIds {
                exact,
                prefixes,
                default_action: id("default_action", action),
            })),
            ..Self::from_config(config)
        }
    }

    /// The id this policy gave the entry `pattern` of list `list` (`allow`,
    /// `deny` or `builtin_deny`), as written in the config. `None` on a policy
    /// compiled without a key, and for an entry this policy does not hold (a
    /// built-in deny while `use_default_deny` is off).
    pub(crate) fn entry_id(
        &self,
        list: &str,
        pattern: &str,
    ) -> Option<&crate::security::rule_id::RuleId> {
        let ids = self.ids.as_deref()?;
        // Looked up where `from_config_keyed` filed it: prefixes by their
        // stripped prefix, exact patterns by name.
        match pattern.strip_suffix('*') {
            Some(prefix) => ids
                .prefixes
                .iter()
                .find(|e| e.list.name() == list && e.prefix == prefix)
                .map(|e| &e.id),
            None => ids
                .exact
                .get(pattern)?
                .iter()
                .find(|(of, _, _)| of.name() == list)
                .map(|(_, _, id)| id),
        }
    }

    /// [`Self::check`], naming the entry that decided: an explicit allow on
    /// `Ok`, the refusing deny or default action on `Err`. Ids are present only
    /// on a policy compiled with [`Self::from_config_keyed`].
    pub(crate) fn check_explained(
        &self,
        server: &str,
        tool: &str,
    ) -> std::result::Result<
        Option<&crate::security::rule_id::RuleId>,
        (Error, Option<&crate::security::rule_id::RuleId>),
    > {
        if !self.enabled {
            return Ok(None);
        }
        let name = QualifiedTool::new(server, tool);
        // Check allow list first (takes precedence)
        if self.listed(&self.allow_exact, &self.allow_prefixes, &name) {
            return Ok(self.deciding(List::Allow, &name));
        }
        // Check deny list: a configured deny is named over a builtin one, and
        // an entry matching the name as written over one matching another
        // spelling of it.
        let denied = if self.listed(&self.deny_exact, &self.deny_prefixes, &name) {
            Some(
                self.deciding(List::Deny, &name)
                    .or_else(|| self.deciding(List::BuiltinDeny, &name)),
            )
        } else {
            self.respelled_deny(&name)
                .map(|(list, pattern)| self.entry_id(list.name(), pattern))
        };
        if let Some(id) = denied {
            if self.log_denied {
                tracing::warn!(
                    server = server,
                    tool = tool,
                    "Tool invocation denied by policy"
                );
            }
            return Err((
                Error::Protocol(format!(
                    "Tool '{tool}' on server '{server}' is blocked by security policy"
                )),
                id,
            ));
        }
        // Apply default action
        match self.default_action {
            PolicyAction::Allow => Ok(None),
            PolicyAction::Deny => {
                if self.log_denied {
                    tracing::warn!(
                        server = server,
                        tool = tool,
                        "Tool invocation denied by default policy"
                    );
                }
                Err((
                    Error::Protocol(format!(
                        "Tool '{tool}' on server '{server}' is not in the allow list"
                    )),
                    self.ids.as_deref().map(|ids| &ids.default_action),
                ))
            }
        }
    }

    /// The deny entry that names `tool` in another spelling, ranked as
    /// [`Self::deciding`] ranks them.
    fn respelled_deny(&self, tool: &QualifiedTool<'_>) -> Option<(List, &str)> {
        self.denies
            .iter()
            .filter(|(_, pattern)| tool.respelled_as(pattern))
            .min_by_key(|(list, pattern)| {
                let prefix = pattern.ends_with('*');
                let longest = prefix.then_some(std::cmp::Reverse(pattern.len()));
                (*list == List::BuiltinDeny, longest)
            })
            .map(|(list, pattern)| (*list, pattern.as_str()))
    }

    /// Whether one of this policy's lists holds `tool`, alone or joined.
    fn listed(
        &self,
        exact: &HashSet<String>,
        prefixes: &[String],
        tool: &QualifiedTool<'_>,
    ) -> bool {
        exact.contains(tool.tool)
            || (self.exact_joined && exact.contains(tool.joined()))
            || prefixes.iter().any(|prefix| tool.starts_with(prefix))
    }
}

impl Default for ToolPolicy {
    fn default() -> Self {
        Self::from_config(&ToolPolicyConfig::default())
    }
}

#[cfg(tp4)]
#[cfg(test)]
mod tests {
    use super::*;

    fn default_policy() -> ToolPolicy {
        ToolPolicy::default()
    }

    fn custom_policy(
        allow: &[&str],
        deny: &[&str],
        default: PolicyAction,
        use_defaults: bool,
    ) -> ToolPolicy {
        let config = ToolPolicyConfig {
            enabled: true,
            default_action: default,
            allow: allow.iter().map(|s| (*s).to_string()).collect(),
            deny: deny.iter().map(|s| (*s).to_string()).collect(),
            use_default_deny: use_defaults,
            log_denied: false,
        };
        ToolPolicy::from_config(&config)
    }

    // ── Default policy ────────────────────────────────────────────────

    #[test]
    fn default_policy_blocks_write_file() {
        let policy = default_policy();
        assert!(policy.check("server", "write_file").is_err());
    }

    #[test]
    fn default_policy_blocks_delete_file() {
        let policy = default_policy();
        assert!(policy.check("server", "delete_file").is_err());
    }

    #[test]
    fn default_policy_blocks_run_command() {
        let policy = default_policy();
        assert!(policy.check("server", "run_command").is_err());
    }

    #[test]
    fn default_policy_blocks_execute_command() {
        let policy = default_policy();
        assert!(policy.check("server", "execute_command").is_err());
    }

    #[test]
    fn default_policy_blocks_drop_table() {
        let policy = default_policy();
        assert!(policy.check("server", "drop_table").is_err());
    }

    #[test]
    fn default_policy_blocks_kill_process() {
        let policy = default_policy();
        assert!(policy.check("server", "kill_process").is_err());
    }

    #[test]
    fn default_policy_allows_read_file() {
        let policy = default_policy();
        assert!(policy.check("server", "read_file").is_ok());
    }

    #[test]
    fn default_policy_allows_search() {
        let policy = default_policy();
        assert!(policy.check("server", "search").is_ok());
    }

    #[test]
    fn default_policy_allows_list_directory() {
        let policy = default_policy();
        assert!(policy.check("server", "list_directory").is_ok());
    }

    // ── Allow overrides deny ──────────────────────────────────────────

    #[test]
    fn allow_overrides_default_deny() {
        let policy = custom_policy(&["write_file"], &[], PolicyAction::Allow, true);
        assert!(policy.check("server", "write_file").is_ok());
    }

    #[test]
    fn allow_overrides_explicit_deny() {
        let policy = custom_policy(&["my_tool"], &["my_tool"], PolicyAction::Allow, false);
        assert!(policy.check("server", "my_tool").is_ok());
    }

    // ── Prefix patterns ───────────────────────────────────────────────

    #[test]
    fn deny_prefix_pattern() {
        let policy = custom_policy(&[], &["dangerous_*"], PolicyAction::Allow, false);
        assert!(policy.check("server", "dangerous_operation").is_err());
        assert!(policy.check("server", "dangerous_write").is_err());
        assert!(policy.check("server", "safe_operation").is_ok());
    }

    #[test]
    fn allow_prefix_pattern() {
        let policy = custom_policy(&["safe_*"], &[], PolicyAction::Deny, false);
        assert!(policy.check("server", "safe_read").is_ok());
        assert!(policy.check("server", "safe_list").is_ok());
        assert!(policy.check("server", "unsafe_write").is_err());
    }

    // ── Qualified names (server:tool) ─────────────────────────────────

    #[test]
    fn allow_qualified_name() {
        let policy = custom_policy(&["filesystem:write_file"], &[], PolicyAction::Allow, true);
        // Qualified match overrides default deny
        assert!(policy.check("filesystem", "write_file").is_ok());
        // Different server still denied
        assert!(policy.check("other", "write_file").is_err());
    }

    #[test]
    fn deny_qualified_name() {
        let policy = custom_policy(&[], &["my_server:my_tool"], PolicyAction::Allow, false);
        assert!(policy.check("my_server", "my_tool").is_err());
        assert!(policy.check("other", "my_tool").is_ok());
    }

    // ── Default action ────────────────────────────────────────────────

    #[test]
    fn default_deny_blocks_unknown_tools() {
        let policy = custom_policy(&["known_tool"], &[], PolicyAction::Deny, false);
        assert!(policy.check("server", "known_tool").is_ok());
        assert!(policy.check("server", "unknown_tool").is_err());
    }

    #[test]
    fn default_allow_permits_unknown_tools() {
        let policy = custom_policy(&[], &[], PolicyAction::Allow, false);
        assert!(policy.check("server", "anything").is_ok());
    }

    // ── Disabled policy ───────────────────────────────────────────────

    #[test]
    fn disabled_policy_allows_everything() {
        let config = ToolPolicyConfig {
            enabled: false,
            ..Default::default()
        };
        let policy = ToolPolicy::from_config(&config);
        assert!(policy.check("server", "write_file").is_ok());
        assert!(policy.check("server", "drop_database").is_ok());
    }

    // ── Default deny disabled ─────────────────────────────────────────

    #[test]
    fn no_default_deny_allows_previously_blocked() {
        let policy = custom_policy(&[], &[], PolicyAction::Allow, false);
        assert!(policy.check("server", "write_file").is_ok());
        assert!(policy.check("server", "run_command").is_ok());
    }

    // ── Error messages ────────────────────────────────────────────────

    #[test]
    fn error_message_contains_tool_and_server() {
        let policy = default_policy();
        let err = policy.check("my_server", "write_file").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("write_file"));
        assert!(msg.contains("my_server"));
    }

    // ── All default deny patterns ─────────────────────────────────────

    #[test]
    fn all_default_deny_patterns_are_blocked() {
        let policy = default_policy();
        for pattern in DEFAULT_DENIED_PATTERNS {
            assert!(
                policy.check("server", pattern).is_err(),
                "Expected '{pattern}' to be blocked by default policy"
            );
        }
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "policy_rule_id_tests.rs"]
mod rule_id_tests;
