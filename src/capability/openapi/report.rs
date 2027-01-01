// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an import gives: the tools, and what gave none.
//!
//! Every route shows the same report. A reason is a fixed sentence of ours, and
//! text from the document is escaped here, once for all routes.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use tracing::warn;
use url::{Position, Url};

use super::generated::GeneratedCapability;
use super::servers::Address;
use crate::security::sanitize::redact_url_keep_path;

/// Most names shown for one reason. The log names every one.
const SHOWN: usize = 5;

/// The tools of one document, and what gave none.
#[derive(Debug)]
pub(crate) struct Converted {
    pub(crate) tools: Vec<GeneratedCapability>,
    pub(crate) not_imported: NotImported,
    pub(crate) servers: Servers,
    pub(crate) sign_in: SignInNotes,
    /// What an import by web address leaves out although it gives a tool, one
    /// line for each reason.
    #[cfg_attr(not(feature = "discovery"), allow(dead_code))]
    pub(crate) left_out: String,
    /// Scheme, host and port the document came from, when an address was
    /// joined to them: the same text from elsewhere gives other tools.
    #[cfg_attr(not(feature = "webui"), allow(dead_code))] // Only its digest needs it.
    pub(crate) joined_to: Option<String>,
}

/// The servers the tools call, one line each, with what the importer had to
/// choose. A default may be a stand-in, and only the user can know.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Servers(Vec<String>);

impl Servers {
    /// The document's server first, then those of single operations. Tools
    /// with a key can call the first with https, and the others without.
    pub(super) fn of<'a>(
        document: impl Iterator<Item = &'a Address>,
        own: impl Iterator<Item = &'a Address>,
    ) -> Self {
        let lines: BTreeSet<_> = document.map(line).collect();
        let mut lines: Vec<_> = lines.into_iter().collect();
        let mut seen: HashSet<_> = lines.iter().cloned().collect();
        let most = lines.len() + SHOWN;
        let mut more = 0_usize;
        for line in own.map(line) {
            if !seen.insert(line.clone()) {
                continue;
            }
            if lines.len() < most {
                lines.push(line);
            } else {
                more += 1;
            }
        }
        if more > 0 {
            lines.push(format!("and {more} more"));
        }
        Self(lines)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Where the tools call and with which sign-in, for whoever approves them
/// before there is a file to read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ServerAndKey {
    #[serde(default, skip_serializing_if = "Servers::is_empty")]
    servers: Servers,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sign_in: Vec<String>,
}

impl ServerAndKey {
    pub(crate) fn new(servers: &Servers, sign_in: &SignInNotes) -> Self {
        Self {
            servers: servers.clone(),
            sign_in: sign_in.lines("the output folder"),
        }
    }
}

impl fmt::Display for ServerAndKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.servers)?;
        self.sign_in
            .iter()
            .try_for_each(|line| writeln!(f, "{line}"))
    }
}

fn line(address: &Address) -> String {
    let (base, url) = (address.before("/"), &address.url);
    // A default can be the password.
    if !url.username().is_empty() || url.password().is_some() {
        let shown = redact_url_keep_path(base);
        let shown = shown.escape_debug();
        return format!("{shown} (user name and password not shown)");
    }
    let base = base.escape_debug();
    if address.choices.is_empty() {
        return base.to_string();
    }
    format!("{base} ({})", address.choices.join("; "))
}

impl fmt::Display for Servers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|line| writeln!(f, "Server: {line}"))
    }
}

/// What the user should know about the sign-ins of the tools. Names of schemes
/// and tools as they come; [`Self::lines`] escapes them.
#[derive(Debug, Default)]
pub(crate) struct SignInNotes {
    /// The scheme every tool got, because the document names none.
    silent: Option<String>,
    /// The variables to set for it; none when the user gave the key.
    variables: BTreeSet<String>,
    /// The schemes of such a document, when the gateway can do none of them.
    unsupported: BTreeSet<String>,
    /// The sign-ins the document asks for, each with what the user should know.
    asked: BTreeSet<String>,
    optional: BTreeSet<String>,
    keyless: BTreeSet<String>,
    own_keys: BTreeSet<String>,
    shortened: BTreeSet<String>,
    /// Tools whose document lists a `Host` header.
    without_host: BTreeSet<String>,
    admin_only: BTreeSet<String>,
    /// Tools whose call wants the header `Authorization` and does not send it.
    unauthorized: BTreeSet<String>,
    /// Those of them that would send a key the user gives.
    key_would_help: BTreeSet<String>,
    /// Tools whose calls are signed for Amazon, by region.
    signs: BTreeMap<String, BTreeSet<String>>,
    /// Tools that send the key the user gave, by the host they send it to.
    given: BTreeMap<String, BTreeSet<String>>,
}

impl SignInNotes {
    pub(super) fn silent(&mut self, scheme: &str, variable: Option<&str>) {
        self.silent.get_or_insert_with(|| scheme.to_string());
        self.variables.extend(variable.map(str::to_string));
    }

    pub(super) fn silent_and_unsupported<'a>(&mut self, schemes: impl Iterator<Item = &'a String>) {
        // Every tool of the document says the same.
        if self.unsupported.is_empty() {
            self.unsupported.extend(schemes.cloned());
        }
    }

    pub(super) fn chosen(&mut self, schemes: &str) {
        self.asked
            .insert(format!("{schemes:?} (the document offers several)"));
    }

    /// The one way a document leaves, without a key from the user.
    pub(super) fn needed(&mut self, schemes: &str, variables: &[String]) {
        let set = variables.join(" and ");
        self.asked.insert(format!("{schemes:?}; set {set}"));
    }

    pub(super) fn optional(&mut self, tool: &str) {
        self.optional.insert(tool.to_string());
    }

    pub(super) fn keyless(&mut self, tool: &str) {
        self.keyless.insert(tool.to_string());
    }

    pub(super) fn shortened(&mut self, tool: &str) {
        self.shortened.insert(tool.to_string());
    }

    pub(super) fn without_host(&mut self, tool: &str) {
        self.without_host.insert(tool.to_string());
    }

    pub(super) fn admin_only(&mut self, tool: &str) {
        self.admin_only.insert(tool.to_string());
    }

    pub(super) fn unauthorized(&mut self, tool: &str, key_would_help: bool) {
        self.unauthorized.insert(tool.to_string());
        if key_would_help {
            self.key_would_help.insert(tool.to_string());
        }
    }

    pub(super) fn signs(&mut self, tool: &str, region: &str) {
        let tools = self.signs.entry(region.to_string()).or_default();
        tools.insert(tool.to_string());
    }

    pub(super) fn given(&mut self, tool: &str, server: &Url) {
        let host = &server[Position::BeforeHost..Position::AfterPort];
        let tools = self.given.entry(host.to_string()).or_default();
        tools.insert(tool.to_string());
    }

    pub(super) fn own_keys(&mut self, tool: &str, why: &str, variables: &[String]) {
        let set = variables.join(" and ");
        self.own_keys
            .insert(format!("{tool} {why}, so your key is not used: set {set}"));
    }

    /// Drops what is said of a tool that is not among `tools`. Each of these
    /// lines starts with the tool's name, which has no space.
    pub(super) fn keep_only(&mut self, tools: &[GeneratedCapability]) {
        let names: HashSet<_> = tools.iter().map(|tool| tool.name.as_str()).collect();
        let exists = |line: &String| {
            line.split(' ')
                .next()
                .is_some_and(|name| names.contains(name))
        };
        for lines in [
            &mut self.optional,
            &mut self.keyless,
            &mut self.own_keys,
            &mut self.unauthorized,
            &mut self.key_would_help,
        ] {
            lines.retain(exists);
        }
        for groups in [&mut self.signs, &mut self.given] {
            groups.retain(|_, tools| {
                tools.retain(exists);
                !tools.is_empty()
            });
        }
    }

    /// A line for each region that calls are signed for. The document's default
    /// may not be the user's.
    fn regions(&self) -> impl Iterator<Item = String> {
        self.signs.iter().map(|(region, tools)| {
            let (sign, files) = if tools.len() == 1 {
                ("signs", "its file")
            } else {
                ("sign", "their files")
            };
            format!(
                "{} {sign} for the region {region}; to use another, change `base_url` and \
                 `scopes` in {files}",
                counted(tools.len(), "tool")
            )
        })
    }

    /// The line about calls that want the header `Authorization`.
    fn without_authorization(&self) -> Option<String> {
        if self.unauthorized.is_empty() {
            return None;
        }
        let send = if self.unauthorized.len() == 1 {
            "sends"
        } else {
            "send"
        };
        let mut line = format!(
            "The document asks for an Authorization header, and {} {send} none: {}",
            counted(self.unauthorized.len(), "tool"),
            listed(&self.unauthorized)
        );
        if !self.key_would_help.is_empty() {
            let whose = if self.key_would_help == self.unauthorized {
                "the calls need".to_string()
            } else {
                format!("{} need", listed(&self.key_would_help))
            };
            line = format!(
                "{line}. If {whose} a key, import again into an empty folder with \
                 `--auth-key env:NAME`"
            );
        }
        Some(line)
    }

    /// The line about tools whose document lists a `Host` header.
    fn hosts_left_out(&self) -> Option<String> {
        let leave = match self.without_host.len() {
            0 => return None,
            1 => "leaves",
            _ => "leave",
        };
        Some(format!(
            "{} {leave} out a `Host` header: {}; a call always goes to the server in the tool's \
             address",
            counted(self.without_host.len(), "tool"),
            listed(&self.without_host)
        ))
    }

    /// One line for each thing to know; none when there is nothing to say.
    /// `folder` is where the user finds the files.
    pub(crate) fn lines(&self, folder: &str) -> Vec<String> {
        // First, and also for a server the document names word for word: only
        // the user knows whether the key is meant for it.
        let hosts = self.given.keys();
        let mut lines: Vec<_> = hosts
            .map(|host| format!("The key goes to {host}"))
            .collect();
        if let Some(scheme) = &self.silent {
            let key = if self.variables.is_empty() {
                "sends the key you gave".to_string()
            } else {
                format!("asks for it: set {}", listed(&self.variables))
            };
            lines.push(format!(
                "The document never says which calls need its sign-in {scheme:?}, so every tool {key}"
            ));
        }
        if !self.unsupported.is_empty() {
            let names = self.unsupported.iter().take(SHOWN);
            let names: Vec<_> = names.map(|name| format!("{name:?}")).collect();
            lines.push(format!(
                "The document never says which calls need a sign-in, and what it declares is not \
                 supported ({}): the tools have no key",
                some_names(&names, self.unsupported.len())
            ));
        }
        let shown = self.asked.iter().take(SHOWN);
        lines.extend(shown.map(|line| format!("Sign-in: {line}")));
        if self.asked.len() > SHOWN {
            let more = counted(self.asked.len() - SHOWN, "more sign-in");
            lines.push(format!("and {more}"));
        }
        if !self.optional.is_empty() {
            let (have, them, files) = if self.optional.len() == 1 {
                ("has", "it", "its file")
            } else {
                ("have", "them", "their files")
            };
            lines.push(format!(
                "{} can be used with or without a sign-in and {have} no key: {}. To give {them} \
                 one, delete {files} in {folder} and run `mcp-gateway cap import` again with \
                 `--auth-key env:NAME`; an import never replaces a file",
                counted(self.optional.len(), "tool"),
                listed(&self.optional)
            ));
        }
        if !self.keyless.is_empty() {
            let stay = if self.keyless.len() == 1 {
                "stays"
            } else {
                "stay"
            };
            lines.push(format!(
                "{} {stay} without a key, because the document asks for none there or for one \
                 that is not supported: {}",
                counted(self.keyless.len(), "tool"),
                listed(&self.keyless)
            ));
        }
        lines.extend(self.regions());
        lines.extend(self.without_authorization());
        if !self.shortened.is_empty() {
            let have = if self.shortened.len() == 1 {
                "has"
            } else {
                "have"
            };
            lines.push(format!(
                "{} {have} a shortened input: {}; the parts left out take any value",
                counted(self.shortened.len(), "tool"),
                listed(&self.shortened)
            ));
        }
        lines.extend(self.hosts_left_out());
        if !self.admin_only.is_empty() {
            let (register, them) = if self.admin_only.len() == 1 {
                ("registers", "it")
            } else {
                ("register", "them")
            };
            lines.push(format!(
                "{} {register} an address with another service, so only an admin key can call \
                 {them}: {}",
                counted(self.admin_only.len(), "tool"),
                listed(&self.admin_only)
            ));
        }
        let shown = self.own_keys.iter().take(SHOWN);
        lines.extend(shown.map(|line| line.escape_debug().to_string()));
        if self.own_keys.len() > SHOWN {
            let more = self.own_keys.len() - SHOWN;
            let verb = if more == 1 { "does" } else { "do" };
            let more = counted(more, "more tool");
            lines.push(format!("and {more} that {verb} not use your key"));
        }
        lines
    }
}

fn listed(names: &BTreeSet<String>) -> String {
    let first = names.iter().take(SHOWN);
    let first: Vec<_> = first.map(|name| name.escape_debug().to_string()).collect();
    some_names(&first, names.len())
}

/// `1 tool`, `2 tools`.
pub(crate) fn counted(count: usize, thing: &str) -> String {
    let end = if count == 1 { "" } else { "s" };
    format!("{count} {thing}{end}")
}

/// What an import leaves out although it gives a tool: the operations whose
/// tool is there already, and how many are over the user's limit.
#[cfg(feature = "discovery")]
pub(crate) fn left_out(existing: &[String], over_limit: usize) -> String {
    let mut text = String::new();
    if !existing.is_empty() {
        let left = if existing.len() == 1 {
            "was left as it is"
        } else {
            "were left as they are"
        };
        text = format!(
            "{} already had a tool and {left}: {}\n",
            counted(existing.len(), "operation"),
            some_names(existing, existing.len())
        );
    }
    if over_limit > 0 {
        let was = if over_limit == 1 { "was" } else { "were" };
        let more = counted(over_limit, "more operation");
        text = format!("{text}{more} {was} left out by --max-endpoints\n");
    }
    text
}

/// The operations that gave no tool, by reason, and the paths nobody can read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct NotImported {
    total: usize,
    reasons: Vec<Group>,
    /// Told apart from the operations: what such a path holds is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unread_paths: Option<UnreadPaths>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Group {
    reason: Cow<'static, str>,
    count: usize,
    operations: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct UnreadPaths {
    count: usize,
    paths: Vec<String>,
}

impl NotImported {
    pub(super) fn skip(&mut self, reason: &'static str, method: &str, path: &str) {
        warn!(?path, %method, "Skipped an operation: {reason}");
        self.total += 1;
        let known = self.reasons.iter().position(|r| r.reason == reason);
        let at = known.unwrap_or_else(|| {
            self.reasons.push(Group {
                reason: reason.into(),
                count: 0,
                operations: Vec::new(),
            });
            self.reasons.len() - 1
        });
        let group = &mut self.reasons[at];
        group.count += 1;
        if group.operations.len() < SHOWN {
            let method = method.to_ascii_uppercase();
            group
                .operations
                .push(format!("{method} {}", path.escape_debug()));
        }
    }

    pub(super) fn skip_path(&mut self, path: &str) {
        let unread = self.unread_paths.get_or_insert_default();
        unread.count += 1;
        if unread.paths.len() < SHOWN {
            unread.paths.push(path.escape_debug().to_string());
        }
    }

    /// The most common reason first, then by its text.
    pub(super) fn sort(&mut self) {
        self.reasons
            .sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.reason.cmp(&b.reason)));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.total == 0 && self.unread_paths.is_none()
    }
}

/// The lines the command line prints; nothing when nothing was left out.
impl fmt::Display for NotImported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.total > 0 {
            writeln!(f, "Skipped {}:", counted(self.total, "operation"))?;
        }
        for Group {
            reason,
            count,
            operations,
        } in &self.reasons
        {
            writeln!(
                f,
                "  {count}: {reason} ({})",
                some_names(operations, *count)
            )?;
        }
        if let Some(UnreadPaths { count, paths }) = &self.unread_paths {
            let read = counted(*count, "path");
            writeln!(f, "Could not read {read}: {}", some_names(paths, *count))?;
        }
        Ok(())
    }
}

/// The first of `names`, as many as a line can hold, and how many of all
/// `count` are not among them.
pub(crate) fn some_names(names: &[String], count: usize) -> String {
    let first = &names[..names.len().min(SHOWN)];
    let list = first.join(", ");
    match count - first.len() {
        0 => list,
        more => format!("{list} and {more} more"),
    }
}
