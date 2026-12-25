// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What any of the eight gateways is, in one form: servers, the people who
//! may call them, and everything that has no counterpart.

use std::collections::{BTreeMap, BTreeSet};

use crate::expr::Expr;
use crate::values::Template;

/// A gateway this crate can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Product {
    /// Docker MCP Gateway.
    Docker,
    /// `MetaMCP`.
    MetaMcp,
    /// `ContextForge`.
    ContextForge,
    /// `LiteLLM`.
    LiteLlm,
    /// agentgateway.
    AgentGateway,
    /// Obot.
    Obot,
    /// Kong AI Gateway.
    Kong,
    /// Portkey.
    Portkey,
}

impl Product {
    /// Every product, in the order help lists them.
    pub const ALL: [Self; 8] = [
        Self::Docker,
        Self::MetaMcp,
        Self::ContextForge,
        Self::LiteLlm,
        Self::AgentGateway,
        Self::Obot,
        Self::Kong,
        Self::Portkey,
    ];

    /// The word a person types.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::MetaMcp => "metamcp",
            Self::ContextForge => "contextforge",
            Self::LiteLlm => "litellm",
            Self::AgentGateway => "agentgateway",
            Self::Obot => "obot",
            Self::Kong => "kong",
            Self::Portkey => "portkey",
        }
    }

    /// The product's own name.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Docker => "Docker MCP Gateway",
            Self::MetaMcp => "MetaMCP",
            Self::ContextForge => "ContextForge",
            Self::LiteLlm => "LiteLLM",
            Self::AgentGateway => "agentgateway",
            Self::Obot => "Obot",
            Self::Kong => "Kong AI Gateway",
            Self::Portkey => "Portkey",
        }
    }

    /// The product a typed word names.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.id() == id)
    }
}

/// How the gateway reaches a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// A program on this machine: its argument list, program first.
    Stdio {
        /// Program and arguments.
        argv: Vec<Template>,
        /// Working directory.
        cwd: Option<String>,
    },
    /// An address.
    Http {
        /// The address.
        url: Template,
        /// `Some(false)` is the older SSE transport; `None` lets the gateway
        /// find out.
        streamable: Option<bool>,
    },
}

/// One MCP server of the old gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// The key rules refer to it by; unique in one [`OldGateway`].
    pub id: String,
    /// Its name as a person knows it.
    pub name: String,
    /// What it is for.
    pub description: String,
    /// Where it was read: file and entry.
    pub at: String,
    /// How it is reached.
    pub transport: Transport,
    /// Environment of a stdio server.
    pub env: BTreeMap<String, Template>,
    /// Headers sent to an http server.
    pub headers: BTreeMap<String, Template>,
    /// Seconds one call may take.
    pub timeout_secs: Option<u64>,
    /// Whether people sign in to it themselves with OAuth.
    pub oauth: Option<OAuth>,
    /// Whether the old gateway had it on.
    pub enabled: bool,
    /// The rule that holds for every caller of this server.
    pub rule: Expr,
    /// The tools it was known to have, by its own names.
    pub tools: BTreeSet<String>,
    /// Why it must stay off after the move, though it is written down.
    pub keep_off: Vec<String>,
}

impl Server {
    /// A server that is on, with no rule and nothing else set.
    pub fn new(id: impl Into<String>, name: impl Into<String>, transport: Transport) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            at: String::new(),
            transport,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
            timeout_secs: None,
            oauth: None,
            enabled: true,
            rule: Expr::Always,
            tools: BTreeSet::new(),
            keep_off: Vec::new(),
        }
    }
}

/// OAuth settings of a server.
// ci-allow-secret-debug: a Template prints a secret as Secret(..)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuth {
    /// Scopes to ask for.
    pub scopes: Vec<String>,
    /// A registered client.
    pub client_id: Option<Template>,
    /// Its secret.
    pub client_secret: Option<Template>,
}

/// How a person proves who they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// An API key whose SHA-256 is this, 64 lowercase hex digits. The key
    /// itself keeps working and is never written anywhere.
    KeyDigest(String),
    /// A key the old gateway's files do not hold, or that must not be reused;
    /// the text says why.
    NeedsNewKey(String),
    /// A sign-in at an identity provider.
    SignIn {
        /// The provider; `None` when the old files do not name it.
        issuer: Option<String>,
        /// Which of its users.
        who: Who,
    },
}

/// Which users of an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Who {
    /// One address.
    Email(String),
    /// Members of a group.
    Group(String),
    /// Everyone who can sign in.
    Everyone,
}

/// A person, team credential or group the old gateway let in.
#[derive(Debug, Clone, PartialEq)]
pub struct Person {
    /// The name shown and, for a key, written.
    pub name: String,
    /// Where it was read: file and entry.
    pub at: String,
    /// How they prove who they are.
    pub proof: Proof,
    /// The tools of each server they may call, by server id. A server that is
    /// absent is out of reach.
    pub access: BTreeMap<String, Expr>,
    /// Calls per minute; 0 is never written, since it means no limit here.
    pub per_minute: Option<u32>,
    /// US dollars a day.
    pub per_day_usd: Option<f64>,
    /// When the credential ends, RFC 3339.
    pub expires_at: Option<String>,
}

impl Person {
    /// A person with no access and no limits.
    pub fn new(name: impl Into<String>, proof: Proof) -> Self {
        Self {
            name: name.into(),
            at: String::new(),
            proof,
            access: BTreeMap::new(),
            per_minute: None,
            per_day_usd: None,
            expires_at: None,
        }
    }

    /// Add `rule` to what they may call on `server`.
    pub fn grant(&mut self, server: &str, rule: Expr) {
        let had = self.access.remove(server).unwrap_or(Expr::Never);
        self.access
            .insert(server.to_owned(), Expr::any([had, rule]));
    }
}

/// What became of something that is not carried as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fate {
    /// Not carried; the report says what to do instead.
    NotCarried,
    /// Carried, and stricter than before.
    Stricter,
    /// Carried once a person supplies something.
    NeedsYou,
    /// Carried under another name, or otherwise changed without loss.
    Changed,
    /// Outside what mcp-gateway does (model routing and the like).
    ByDesign,
}

impl Fate {
    /// The word in the report.
    pub const fn word(self) -> &'static str {
        match self {
            Self::NotCarried => "not carried",
            Self::Stricter => "stricter",
            Self::NeedsYou => "needs you",
            Self::Changed => "changed",
            Self::ByDesign => "not carried, by design",
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Note {
    /// What became of it.
    pub fate: Fate,
    /// The thing, as the old files name it.
    pub what: String,
    /// Why.
    pub why: String,
    /// What a person can do.
    pub todo: String,
}

impl Note {
    /// A line of the report.
    pub fn new(
        fate: Fate,
        what: impl Into<String>,
        why: impl Into<String>,
        todo: impl Into<String>,
    ) -> Self {
        Self {
            fate,
            what: what.into(),
            why: why.into(),
            todo: todo.into(),
        }
    }
}

/// Everything read from the old gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct OldGateway {
    /// Which one.
    pub product: Product,
    /// The version of its format, when the files say it.
    pub version: Option<String>,
    /// Its servers.
    pub servers: Vec<Server>,
    /// Its people.
    pub people: Vec<Person>,
    /// What anyone could call with no proof at all, by server id.
    pub open: BTreeMap<String, Expr>,
    /// Prices of tools, US dollars a call, by server id and tool.
    pub prices: BTreeMap<(String, String), f64>,
    /// Everything not carried as it was.
    pub notes: Vec<Note>,
    /// Servers the files hold that no backend can stand for.
    pub servers_left: usize,
    /// Access rules the files hold that could not become part of the model.
    pub rules_left: usize,
}

impl OldGateway {
    /// An empty gateway of `product`.
    pub fn new(product: Product) -> Self {
        Self {
            product,
            version: None,
            servers: Vec::new(),
            people: Vec::new(),
            open: BTreeMap::new(),
            prices: BTreeMap::new(),
            notes: Vec::new(),
            servers_left: 0,
            rules_left: 0,
        }
    }

    /// Add a report line.
    pub fn note(
        &mut self,
        fate: Fate,
        what: impl Into<String>,
        why: impl Into<String>,
        todo: impl Into<String>,
    ) {
        self.notes.push(Note::new(fate, what, why, todo));
    }

    /// The server with `id`.
    pub fn server(&self, id: &str) -> Option<&Server> {
        self.servers.iter().find(|s| s.id == id)
    }
}
