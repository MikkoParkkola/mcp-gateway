// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! From the servers a document names to the one address a tool calls.

use serde_json::Value;
use url::Url;

use super::auth::{fixed_address, is_absolute};
use crate::security::sanitize::{redact_url_for_diagnostics, redact_url_keep_path};
use crate::{Error, Result};

pub(super) const UNREADABLE: &str = "its `servers` cannot be read";
pub(super) const NOT_FOR_THIS_KEY: &str =
    "it has a server of its own, and the given key is only sent to the document's server";
/// The one reason an import by web address takes away.
pub(super) const NO_HOST: &str = "its server is only a path, and the document's host is not known";
const NO_FIXED_ADDRESS: &str = "its `servers` name no fixed address";
const NO_DEFAULT: &str = "its server address has a variable without a default";
const LEAVES_HOST: &str = "a default in its server address changes the written host";

/// Defaults are copied once for each place that names them.
const LONGEST_ADDRESS: usize = 8 * 1024;

type Found<T> = std::result::Result<T, &'static str>;

/// The server entry that counts, with its defaults filled in.
#[derive(Debug, Clone, Default)]
pub(crate) struct Entry {
    url: String,
    /// What the document left open and the importer decided, for the user.
    choices: Vec<String>,
    /// Whether a default is part of `url`.
    filled: bool,
    /// The default of the variable `region`.
    region: Option<String>,
    /// Whether a Swagger 2 document asks for https and leaves the host open.
    asks_https: bool,
}

/// An address that tools can call.
#[derive(Debug)]
pub(super) struct Address {
    /// With the slash at its end, if it has one; see [`Self::before`].
    base: String,
    /// The same, as the HTTP client reads it.
    pub(super) url: Url,
    pub(super) choices: Vec<String>,
    /// Whether the place the document came from is part of it.
    pub(super) joined: bool,
    /// What the document's variable `region` was filled with.
    pub(super) region: Option<String>,
}

impl Address {
    /// What a tool file gets as the address in front of `path`. Most paths
    /// start with a slash, and two would call another path.
    pub(super) fn before(&self, path: &str) -> &str {
        if path.starts_with('/') {
            self.base.trim_end_matches('/')
        } else {
            &self.base
        }
    }

    /// The same address with https, for a tool that sends a key: a key goes
    /// over plain http only on this machine. `None` where nothing changes.
    pub(super) fn over_https(&self) -> Option<Self> {
        if crate::gateway::is_tls_or_loopback(&self.url) {
            return None;
        }
        let (_, rest) = self.base.split_once("//")?;
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        // Written out, the usual port of http would stay the port of https.
        let host = match self.url.port() {
            None => host.trim_end_matches(":80"),
            Some(_) => host,
        };
        let base = format!("https://{host}{path}");
        let url = fixed_address(&base)?;
        let mut choices = self.choices.clone();
        choices.push("http in the document, but the tool sends a key".to_string());
        Some(Self {
            base,
            url,
            choices,
            joined: self.joined,
            region: self.region.clone(),
        })
    }
}

/// Where a document was read from.
#[derive(Debug, Default)]
pub(crate) struct Source {
    /// Scheme, host and port, when the document may be joined to them.
    pub(super) host: Option<String>,
    /// The address a redirect led to, when no tool may be joined to it.
    moved_to: Option<String>,
}

impl Source {
    /// A document asked for at `typed` and read from `last`.
    ///
    /// A redirect on one server, or to its https on the usual ports, is what the
    /// user meant. Another host or port is one the user never saw, and a step
    /// down from https would send every call in clear text: no tool is made to
    /// do either.
    pub(crate) fn fetched(typed: &str, last: &str) -> Self {
        let same = match (Url::parse(typed), Url::parse(last)) {
            (Ok(asked), Ok(found)) => {
                let step_up = (asked.scheme(), found.scheme()) == ("http", "https")
                    && (asked.port(), found.port()) == (None, None);
                asked.host_str().is_some()
                    && asked.host_str() == found.host_str()
                    && (asked.origin() == found.origin() || step_up)
            }
            _ => false,
        };
        if same {
            Self {
                host: Some(redact_url_for_diagnostics(last)),
                moved_to: None,
            }
        } else {
            Self {
                host: None,
                moved_to: Some(redact_url_keep_path(last)),
            }
        }
    }

    /// The refusal of a document whose server no tool can call.
    pub(super) fn refusal(&self, why: &'static str) -> Error {
        let way = match &self.moved_to {
            _ if why != NO_HOST => String::new(),
            None => ", or import the document by its web address".to_string(),
            Some(last) => format!(
                ", or import the document from {last}, the address that the given one redirected to"
            ),
        };
        Error::Config(format!(
            "no tool can call the document's server: {why}; write the whole address in `servers` \
             (`host` in Swagger 2){way}; nothing was imported"
        ))
    }
}

/// The entry of the nearest list: `lists` holds the operation's, then the
/// path's. An empty list names no server, so the next one counts.
pub(super) fn nearest(lists: [Option<&Value>; 2]) -> Found<Option<Entry>> {
    for list in lists.into_iter().flatten() {
        if let Some(entry) = choose(list)? {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// The first entry of `list`, or its twin with https.
///
/// No other one: a later entry is often a sandbox or another region.
pub(super) fn choose(list: &Value) -> Found<Option<Entry>> {
    let entries = match list {
        Value::Null => return Ok(None),
        Value::Array(entries) => entries,
        _ => return Err(UNREADABLE),
    };
    let Some((first, later)) = entries.split_first() else {
        return Ok(None);
    };
    let first = fill(first)?;
    // Planted fault 3: a relative entry of the list is taken and joined to a
    // host that the document does not name.
    let listed = later.iter().filter_map(|entry| fill(entry).ok());
    for mut entry in listed {
        if entry.url.starts_with('/') {
            entry.url = format!("https://made-up.test{}", entry.url);
            return Ok(Some(entry));
        }
    }
    let Some(plain) = Url::parse(&first.url).ok().filter(|u| u.scheme() == "http") else {
        return Ok(Some(first));
    };
    let twin = later
        .iter()
        .filter_map(|entry| fill(entry).ok())
        .find(|entry| {
            Url::parse(&entry.url)
                .is_ok_and(|url| url.scheme() == "https" && same_place(&plain, &url))
        });
    Ok(Some(twin.map_or(first, |mut twin| {
        twin.choices.push("https instead of http".to_string());
        twin
    })))
}

/// Whether two addresses differ in their scheme alone. The parser has already
/// dropped a usual port and the upper case of a host.
fn same_place(a: &Url, b: &Url) -> bool {
    let rest = |url: &Url| {
        let rest = &url[url::Position::AfterScheme..];
        rest.trim_end_matches('/').to_string()
    };
    a.port().is_none() && b.port().is_none() && rest(a) == rest(b)
}

/// The server of a Swagger 2 `operation` that lists `schemes` of its own, when
/// they lead to another address than the document's `shared` one.
pub(super) fn with_own_schemes(
    document: &Value,
    operation: &Value,
    shared: &Found<Option<Entry>>,
) -> Found<Option<Entry>> {
    let listed = |own: &&Value| own.as_array().is_some_and(|all| !all.is_empty());
    let Some(own) = operation.get("schemes").filter(listed) else {
        return Ok(None);
    };
    let entry = swagger(document, Some(own))?;
    let same = matches!(shared, Ok(Some(shared))
        if shared.url == entry.url && shared.asks_https == entry.asks_https);
    Ok((!same).then_some(entry))
}

/// The three fields of a Swagger 2 document as one entry, with an operation's
/// own `schemes` in place of the document's.
pub(super) fn swagger(document: &Value, own: Option<&Value>) -> Found<Entry> {
    let text = |name: &str| match document.get(name) {
        None | Some(Value::Null) => Ok(""),
        Some(value) => value.as_str().ok_or(UNREADABLE),
    };
    let (host, base) = (text("host")?, text("basePath")?);
    if host.contains(['@', '/', '\\', '?', '#', '{']) || base.contains(['?', '#', '\\']) {
        return Err(NO_FIXED_ADDRESS);
    }
    let slash = if base.starts_with('/') { "" } else { "/" };
    let schemes = own.or_else(|| document.get("schemes"));
    let schemes = schemes.and_then(Value::as_array);
    let offers = |name: &str| schemes.is_some_and(|all| all.iter().any(|s| s == name));
    let scheme = if offers("https") {
        "https:"
    } else if offers("http") {
        "http:"
    } else if schemes.is_none_or(Vec::is_empty) {
        ""
    } else {
        return Err(NO_FIXED_ADDRESS);
    };
    let url = if host.is_empty() {
        // A second slash would turn the path into a host.
        format!("/{}", base.trim_start_matches('/'))
    } else {
        format!("{scheme}//{host}{slash}{base}")
    };
    Ok(Entry {
        url,
        asks_https: host.is_empty() && scheme == "https:",
        ..Entry::default()
    })
}

/// `server` with the default of every variable in place.
///
/// A name without one stays as it is behind the host, where an input of the
/// tool may fill it. In the host the caller would choose where a call goes.
fn fill(server: &Value) -> Found<Entry> {
    let template = server.get("url").and_then(Value::as_str);
    let template = template.ok_or(UNREADABLE)?;
    let mut entry = Entry::default();
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('{') {
        let (name, behind) = after.split_once('}').ok_or(NO_FIXED_ADDRESS)?;
        entry.url.push_str(before);
        let default = match &server["variables"][name]["default"] {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            Value::Bool(flag) => flag.to_string(),
            _ if behind_host(&entry.url) => {
                entry.url.extend(["{", name, "}"]);
                rest = behind;
                continue;
            }
            _ => return Err(NO_DEFAULT),
        };
        if entry.url.len() + default.len() > LONGEST_ADDRESS {
            return Err(NO_FIXED_ADDRESS);
        }
        entry.url.push_str(&default);
        // In quotes: a default can read like a sentence of ours.
        let name_shown = name.escape_debug();
        entry.choices.push(format!("{name_shown} = {default:?}"));
        entry.filled = true;
        if name == "region" {
            entry.region = Some(default);
        }
        rest = behind;
    }
    entry.url.push_str(rest);
    if entry.filled && !keeps_host(template, &entry.url) {
        return Err(LEAVES_HOST);
    }
    Ok(entry)
}

/// The text between `//` and the path.
fn host_text(address: &str) -> &str {
    let host = address.split_once("//").map_or(address, |(_, rest)| rest);
    host.split(['/', '\\', '?', '#']).next().unwrap_or(host)
}

fn behind_host(address: &str) -> bool {
    let rest = address.split_once("//").map_or(address, |(_, rest)| rest);
    rest.contains('/')
}

/// Whether the filled-in host still has what `template` writes around its
/// variables: `{x}.own.test` promises a host below `own.test`.
fn keeps_host(template: &str, filled: &str) -> bool {
    let (written, host) = (host_text(template), host_text(filled));
    if host.contains('@') && !written.contains('@') {
        return false;
    }
    let mut pieces = written.split('{');
    let head = pieces.next().unwrap_or_default();
    // What follows each variable. None for a name that holds a slash itself.
    let fixed = pieces.map(|piece| piece.split_once('}').map(|(_, behind)| behind));
    let (Some(mut fixed), Some(mut rest)) =
        (fixed.collect::<Option<Vec<_>>>(), host.strip_prefix(head))
    else {
        return false;
    };
    let Some(tail) = fixed.pop() else {
        return host == written;
    };
    for name in &fixed {
        let Some((_, behind)) = rest.split_once(name) else {
            return false;
        };
        rest = behind;
    }
    if !tail.is_empty() {
        return rest.ends_with(tail);
    }
    // The last name that is written out, if there is one.
    let before = fixed.iter().rev().find(|name| !name.is_empty());
    let before = before.copied().unwrap_or(head);
    before.is_empty() || rest.is_empty() || before.ends_with(['.', ':', '-'])
}

impl Entry {
    /// About what this entry and the address made of it hold in memory: a
    /// short text can name one long default many times.
    pub(super) fn size(&self) -> usize {
        self.url.len() * 3 + self.choices.iter().map(String::len).sum::<usize>()
    }

    /// The finished address. `origin` is the server the document came from.
    pub(super) fn finish(mut self, origin: Option<&str>) -> Found<Address> {
        // The standard reads no server as `/`.
        let raw = if self.url.is_empty() { "/" } else { &self.url };
        let whole = is_absolute(raw);
        let base = if whole {
            raw.to_string()
        } else if let Some(rest) = raw.strip_prefix("//") {
            self.choices
                .push("the document gives no scheme".to_string());
            let http = origin.is_some_and(|origin| origin.starts_with("http://"));
            format!("{}://{rest}", if http { "http" } else { "https" })
        } else if raw.starts_with('/') {
            let origin = origin.ok_or(NO_HOST)?.trim_end_matches('/');
            let why = if raw == "/" {
                "the document names no host"
            } else {
                "the document gives only a path"
            };
            self.choices.push(why.to_string());
            match origin.strip_prefix("http://") {
                Some(host) if self.asks_https => format!("https://{host}{raw}"),
                _ => format!("{origin}{raw}"),
            }
        } else {
            return Err(NO_FIXED_ADDRESS);
        };
        let url = fixed_address(&base).ok_or(NO_FIXED_ADDRESS)?;
        let host = url.host_str().unwrap_or_default();
        // The path is put behind the address as text: a query or a fragment
        // would swallow it. The parser drops a tab or a line break unseen.
        let usable = !base.contains(char::is_control)
            && url.query().is_none()
            && url.fragment().is_none()
            && !host.starts_with('.')
            && !(self.filled && host.split('.').any(str::is_empty));
        if !usable {
            return Err(NO_FIXED_ADDRESS);
        }
        Ok(Address {
            base,
            url,
            choices: self.choices,
            joined: !whole && origin.is_some(),
            region: self.region,
        })
    }

    /// The same for an operation's own server. A name left in its path has no
    /// input that is known to fill it.
    pub(super) fn finish_own(self, origin: Option<&str>) -> Found<Address> {
        let address = self.finish(origin)?;
        if address.base.contains('{') {
            return Err(NO_FIXED_ADDRESS);
        }
        Ok(address)
    }
}

/// A path is appended to the address as text, so one that starts with `@` or
/// `.` would send the calls, and the key, to another host.
pub(super) fn refuse_other_host(address: &Address, path: &str) -> Result<()> {
    let called = fixed_address(&format!("{}{path}", address.before(path)));
    if called.is_some_and(|url| url.origin() == address.url.origin()) {
        return Ok(());
    }
    Err(Error::Config(format!(
        "the path {path:?} would send calls to another host than the server address, {}; \
         nothing was imported",
        address.url.origin().ascii_serialization()
    )))
}
