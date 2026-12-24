// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Continue's servers, the plain case only: `mcpServers` in `config.yaml` in
//! its global folder, and the `*.json` files directly in `mcpServers/` there.
//! Anything Continue can do beyond that (YAML blocks, nested folders, the
//! legacy `config.json`, credentials, request options) is named, not
//! imported; the person adds such a server in the gateway.

use std::path::{Path, PathBuf};

use serde_json::Value;
use tracing::warn;

use super::super::{DiscoveredServer, DiscoverySource};
use super::client_scan::Format;
use super::codex::{Reading, read_as_reference};
use crate::cli_support::shown;
use crate::{Error, Result};

/// Keys an entry may have to be imported.
const PLAIN: &[&str] = &["name", "command", "args", "env", "cwd", "url", "type"];

/// Continue's own words for the keys it knows beyond the plain ones: named
/// when they stop an import; any other key is "an unknown field".
const SCHEMA: &[&str] = &[
    "serverName",
    "faviconUrl",
    "connectionTimeout",
    "apiKey",
    "requestOptions",
    "headers",
    "uses",
];

/// The last part of a path: all a line shows of it.
fn base(path: &Path) -> String {
    let last = path.file_name().unwrap_or_default();
    last.to_string_lossy().into_owned()
}

/// What a scan reads in Continue's folder (`$CONTINUE_GLOBAL_DIR`, followed
/// under a test home only inside it, else `~/.continue`), and what it names
/// as present but not read.
pub(super) fn candidates() -> Vec<(PathBuf, Format)> {
    let folder = crate::home_dir::env_folder("CONTINUE_GLOBAL_DIR")
        .or_else(|| crate::home_dir::home_dir().map(|h| h.join(".continue")));
    let Some(folder) = folder else {
        return Vec::new();
    };
    let mut out = vec![(folder.join("config.yaml"), Format::ContinueYaml)];
    let legacy = folder.join("config.json");
    if legacy.exists() {
        out.push((legacy, Format::ContinueUnread));
    }
    let listing = std::fs::read_dir(folder.join("mcpServers"))
        .into_iter()
        .flatten();
    let mut inside: Vec<PathBuf> = listing.filter_map(|e| Some(e.ok()?.path())).collect();
    inside.sort();
    for file in inside {
        let format = match file.extension() {
            Some(ext) if ext == "json" && file.is_file() => Format::ContinueDropIn,
            _ => Format::ContinueUnread,
        };
        out.push((file, format));
    }
    out
}

/// Names a Continue file this reader leaves alone.
pub(super) fn unread(path: &Path) {
    warn!("Continue: {} is there and not read", shown(&base(path)));
}

fn unparsed() -> Error {
    Error::Config("Continue file did not parse".to_string())
}

/// The file's text; a failed read counts as a file that did not parse.
async fn body(path: &Path) -> Result<String> {
    tokio::fs::read_to_string(path)
        .await
        .map_err(|_| unparsed())
}

/// `config.yaml`: its servers, and whether its URL servers' requests carry
/// top-level `requestOptions`, which no URL server may then be imported under.
pub(super) async fn parse_yaml(path: &Path) -> Result<(Vec<DiscoveredServer>, bool)> {
    let doc: Value = crate::yaml::from_str(&body(path).await?).map_err(|_| unparsed())?;
    let options = doc.get("requestOptions").is_some_and(|o| !o.is_null());
    let list = match doc.get("mcpServers") {
        None | Some(Value::Null) => return Ok((Vec::new(), options)),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(unparsed()),
    };
    let mut found = Vec::new();
    for item in list {
        match item.get("name").and_then(Value::as_str) {
            Some(name) => found.extend(server(name, item, path)),
            // A hub block (`uses`) has no name; its value is never shown.
            None => warn!(
                "Continue: an entry with no name (a hub block?) in {} is not imported",
                shown(&base(path))
            ),
        }
    }
    Ok((found, options))
}

/// A JSON drop-in: `{"mcpServers": {...}}` as a whole, else the file is
/// named as one that did not parse.
pub(super) async fn parse_drop_in(path: &Path) -> Result<Vec<DiscoveredServer>> {
    let doc: Value = serde_json::from_str(&body(path).await?).map_err(|_| unparsed())?;
    let table = doc.get("mcpServers").and_then(Value::as_object);
    let servers = table.ok_or_else(unparsed)?.iter();
    Ok(servers.filter_map(|(n, e)| server(n, e, path)).collect())
}

/// Whether any string in `value`, at any depth, holds a template or a
/// reference the gateway would resolve.
fn holds_reference(value: &Value) -> bool {
    match value {
        Value::String(text) => read_as_reference(text),
        Value::Array(items) => items.iter().any(holds_reference),
        Value::Object(map) => map.values().any(holds_reference),
        _ => false,
    }
}

/// One entry as a find; `import_skip` says why it may not be imported.
fn server(name: &str, entry: &Value, path: &Path) -> Option<DiscoveredServer> {
    let fields = entry.as_object()?;
    let mut reading = Reading::default();
    for key in fields.keys().filter(|k| !PLAIN.contains(&k.as_str())) {
        let word = SCHEMA.iter().find(|w| **w == key.as_str());
        reading.need(word.unwrap_or(&"an unknown field").to_string());
    }
    let fits = match fields.get("type").map(Value::as_str) {
        None => true,
        Some(Some("stdio")) => fields.contains_key("command"),
        Some(Some("sse" | "streamable-http" | "http")) => fields.contains_key("url"),
        Some(_) => false,
    };
    if !fits {
        reading.need("type".to_string());
    }
    if holds_reference(entry) {
        reading.skip("value", "a value holds a template or reference".to_string());
    }
    let env = fields.get("env").and_then(Value::as_object);
    let is_path = |k: &String| k == "PATH" || (cfg!(windows) && k.eq_ignore_ascii_case("PATH"));
    if env.is_some_and(|vars| vars.keys().any(is_path)) {
        reading.skip("env", "env sets PATH".to_string());
    }
    let cwd = fields.get("cwd").and_then(Value::as_str);
    if cwd.is_some_and(|dir| Path::new(dir).is_relative()) {
        reading.need("cwd".to_string());
    }
    // Only the plain keys reach the conversion: an unknown key's own text is
    // never shown.
    let mut plain = fields.clone();
    plain.retain(|k, _| PLAIN.contains(&k.as_str()));
    let source = DiscoverySource::Continue;
    let mut found = super::super::client_entry::parse(name, &Value::Object(plain), &source, path)?;
    reading.finish(&mut found);
    Some(found)
}

/// Across Continue's files: under `requestOptions` in `config.yaml`, or when
/// it cannot be read, no URL server is imported; a name in two places is
/// imported from neither, and both files are named.
pub(super) fn settle(finds: &mut Vec<DiscoveredServer>, block_urls: bool) {
    let ours = |f: &DiscoveredServer| f.source == DiscoverySource::Continue;
    for find in finds.iter_mut().filter(|f| ours(f) && block_urls) {
        // A URL server is the one without a command.
        if find.metadata.command.is_none() {
            find.import_skip = Some("config.yaml sets requestOptions or cannot be read".into());
            find.uncarried.push("url".to_string());
        }
    }
    let origin = |f: &DiscoveredServer| f.metadata.config_path.as_deref().map(base);
    let mut i = 0;
    while i < finds.len() {
        let twin = |j: &usize| ours(&finds[*j]) && finds[*j].name == finds[i].name;
        let twins: Vec<usize> = (i + 1..finds.len()).filter(twin).collect();
        if ours(&finds[i]) && !twins.is_empty() {
            let mut files: Vec<String> = origin(&finds[i]).into_iter().collect();
            files.extend(twins.iter().filter_map(|&j| origin(&finds[j])));
            finds[i].import_skip = Some(format!("defined in {}", files.join(" and ")));
            finds[i].uncarried.push("name".to_string());
            for j in twins.into_iter().rev() {
                finds.remove(j);
            }
        }
        i += 1;
    }
}
