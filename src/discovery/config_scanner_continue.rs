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
use super::client_scan::{Format, shown_file_name as base};
use super::codex::{Reading, read_as_reference, same_env_name};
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
    let drop_ins = folder.join("mcpServers");
    let listing = match std::fs::read_dir(&drop_ins) {
        Ok(listing) => listing,
        // Only a missing folder is empty; one that cannot be listed is named.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        Err(_) => {
            out.push((drop_ins, Format::ContinueUnread));
            return out;
        }
    };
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

/// What one Continue file gave: its finds, and every server name it holds,
/// a dropped entry's too, so a name in two files is caught either way.
pub(super) type Read = (Vec<DiscoveredServer>, Vec<String>);

/// `config.yaml`: what it gave, and whether it sets top-level
/// `requestOptions`, under which no URL server may be imported.
pub(super) async fn parse_yaml(path: &Path) -> Result<(Read, bool)> {
    let text = body(path).await?;
    let blank = |line: &str| line.trim().is_empty() || line.trim_start().starts_with('#');
    if text.lines().all(blank) {
        return Ok(((Vec::new(), Vec::new()), false));
    }
    let doc: Value = crate::yaml::from_str(&text).map_err(|_| unparsed())?;
    let root = match &doc {
        Value::Object(root) => root,
        // Empty, or comments only: a mapping without keys, not a broken file.
        Value::Null => return Ok(((Vec::new(), Vec::new()), false)),
        _ => return Err(unparsed()),
    };
    let options = root.get("requestOptions").is_some_and(|o| !o.is_null());
    let list = match root.get("mcpServers") {
        None | Some(Value::Null) => return Ok(((Vec::new(), Vec::new()), options)),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(unparsed()),
    };
    let (mut found, mut names) = (Vec::new(), Vec::new());
    for item in list {
        match item.get("name").and_then(Value::as_str) {
            Some(name) => {
                names.push(name.to_string());
                found.extend(server(name, item, path));
            }
            // A hub block (`uses`) has no name; its value is never shown.
            None => warn!(
                "Continue: an entry with no name (a hub block?) in {} is not imported",
                shown(&base(path))
            ),
        }
    }
    Ok(((found, names), options))
}

/// A JSON drop-in. Only `{"mcpServers": {...}}` with nothing beside it and
/// an object for every entry is the plain case; any other file is named and
/// nothing in it is imported.
pub(super) async fn parse_drop_in(path: &Path) -> Result<Read> {
    let doc: Value = serde_json::from_str(&body(path).await?).map_err(|_| unparsed())?;
    let table = doc
        .as_object()
        .filter(|root| root.len() == 1)
        .and_then(|root| root.get("mcpServers"))
        .and_then(Value::as_object)
        .filter(|table| table.values().all(Value::is_object));
    let Some(table) = table else {
        warn!(
            "Continue: {} is outside the plain case; not read",
            shown(&base(path))
        );
        return Ok((Vec::new(), Vec::new()));
    };
    let found = table
        .iter()
        .filter_map(|(n, e)| server(n, e, path))
        .collect();
    Ok((found, table.keys().cloned().collect()))
}

/// Whether any key or string in `value`, at any depth, holds a template or
/// a reference the gateway would resolve.
fn holds_reference(value: &Value) -> bool {
    match value {
        Value::String(text) => read_as_reference(text),
        Value::Array(items) => items.iter().any(holds_reference),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| read_as_reference(key) || holds_reference(item)),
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
    if read_as_reference(name) || holds_reference(entry) {
        reading.skip("value", "a value holds a template or reference".to_string());
    }
    let env = fields.get("env").and_then(Value::as_object);
    if env.is_some_and(|vars| vars.keys().any(|k| same_env_name(k, "PATH"))) {
        reading.skip("env", "env sets PATH".to_string());
    }
    let cwd = fields.get("cwd").and_then(Value::as_str);
    if cwd.is_some_and(|dir| Path::new(dir).is_relative()) {
        reading.need("cwd".to_string());
    }
    // Without a folder of its own, Continue runs a command from the open
    // workspace: a relative program path, or an argument naming a file there.
    let command = fields.get("command").and_then(Value::as_str);
    let relative_program =
        command.is_some_and(|c| c.contains(['/', '\\']) && Path::new(c).is_relative());
    let args = fields.get("args").and_then(Value::as_array);
    let relative_arg = args
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(names_a_workspace_file);
    if cwd.is_none() && (relative_program || relative_arg) {
        reading.skip(
            "command",
            "runs relative to the Continue workspace".to_string(),
        );
    }
    // Only the plain keys reach the conversion: an unknown key's own text is
    // never shown.
    let mut plain = fields.clone();
    plain.retain(|k, _| PLAIN.contains(&k.as_str()));
    let source = DiscoverySource::Continue;
    let Some(mut found) =
        super::super::client_entry::parse(name, &Value::Object(plain), &source, path)
    else {
        warn!(
            "Continue: skipped {} in {}: neither a usable command nor a url",
            shown(name),
            shown(&base(path))
        );
        return None;
    };
    reading.finish(&mut found);
    Some(found)
}

/// Script and config file endings: a relative argument with one names a file
/// in the folder the command starts in.
const FILE_ENDINGS: [&str; 12] = [
    "js", "mjs", "cjs", "ts", "mts", "py", "rb", "sh", "json", "yaml", "yml", "toml",
];

/// Whether an argument, or the part after `=` in one (for a `-` flag, that
/// part alone), names the folder the command starts in or a file under it:
/// it is `.` or `..`, starts with `./` or `../` (either slash), or is a
/// relative path, not a URL, ending in a script or config ending. A slash
/// alone is no sign: `org/name` is a name, and `@scope/...` a package.
fn names_a_workspace_file(arg: &str) -> bool {
    // A flag's value alone counts: `--config=/opt/x.json` names an absolute file.
    let parts = match arg.split_once('=') {
        Some((flag, value)) if flag.starts_with('-') => [Some(value), None],
        Some((_, value)) => [Some(arg), Some(value)],
        None => [Some(arg), None],
    };
    parts.into_iter().flatten().any(|part| {
        // `@scope/x` is a package; `.` and `..` are the workspace itself.
        if part.starts_with('@') {
            return false;
        }
        let dotted = part == "."
            || part == ".."
            || ["./", "../", ".\\", "..\\"]
                .iter()
                .any(|start| part.starts_with(start));
        let file = Path::new(part);
        let script = !part.contains("://")
            && file.is_relative()
            && file
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| FILE_ENDINGS.contains(&e.to_ascii_lowercase().as_str()));
        dotted || script
    })
}

/// Across Continue's files: while `config.yaml` is not read cleanly or sets
/// `requestOptions`, no URL server is imported; a name held twice (`names`:
/// each name with its file, dropped entries included) is imported from
/// neither, and the files are named.
pub(super) fn settle(
    finds: &mut Vec<DiscoveredServer>,
    block_urls: bool,
    names: &[(String, String)],
) {
    let ours = |f: &DiscoveredServer| f.source == DiscoverySource::Continue;
    for find in finds.iter_mut().filter(|f| ours(f) && block_urls) {
        // A URL server is the one without a command.
        if find.metadata.command.is_none() {
            find.import_skip =
                Some("config.yaml is not read cleanly or sets requestOptions".into());
            find.uncarried.push("url".to_string());
        }
    }
    let mut seen: Vec<String> = Vec::new();
    finds.retain_mut(|find| {
        if !ours(find) {
            return true;
        }
        let files: Vec<&str> = names
            .iter()
            .filter(|(n, _)| *n == find.name)
            .map(|(_, f)| f.as_str())
            .collect();
        if files.len() < 2 {
            return true;
        }
        if seen.contains(&find.name) {
            return false;
        }
        seen.push(find.name.clone());
        find.import_skip = Some(format!("defined in {}", files.join(" and ")));
        find.uncarried.push("name".to_string());
        true
    });
}
