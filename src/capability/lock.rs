// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability lock format v1: one `{sha256, name}` entry per (root, relative
//! path), parsed from at most [`MAX_LOCK_BYTES`].

use std::collections::BTreeMap;

/// The most bytes a lock may hold. A constant, not a setting.
pub(crate) const MAX_LOCK_BYTES: u64 = 4 * 1024 * 1024;

/// One approved file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) sha256: String,
    pub(crate) name: String,
}

/// A parsed lock. Keys are the root as written in `gateway.yaml` and the path
/// below it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lock {
    entries: BTreeMap<(String, String), Entry>,
    /// Every name some entry holds: the names the lock reserves.
    names: std::collections::HashSet<String>,
}

/// Why bytes are not a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParseError(pub(crate) String);

impl Lock {
    pub(crate) fn get(&self, root: &str, relative: &str) -> Option<&Entry> {
        self.entries.get(&(root.to_owned(), relative.to_owned()))
    }

    /// Whether some entry holds `name`: it is reserved, whatever file now
    /// carries it, and whether or not that entry's file still exists.
    pub(crate) fn has_name(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every entry as `(root, relative path)`, in key order.
    pub(crate) fn listed(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .keys()
            .map(|(root, path)| (root.as_str(), path.as_str()))
    }

    /// The relative path of every entry, in key order.
    #[cfg(test)]
    pub(crate) fn paths(&self) -> Vec<String> {
        self.entries.keys().map(|(_, path)| path.clone()).collect()
    }
}

/// The file as written: a closed shape, so a typo or an old form is refused
/// rather than ignored.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    version: u32,
    roots: BTreeMap<String, BTreeMap<String, RawEntry>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    sha256: String,
    name: String,
}

/// Parse lock bytes. One bad entry makes the whole lock unparseable: a lock
/// that is only partly understood would approve less than its author wrote.
///
/// # Errors
///
/// The bytes are not a v1 lock, or exceed [`MAX_LOCK_BYTES`].
pub(crate) fn parse(bytes: &[u8]) -> Result<Lock, ParseError> {
    if bytes.len() as u64 > MAX_LOCK_BYTES {
        return Err(ParseError("over the size limit".to_owned()));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| ParseError(format!("not UTF-8: {e}")))?;
    let raw: Raw = crate::yaml::from_str(text).map_err(|e| ParseError(e.to_string()))?;
    if raw.version != 1 {
        return Err(ParseError(format!("unsupported version {}", raw.version)));
    }
    let mut entries = BTreeMap::new();
    for (root, files) in raw.roots {
        for (path, entry) in files {
            // A key names a file below its root: no empty, absolute or `..` form.
            let below_root = !path.is_empty()
                && std::path::Path::new(&path)
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)));
            if !below_root {
                return Err(ParseError(format!("{path}: not a path below its root")));
            }
            // Stored the way the loader looks a file up (`loader::relative_of`):
            // `/` separators and no `.` or empty step, or the entry never
            // matches the file it lists.
            let path = path
                .replace('\\', "/")
                .split('/')
                .filter(|step| !step.is_empty() && *step != ".")
                .collect::<Vec<_>>()
                .join("/");
            if path.is_empty() || path.split('/').any(|step| step == "..") {
                return Err(ParseError(format!("{path}: not a path below its root")));
            }
            let hex_ok =
                entry.sha256.len() == 64 && entry.sha256.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex_ok {
                return Err(ParseError(format!("{path}: sha256 is not 64 hex digits")));
            }
            if entry.name.trim().is_empty() {
                return Err(ParseError(format!("{path}: empty name")));
            }
            let sha256 = entry.sha256.to_ascii_lowercase();
            let entry = Entry {
                sha256,
                name: entry.name,
            };
            if entries
                .insert((root.clone(), path.clone()), entry)
                .is_some()
            {
                return Err(ParseError(format!("{path}: listed twice")));
            }
        }
    }
    let names = entries
        .values()
        .map(|entry: &Entry| entry.name.clone())
        .collect();
    Ok(Lock { entries, names })
}
