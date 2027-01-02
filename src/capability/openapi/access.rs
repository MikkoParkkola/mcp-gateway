// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The setting of an imported API: read only, or read and write.
//!
//! The setting is the file name. A tool that can change data and is off is
//! saved as `NAME.yaml.off`, which no gateway loads, older ones included. So
//! nothing else has to be kept, and nothing can disagree with it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{fs, io};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::generated::GeneratedCapability;
use super::names;
use super::report::{counted, some_names};
use crate::fs_lock::ExclusiveFileLock;
use crate::security::sanitize::redact_url_keep_path;
use crate::yaml::double_quoted;

const OFF: &str = ".off";

/// Held while tool files are written or renamed. No gateway loads a name that
/// starts with a dot.
const LOCK: &str = ".import.lock";

/// Whether the tools of an imported API that can change data are on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    /// Only tools that read are on
    #[default]
    ReadOnly,
    /// Tools that can change data are on too
    ReadWrite,
}

impl Access {
    /// As a sentence says it.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::ReadOnly => "read only",
            Self::ReadWrite => "read and write",
        }
    }

    /// As the command line takes it.
    pub(crate) fn value(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::ReadWrite => "read-write",
        }
    }

    fn state(self) -> &'static str {
        match self {
            Self::ReadOnly => "off",
            Self::ReadWrite => "on",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::ReadOnly => Self::ReadWrite,
            Self::ReadWrite => Self::ReadOnly,
        }
    }
}

/// Whether a call with `method` only reads. What may be cached is another
/// question: that is GET and HEAD alone.
pub(crate) fn is_safe_method(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS", "QUERY"]
        .iter()
        .any(|safe| safe.eq_ignore_ascii_case(method))
}

/// Why the gateway would not load `tool`.
pub(crate) fn refusal(tool: &GeneratedCapability) -> Option<&'static str> {
    tool.loaded().err()
}

/// The names that the file of the tool `name` can have, on or off.
fn file_names(name: &str) -> [String; 4] {
    ["yaml", "yml", "yaml.off", "yml.off"].map(|end| format!("{name}.{end}"))
}

/// The file in `dir` that has the tool `name`, on or off.
pub(crate) fn held_by(dir: &Path, name: &str) -> Option<String> {
    file_names(name)
        .into_iter()
        .find(|file| fs::symlink_metadata(dir.join(file)).is_ok())
}

/// Whether `dir` has a file for the tool `name`, on or off.
pub(crate) fn holds_name(dir: &Path, name: &str) -> bool {
    held_by(dir, name).is_some()
}

/// What a tool file says about the import it came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) address: String,
}

impl Entry {
    /// Named after the title, else after the host. The address is kept without
    /// the parts that can hold a key.
    pub(crate) fn of(title: &str, address: &str) -> Self {
        let address = redact_url_keep_path(address);
        let address = address.trim_end_matches('/').to_string();
        let host = url::Url::parse(&address).ok();
        let host = host.and_then(|url| url.host_str().map(names::clean));
        let mut name = names::clean(title);
        if name.is_empty() {
            name = host.unwrap_or_default();
        }
        if name.is_empty() {
            name = "api".to_string();
        }
        name.truncate(64);
        Self { name, address }
    }

    fn read(tool: &Value) -> Option<Self> {
        let field = |name: &str| {
            let value = tool.pointer(&format!("/metadata/import/{name}"))?;
            value.as_str().map(str::to_string)
        };
        let [name, address] = [field("name")?, field("address")?];
        Some(Self { name, address })
    }

    /// The start of the metadata with this entry. A line break before a key at
    /// the margin is in no quoted or indented text, so it is found only there.
    fn text(&self) -> String {
        let [name, address] = [&self.name, &self.address].map(|text| double_quoted(text));
        format!("\nmetadata:\n  import: {{ name: {name}, address: {address} }}\n")
    }

    /// `yaml`, a generated tool without an entry, with this one.
    pub(crate) fn put_into(&self, yaml: &str) -> String {
        yaml.replacen("\nmetadata:\n", &self.text(), 1)
    }

    /// How much longer a tool file gets.
    pub(super) fn size(&self) -> usize {
        self.text().len()
    }
}

/// One tool file.
#[derive(Debug)]
struct Found {
    path: PathBuf,
    name: String,
    on: bool,
    reads: bool,
    generated: bool,
    entry: Option<Entry>,
}

/// The tool files of one or more folders, on and off.
#[derive(Default)]
pub(crate) struct Folder {
    files: Vec<Found>,
    /// Kept for as long as this is, see [`Folder::held`].
    _locks: Vec<ExclusiveFileLock>,
    /// Why nothing may be changed here.
    not_locked: Option<String>,
    /// Files that could not be read or are no YAML, so nobody can tell what
    /// they belong to.
    unread: Vec<PathBuf>,
    /// Folders the gateway may load and that were not looked into: hidden
    /// behind a link, too deep, or not readable.
    not_seen: Vec<PathBuf>,
    /// The folders this came to, for the locks.
    visited: Vec<PathBuf>,
}

/// One import, as a list shows it.
#[derive(Debug, Serialize)]
pub(crate) struct Listed {
    #[serde(flatten)]
    pub(crate) entry: Entry,
    pub(crate) access: Access,
    pub(crate) on: usize,
    pub(crate) off: usize,
}

/// Why a switch did not begin.
#[derive(Debug)]
pub(crate) enum NoSwitch {
    Unknown,
    /// The name stands for several addresses: each with its folders.
    Several(Vec<String>),
}

/// What is wrong with a name that stands for `count` imports, and the way out.
pub(crate) fn several(name: &str, count: usize, access: Access) -> [String; 2] {
    let value = access.value();
    [
        format!("\"{name}\" stands for {count} imports here, so nothing was changed"),
        format!(
            "Name the folder of one of them: mcp-gateway cap access {name} {value} --directory FOLDER"
        ),
    ]
}

/// What a switch did.
#[derive(Debug)]
pub(crate) struct Switched {
    /// The tools that are now as wished.
    pub(crate) done: Vec<String>,
    /// The files that kept their name against the wish, and why.
    pub(crate) stayed: Vec<String>,
    /// Folders where a tool of this import may be, unseen.
    pub(crate) not_seen: Vec<String>,
    /// Files nobody can read: each may be a tool of this import.
    unread: Vec<String>,
}

/// Folder levels below a root that the gateway loads.
const DEPTH: usize = crate::capability::reader::Bounds::DEFAULT.depth;

/// Where a link inside `root` leads, seen from there. `None` if the gateway
/// does not follow it: it reads nothing outside the root, and on Windows it
/// follows no link.
fn link_target(root: &Path, link: &Path) -> Option<PathBuf> {
    let target = fs::canonicalize(link).ok().filter(|_| cfg!(unix))?;
    target.strip_prefix(root).ok().map(Path::to_path_buf)
}

/// Whether [`tool_files`] does not come to the folder `below` a root, though
/// the gateway does through a link.
fn passed_over(below: &Path) -> bool {
    let hidden =
        |part: std::path::Component<'_>| part.as_os_str().to_string_lossy().starts_with('.');
    below.components().count() > DEPTH || below.components().any(hidden)
}

/// The tool files below `dir`, as deep as the gateway loads them; `root` is
/// the resolved path of the folder this began with. What is not looked into is
/// kept by name: a tool there may be on.
fn tool_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    found: &mut Vec<PathBuf>,
    folder: &mut Folder,
) {
    folder.visited.push(dir.to_path_buf());
    let Ok(entries) = fs::read_dir(dir) else {
        folder.not_seen.push(dir.to_path_buf());
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            folder.not_seen.push(dir.to_path_buf());
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let linked = entry.file_type().is_ok_and(|kind| kind.is_symlink());
        let target = linked.then(|| link_target(root, &path));
        if target == Some(None) {
            continue;
        }
        // Through a link, to tell a linked file from a linked folder.
        let kind = fs::metadata(&path);
        let ending = Path::new(name.strip_suffix(OFF).unwrap_or(&name)).extension();
        let tool = ending.is_some_and(|ending| ending == "yaml" || ending == "yml");
        if kind.as_ref().is_ok_and(fs::Metadata::is_dir) {
            // A linked folder is found at its own place, or not at all.
            let unseen = match target.flatten() {
                Some(below) => passed_over(&below),
                None => depth == 0,
            };
            if unseen {
                folder.not_seen.push(path);
            } else if !linked {
                tool_files(root, &path, depth - 1, found, folder);
            }
        } else if tool && kind.is_ok_and(|kind| kind.is_file()) {
            found.push(path);
        } else if tool {
            // A pipe would block the reader for ever.
            folder.unread.push(path);
        }
    }
}

/// `path` with the other name: on for off, and off for on.
fn other_name(path: &Path) -> PathBuf {
    let name = file_name(path);
    let other = name.strip_suffix(OFF).map(str::to_string);
    path.with_file_name(other.unwrap_or_else(|| format!("{name}{OFF}")))
}

fn file_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

impl Folder {
    /// [`Self::read`] for a change: while this lives, no other import writes
    /// into these folders or below them, and no other switch renames a tool
    /// there. It waits for one that does.
    pub(crate) fn held<D: AsRef<Path>>(dirs: &[D]) -> Self {
        // Each once and in one order, so that no two wait for each other. None
        // above `dirs`: a new folder that a switch did not see is as if imported
        // after it.
        let mut wanted = BTreeSet::<PathBuf>::new();
        loop {
            let (mut locks, mut not_locked) = (Vec::new(), None);
            for path in wanted.iter().map(|place| place.join(LOCK)) {
                match ExclusiveFileLock::acquire(&path) {
                    Ok(lock) => locks.push(lock),
                    // Where no file can be made, none is changed either.
                    Err(_) if !path.exists() => {}
                    Err(why) => {
                        not_locked = Some(format!("{} could not be locked: {why}", path.display()));
                    }
                }
            }
            // Only a read of locked folders counts: an import may have made one
            // meanwhile, and the first round has no lock at all.
            let read = Self::read(dirs);
            let places = read.visited.iter().map(fs::canonicalize);
            let places: BTreeSet<PathBuf> = places.filter_map(Result::ok).collect();
            if places.is_subset(&wanted) {
                return Self {
                    _locks: locks,
                    not_locked,
                    ..read
                };
            }
            wanted = places;
        }
    }

    /// [`Self::held`] for an import into `target`, which is made first: what is
    /// not there cannot be locked. If that fails, the write says why.
    pub(crate) fn held_to_write<D: AsRef<Path>>(dirs: &[D], target: &Path) -> Self {
        let _ = fs::create_dir_all(target);
        Self::held(dirs)
    }

    // ponytail: reads every file each time; keep an index if folders with many
    // thousand tools make it slow.
    pub(crate) fn read<D: AsRef<Path>>(dirs: &[D]) -> Self {
        let mut paths = Vec::new();
        let mut folder = Self::default();
        for dir in dirs.iter().map(AsRef::as_ref).filter(|dir| dir.exists()) {
            match fs::canonicalize(dir) {
                Ok(root) => tool_files(&root, dir, DEPTH, &mut paths, &mut folder),
                Err(_) => folder.not_seen.push(dir.to_path_buf()),
            }
        }
        // Two of the folders can hold the same file.
        let place = |path: &PathBuf| {
            let folder = path.parent().and_then(|dir| fs::canonicalize(dir).ok());
            (folder, file_name(path))
        };
        paths.sort_by_cached_key(place);
        paths.dedup_by_key(|path| place(path));
        for path in paths {
            let text = fs::read_to_string(&path).ok();
            let tool = text.and_then(|text| {
                let tool = crate::yaml::from_str::<Value>(&text).ok()?;
                // Of a key that is there twice only the last counts here, so
                // the entry may have been in the first.
                let clear = || crate::yaml::from_str::<crate::yaml::Value>(&text).is_ok();
                (Entry::read(&tool).is_some() || clear()).then_some(tool)
            });
            let Some(tool) = tool else {
                folder.unread.push(path);
                continue;
            };
            let on = !path.to_string_lossy().ends_with(OFF);
            let tags = tool.pointer("/metadata/tags").and_then(Value::as_array);
            let name = tool.get("name").and_then(Value::as_str);
            let stem = || file_name(&path).split('.').next().map(str::to_string);
            folder.files.push(Found {
                name: name.map(str::to_string).or_else(stem).unwrap_or_default(),
                on,
                reads: tool.pointer("/metadata/read_only") == Some(&Value::Bool(true)),
                generated: tags.is_some_and(|tags| tags.iter().any(|tag| tag == "generated")),
                entry: Entry::read(&tool),
                path,
            });
        }
        folder
    }

    /// The tools that are off.
    #[cfg(feature = "discovery")]
    pub(crate) fn names_off(&self) -> impl Iterator<Item = String> + '_ {
        let off = self.files.iter().filter(|file| !file.on);
        off.map(|file| file.name.clone())
    }

    /// `wanted`, with a mark in its name if that name stands for another
    /// address here. The mark comes from the address, so it is the same again.
    fn entry_for(&self, mut wanted: Entry) -> Entry {
        let mut entries = self.files.iter().filter_map(|file| file.entry.as_ref());
        if entries.any(|entry| entry.name == wanted.name && entry.address != wanted.address) {
            let mark = crate::hashing::sha256_hex(wanted.address.as_bytes());
            wanted.name = format!("{}_{}", wanted.name, &mark[..6]);
        }
        wanted
    }

    /// Every import, by name. It is read only if no tool that can change data
    /// is on, whatever was once asked for.
    pub(crate) fn imports(&self) -> Vec<Listed> {
        let mut imports = BTreeMap::new();
        for file in &self.files {
            let Some(entry) = &file.entry else { continue };
            let listed = imports.entry(entry).or_insert_with(|| Listed {
                entry: entry.clone(),
                access: Access::ReadOnly,
                on: 0,
                off: 0,
            });
            if file.on {
                listed.on += 1;
            } else {
                listed.off += 1;
            }
            if file.on && !file.reads {
                listed.access = Access::ReadWrite;
            }
        }
        imports.into_values().collect()
    }

    /// What the list cannot say: the generated files from before the entry.
    pub(crate) fn without_a_name(&self) -> Option<String> {
        let files = self.files.iter();
        let files: Vec<_> = files.filter(|f| f.generated && f.entry.is_none()).collect();
        let changing = files.iter().filter(|file| file.on && !file.reads).count();
        let (verb, them) = match files.len() {
            0 => return None,
            1 => ("names", "it"),
            _ => ("name", "them"),
        };
        let be = if changing == 1 { "is" } else { "are" };
        let count = counted(files.len(), "generated file");
        Some(format!(
            "{count} {verb} no import; {changing} of them can change data and {be} on. \
             cap access does not change {them}."
        ))
    }

    /// The files nobody could read, in one line.
    pub(crate) fn unread(&self) -> Option<String> {
        let names: Vec<_> = self
            .unread
            .iter()
            .map(|f| f.display().to_string())
            .collect();
        let files = counted(names.len(), "file");
        let names = some_names(&names, names.len());
        (!self.unread.is_empty())
            .then(|| format!("{files} could not be read as YAML, so nothing is known of: {names}"))
    }

    /// Everything a list of the imports leaves open, a line each.
    pub(crate) fn notes(&self) -> Vec<String> {
        let folders: Vec<_> = self
            .not_seen
            .iter()
            .map(|f| f.display().to_string())
            .collect();
        let count = counted(folders.len(), "folder");
        let folders = (!folders.is_empty()).then(|| {
            format!(
                "{count} not looked into: {}",
                some_names(&folders, folders.len())
            )
        });
        let notes = [self.without_a_name(), self.unread(), folders];
        notes.into_iter().flatten().collect()
    }

    /// Switches the import `name`: one rename for each file, and nothing is
    /// replaced.
    pub(crate) fn switch(&self, name: &str, access: Access) -> Result<Switched, NoSwitch> {
        let named = |file: &&Found| file.entry.as_ref().is_some_and(|entry| entry.name == name);
        let files: Vec<_> = self.files.iter().filter(named).collect();
        let mut places = BTreeMap::new();
        for file in &files {
            let address = file.entry.as_ref().map(|entry| &entry.address);
            let folder = file.path.parent().unwrap_or(Path::new("."));
            let folders: &mut BTreeSet<_> = places.entry(address).or_default();
            folders.insert(folder.display().to_string());
        }
        if places.len() > 1 {
            let line = |(address, folders): (Option<&String>, BTreeSet<String>)| {
                let folders = folders.into_iter().collect::<Vec<_>>().join(", ");
                format!("{} in {folders}", address.map_or("", |a| a))
            };
            return Err(NoSwitch::Several(places.into_iter().map(line).collect()));
        }
        if files.is_empty() {
            return Err(NoSwitch::Unknown);
        }
        let (mut done, mut stayed) = (Vec::new(), Vec::new());
        // The gateway goes by the tool's name, whatever the file is called.
        let on = self.files.iter().filter(|file| file.on);
        let mut on: BTreeMap<_, _> = on.map(|file| (&file.name, &file.path)).collect();
        for file in files {
            let wrong = match access {
                Access::ReadOnly => file.on && !file.reads,
                Access::ReadWrite => !file.on,
            };
            if !wrong {
                continue;
            }
            let other = on.get(&file.name).filter(|_| access == Access::ReadWrite);
            let changed = match (&self.not_locked, other) {
                (Some(why), _) => Err(why.clone()),
                (None, Some(other)) => Err(format!("{} has this tool", file_name(other))),
                (None, None) => switch_file(&file.path, access),
            };
            match changed {
                Ok(()) => {
                    done.push(file.name.clone());
                    on.insert(&file.name, &file.path);
                }
                Err(why) => stayed.push(format!("{}: {why}", file_name(&file.path))),
            }
        }
        let shown = |paths: &[PathBuf]| {
            let paths = paths.iter().map(|path| path.display().to_string());
            paths.collect()
        };
        Ok(Switched {
            done,
            stayed,
            not_seen: shown(&self.not_seen),
            unread: shown(&self.unread),
        })
    }
}

/// Gives one file its other name. A tool is checked as the gateway would check
/// it before it is on: it may have been edited since.
fn switch_file(path: &Path, access: Access) -> Result<(), String> {
    let target = other_name(path);
    if access == Access::ReadWrite {
        let yaml = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let stem = target.file_stem().unwrap_or_default();
        let name = stem.to_string_lossy().into_owned();
        if let Some(why) = refusal(&GeneratedCapability { name, yaml }) {
            return Err(why.to_string());
        }
    }
    if fs::symlink_metadata(&target).is_ok() {
        return Err(format!("{} is there already", file_name(&target)));
    }
    fs::rename(path, &target).map_err(|e: io::Error| e.to_string())
}

impl Switched {
    /// What happened, as sentences. "Is now" only if it is [`Self::complete`].
    pub(crate) fn text(&self, name: &str, access: Access) -> String {
        let state = access.state();
        let words = access.words();
        let moved = match self.done.len() {
            0 => format!("No tool had to be switched {state}."),
            n => {
                let tools = counted(n, "tool");
                format!(
                    "{tools} switched {state}: {}",
                    some_names(&self.done, self.done.len())
                )
            }
        };
        let is = if self.complete(access) {
            "is now"
        } else {
            "may not be all"
        };
        let mut text = format!("\"{name}\" {is} {words}. {moved}");
        for (what, lines) in [
            ("Kept the old name", &self.stayed),
            ("Folders not looked into", &self.not_seen),
            ("Files that could not be read as YAML", &self.unread),
        ] {
            if !lines.is_empty() {
                text = format!("{text}\n{what}:\n  {}", lines.join("\n  "));
            }
        }
        text
    }

    /// `true` when nothing is left open. An unread file always leaves something
    /// open. An unseen folder does so for read only alone, where a tool that
    /// is still on would be a surprise.
    pub(crate) fn complete(&self, access: Access) -> bool {
        let left_open = match access {
            Access::ReadOnly => self.not_seen.len(),
            Access::ReadWrite => 0,
        };
        left_open + self.stayed.len() + self.unread.len() == 0
    }
}

/// One tool of an import with its place.
#[derive(Debug)]
pub(crate) struct Placed {
    pub(crate) file: String,
    pub(crate) yaml: String,
    reads: bool,
}

impl Placed {
    /// The name the file has after a switch.
    pub(crate) fn other(&self) -> PathBuf {
        other_name(Path::new(&self.file))
    }

    /// Every other file that the tool `name` can have beside this one.
    pub(crate) fn others(&self, name: &str) -> impl Iterator<Item = String> {
        let names = file_names(name).into_iter();
        names.filter(|file| *file != self.file)
    }
}

/// One import into a folder: every route asks it where a tool goes and tells
/// it what was written, so all of them say and do the same.
pub(crate) struct Import {
    pub(crate) access: Access,
    /// The name the user gave.
    named: Option<String>,
    entry: Option<Entry>,
    earlier: Folder,
    /// The written tools that can change data.
    pub(crate) changing: Vec<String>,
}

impl Import {
    /// `earlier` is what the gateway's folders hold before anything is written.
    pub(crate) fn new(earlier: Folder, named: Option<&str>, access: Access) -> Self {
        Self {
            access,
            named: named.map(names::clean).filter(|name| !name.is_empty()),
            entry: None,
            earlier,
            changing: Vec::new(),
        }
    }

    /// Refuses when another writer could not be kept away.
    pub(crate) fn may_write(&self) -> Result<(), String> {
        self.earlier.not_locked.clone().map_or(Ok(()), Err)
    }

    /// The name and the text `tool` gets here.
    pub(crate) fn place(&mut self, tool: &GeneratedCapability) -> Placed {
        // It was generated a moment ago; one that does not read counts as one
        // that can change data.
        let value: Value = crate::yaml::from_str(&tool.yaml).unwrap_or_default();
        let reads = value.pointer("/metadata/read_only") == Some(&Value::Bool(true));
        let mut yaml = tool.yaml.clone();
        if let Some(own) = Entry::read(&value) {
            let entry = self.entry.get_or_insert_with(|| {
                let mut wanted = own.clone();
                if let Some(name) = &self.named {
                    wanted.name.clone_from(name);
                }
                self.earlier.entry_for(wanted)
            });
            if *entry != own {
                yaml = yaml.replacen(&own.text(), &entry.text(), 1);
            }
        }
        let off = !reads && self.access == Access::ReadOnly;
        let end = if off { OFF } else { "" };
        Placed {
            file: format!("{}.yaml{end}", tool.name),
            yaml,
            reads,
        }
    }

    /// `placed`, the tool `name`, now is in `dir`.
    pub(crate) fn wrote(&mut self, name: &str, placed: &Placed, dir: &Path) {
        let replaced = file_names(name).map(|file| dir.join(file));
        let earlier = &mut self.earlier.files;
        earlier.retain(|file| !replaced.contains(&file.path));
        if !placed.reads {
            self.changing.push(name.to_string());
        }
    }

    /// Writes `tool` into `dir`, never over a file that is there, and gives
    /// the file's name.
    pub(crate) fn write(&mut self, tool: &GeneratedCapability, dir: &str) -> crate::Result<String> {
        self.may_write().map_err(crate::Error::Config)?;
        let placed = self.place(tool);
        tool.write_as(dir, &placed.file, &placed.yaml)?;
        self.wrote(&tool.name, &placed, Path::new(dir));
        Ok(placed.file)
    }

    /// The name of this import, once a tool has its place.
    #[cfg(feature = "webui")]
    pub(crate) fn name(&self) -> &str {
        self.entry.as_ref().map_or("", |entry| &entry.name)
    }

    /// The tools that were written and are off.
    pub(crate) fn off(&self) -> &[String] {
        match self.access {
            Access::ReadOnly => &self.changing,
            Access::ReadWrite => &[],
        }
    }

    /// The setting and the tools it concerns; empty if none can change data.
    fn setting(&self, would_be: bool) -> String {
        let count = self.changing.len();
        if count == 0 {
            return String::new();
        }
        let be = match (would_be, count) {
            (true, _) => "would be",
            (_, 1) => "is",
            _ => "are",
        };
        format!(
            "Access: {}. {} can change data and {be} {}: {}\n",
            self.access.words(),
            counted(count, "tool"),
            self.access.state(),
            some_names(&self.changing, self.changing.len())
        )
    }

    /// The tools of the same import from an earlier run that are not as this
    /// one asks. They are left as they are, and every route says so in these
    /// words.
    pub(crate) fn earlier(&self) -> Option<String> {
        let entry = self.entry.as_ref()?;
        let on = self.access == Access::ReadOnly;
        let files = self.earlier.files.iter();
        let files = files.filter(|file| file.entry.as_ref() == Some(entry));
        let count = files.filter(|file| file.on == on && !file.reads).count();
        let stay = if count == 1 { "stays" } else { "stay" };
        let state = self.access.other().state();
        let can = if on { "can change data and " } else { "" };
        let tools = counted(count, "tool");
        (count > 0).then(|| format!("{tools} imported earlier {can}{stay} {state}."))
    }

    /// What a dry run says of the setting.
    #[cfg(feature = "discovery")]
    pub(crate) fn planned(&self) -> String {
        self.setting(true)
    }

    /// What the user reads after an import, with the commands that change it.
    /// `folder` is the option that names the folder, if it needs one.
    pub(crate) fn text(&self, folder: &str) -> String {
        let name = self.entry.as_ref().map_or("", |entry| &entry.name);
        let command = |wish: &str, access: Access| {
            let state = access.state();
            let value = access.value();
            format!("To switch {wish} {state}: mcp-gateway cap access {name} {value}{folder}\n")
        };
        let mut text = self.setting(false);
        if !text.is_empty() {
            let wish = if self.changing.len() == 1 {
                "it"
            } else {
                "them"
            };
            text.push_str(&command(wish, self.access.other()));
        }
        if let Some(earlier) = self.earlier() {
            text.push_str(&earlier);
            text.push('\n');
            text.push_str(&command("these", self.access));
        }
        text
    }
}
