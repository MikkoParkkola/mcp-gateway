// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Imported skill registry.
//!
//! An append-only, file-backed store of [`ImportedSkill`] records.  The
//! registry is the persistence layer for the `mcp-gateway skill import`,
//! `list`, and `search` CLI subcommands, and for exposing imported skills
//! through the gateway's meta-tool surface.
//!
//! # Storage format
//!
//! The registry is persisted as a single JSON file (default:
//! `~/.mcp-gateway/skills.json`).  Atomic writes via a temp file + rename
//! avoid corruption on crash.
//!
//! # Security model (read-only)
//!
//! Imported skills are **not** executed automatically.  They are stored as
//! structured records and surfaced to agents/users through search and read
//! APIs.  Any future execution surface must be explicitly opted-in and gated
//! on per-skill user consent.  This file does not implement execution.
//!
//! # Deduplication
//!
//! Importing a skill with the same `name` as an existing entry **replaces**
//! the old record.  Use the `source_path` field to distinguish skills from
//! different sources when names collide.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::config_persistence::lock;

use serde::{Deserialize, Serialize};

use super::parser::ImportedSkill;
use crate::Result;
use crate::error::Error;

/// Current on-disk schema version.
const REGISTRY_SCHEMA: u32 = 1;

/// File-backed registry of imported SKILL.md records.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SkillRegistry {
    /// Schema version for future migrations.
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Imported skills keyed by `name` for O(1) lookup + stable ordering.
    #[serde(default)]
    pub skills: BTreeMap<String, ImportedSkill>,
}

fn default_schema() -> u32 {
    REGISTRY_SCHEMA
}

impl SkillRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema: REGISTRY_SCHEMA,
            skills: BTreeMap::new(),
        }
    }

    /// Default registry path: `$HOME/.mcp-gateway/skills.json`.
    ///
    /// Falls back to the current directory if no home directory is available.
    #[must_use]
    pub fn default_path() -> PathBuf {
        if let Some(home) = crate::home_dir::home_dir() {
            home.join(".mcp-gateway").join("skills.json")
        } else {
            PathBuf::from(".mcp-gateway").join("skills.json")
        }
    }

    /// Load a registry from disk, returning an empty registry if the file
    /// does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists but cannot be read or is malformed.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let bytes = std::fs::read(path).map_err(|e| {
            Error::Config(format!(
                "Cannot read skill registry '{}': {e}",
                path.display()
            ))
        })?;
        let reg: Self = serde_json::from_slice(&bytes).map_err(|e| {
            Error::Config(format!(
                "Malformed skill registry '{}': {e}",
                path.display()
            ))
        })?;
        Ok(reg)
    }

    /// Persist the registry to disk atomically.
    ///
    /// Replaces the target through a scratch file and a rename, keeping the
    /// file's existing mode. This write holds no lock: production code writes
    /// the registry through [`SkillRegistry::edit_locked`], which calls it.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent directory cannot be created or the
    /// write/rename fails.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::Config(format!("Cannot create '{}': {e}", parent.display())))?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| Error::Config(format!("Serialize skill registry: {e}")))?;
        crate::config_persistence::write_atomic(
            path,
            &bytes,
            crate::config_persistence::FileMode::Inherit,
            crate::config_persistence::Symlink::Replace,
        )
        .map_err(|e| Error::Config(format!("Write '{}': {e}", path.display())))?;
        Ok(())
    }

    /// The registry's one production writer: load the file at `path`, run `edit` on it, and save it when the edit
    /// says [`Edit::Save`], all inside one hold of the registry's lock, so a writer that saved meanwhile is never
    /// overwritten by an older copy. On [`Edit::Leave`] the file is not touched. `edit` runs inside the hold: it must
    /// not wait on a person, the network or another `edit_locked`.
    ///
    /// # Errors
    ///
    /// [`NotEdited`] when the lock was busy until `deadline` or cannot be taken, or the load or the save failed;
    /// in each case the edit's result was not written.
    pub(crate) fn edit_locked<T>(
        path: &Path,
        deadline: Instant,
        edit: impl FnOnce(&mut Self) -> Edit<T>,
    ) -> std::result::Result<T, NotEdited> {
        // The lock sits beside the file the save replaces: the canonical folder joined with the file's own name.
        // The name is not followed, because the save replaces a link at `path` with a plain file, and a lock that
        // followed the link would move after the first save.
        // A path that names no file (`.`, a trailing `..`, a trailing separator or `/.`) is refused
        // before anything is made or locked, never read as some folder's `skills.json`.
        let names_folder = || {
            NotEdited::Unreadable(Error::Config(format!(
                "'{}' names a folder, not a registry file",
                path.display()
            )))
        };
        let raw = path.as_os_str().as_encoded_bytes();
        let ends_as_folder = raw.ends_with(b"/") || raw.ends_with(b"/.") || raw == b".";
        #[cfg(windows)]
        let ends_as_folder = ends_as_folder || raw.ends_with(b"\\") || raw.ends_with(b"\\.");
        if ends_as_folder {
            return Err(names_folder());
        }
        let name = path.file_name().ok_or_else(names_folder)?;
        let folder = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let unsaved = |what: &str, e: std::io::Error| {
            NotEdited::Unsaved(Error::Config(format!(
                "Cannot {what} '{}': {e}",
                folder.display()
            )))
        };
        std::fs::create_dir_all(&folder).map_err(|e| unsaved("create", e))?;
        let canonical = folder.canonicalize().map_err(|e| unsaved("resolve", e))?;
        // The file in the folder that was locked: the load and the save go through it, so a linked
        // folder re-pointed while this writer waits cannot move them out from under the lock.
        let locked = canonical.join(name);
        let sidecar = lock::lock_path(&locked);
        let _held =
            lock::lock_file_blocking_saying(&sidecar, "the skill registry", deadline, |held| {
                crate::config_persistence::say_waiting(path, held);
            })
            .map_err(NotEdited::Locked)?;
        #[cfg(test)]
        reached(Point::AfterLock);
        // A link to a missing file, or a file that cannot be stat'ed, is refused rather than read as
        // an empty registry and replaced (`load` reads an absent path as empty).
        let unreadable = |why: String| {
            NotEdited::Unreadable(Error::Config(format!("'{}' {why}", path.display())))
        };
        match std::fs::symlink_metadata(&locked) {
            Ok(meta) if meta.file_type().is_symlink() && std::fs::metadata(&locked).is_err() => {
                return Err(unreadable(
                    "is a link to a file that cannot be read".to_owned(),
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(unreadable(format!("cannot be read: {e}")));
            }
            // A fifo, a device or a folder: a read could wait without end while the lock is held.
            Ok(_) if std::fs::metadata(&locked).is_ok_and(|m| !m.is_file()) => {
                return Err(unreadable("is not a regular file".to_owned()));
            }
            _ => {}
        }
        let mut registry = Self::load(&locked).map_err(NotEdited::Unreadable)?;
        match edit(&mut registry) {
            Edit::Save(value) => {
                #[cfg(test)]
                reached(Point::BeforeSave);
                registry.save(&locked).map_err(NotEdited::Unsaved)?;
                Ok(value)
            }
            Edit::Leave(value) => Ok(value),
        }
    }

    /// Insert or replace a skill.  Returns `true` if a previous record with
    /// the same name was replaced.
    pub fn insert(&mut self, skill: ImportedSkill) -> bool {
        self.skills.insert(skill.name.clone(), skill).is_some()
    }

    /// Remove a skill by name.  Returns the removed skill if it existed.
    pub fn remove(&mut self, name: &str) -> Option<ImportedSkill> {
        self.skills.remove(name)
    }

    /// Look up a skill by exact name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ImportedSkill> {
        self.skills.get(name)
    }

    /// Iterate all skills in name order.
    pub fn iter(&self) -> impl Iterator<Item = &ImportedSkill> {
        self.skills.values()
    }

    /// Number of skills currently registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.skills.len()
    }

    /// True if the registry contains no skills.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Case-insensitive substring search across name, description, keywords,
    /// and triggers.  Returns skills sorted by relevance (name matches first,
    /// then description, then keyword/trigger).
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<&ImportedSkill> {
        let q = query.to_lowercase();
        if q.is_empty() {
            return self.iter().collect();
        }

        let mut scored: Vec<(u32, &ImportedSkill)> = Vec::new();
        for skill in self.skills.values() {
            let mut score = 0u32;
            if skill.name.to_lowercase().contains(&q) {
                score += 100;
            }
            if skill.description.to_lowercase().contains(&q) {
                score += 50;
            }
            for kw in &skill.keywords {
                if kw.to_lowercase().contains(&q) {
                    score += 20;
                }
            }
            for t in &skill.triggers {
                if t.to_lowercase().contains(&q) {
                    score += 20;
                }
            }
            if skill.body.to_lowercase().contains(&q) {
                score += 5;
            }
            if score > 0 {
                scored.push((score, skill));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        scored.into_iter().map(|(_, s)| s).collect()
    }
}

/// What an edit run by [`SkillRegistry::edit_locked`] decided.
pub(crate) enum Edit<T> {
    /// Save the edited registry, then hand back the value.
    Save(T),
    /// Write nothing; hand back the value.
    Leave(T),
}

/// Why [`SkillRegistry::edit_locked`] wrote nothing.
#[derive(Debug)]
pub(crate) enum NotEdited {
    /// Another writer held the registry's lock until the deadline, or the lock cannot be taken at all.
    Locked(crate::config_persistence::lock::NotLocked),
    /// The registry could not be read.
    Unreadable(Error),
    /// The edited registry could not be saved.
    Unsaved(Error),
}

/// Where a row stands inside [`SkillRegistry::edit_locked`]'s hold of the lock.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    /// The lock is held and the registry is not loaded yet.
    AfterLock,
    /// The edit said save and the save has not run.
    BeforeSave,
}

/// A row's observer of the hold.
#[cfg(test)]
pub(crate) type Observer = Box<dyn FnMut(Point)>;

#[cfg(test)]
thread_local! {
    /// The observer a row installed on this thread.
    static OBSERVER: std::cell::RefCell<Option<Observer>> = const { std::cell::RefCell::new(None) };
}

/// Install `observer` for this thread's calls of `edit_locked`; `None` removes it (rows only).
#[cfg(test)]
pub(crate) fn observe(observer: Option<Observer>) {
    OBSERVER.with(|slot| *slot.borrow_mut() = observer);
}

/// Tell this thread's observer, if one is installed, that the hold reached `point`.
#[cfg(test)]
fn reached(point: Point) {
    // Taken out while it runs, so an observer that calls edit_locked itself does not borrow the slot twice.
    let taken = OBSERVER.with(|slot| slot.borrow_mut().take());
    if let Some(mut observer) = taken {
        observer(point);
        OBSERVER.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_none() {
                *slot = Some(observer);
            }
        });
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "registry_lock_tests.rs"]
mod lock_tests;

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    use super::*;

    fn make_skill(name: &str, description: &str) -> ImportedSkill {
        ImportedSkill {
            name: name.to_owned(),
            description: description.to_owned(),
            version: None,
            effort: None,
            allowed_tools: vec![],
            triggers: vec![],
            keywords: vec![],
            body: String::new(),
            code_blocks: vec![],
            extra: BTreeMap::new(),
            source_path: None,
            auxiliary_files: vec![],
        }
    }

    #[test]
    fn new_registry_is_empty() {
        // GIVEN: fresh registry
        let reg = SkillRegistry::new();
        // THEN
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn insert_and_get_roundtrip() {
        // GIVEN
        let mut reg = SkillRegistry::new();
        let skill = make_skill("alpha", "first");
        // WHEN
        let replaced = reg.insert(skill);
        // THEN
        assert!(!replaced);
        assert_eq!(reg.len(), 1);
        assert!(reg.get("alpha").is_some());
    }

    #[test]
    fn insert_duplicate_replaces() {
        // GIVEN: registry with one skill
        let mut reg = SkillRegistry::new();
        reg.insert(make_skill("alpha", "old"));
        // WHEN: insert a new version with the same name
        let replaced = reg.insert(make_skill("alpha", "new"));
        // THEN
        assert!(replaced);
        assert_eq!(reg.get("alpha").unwrap().description, "new");
    }

    #[test]
    fn remove_existing_skill() {
        let mut reg = SkillRegistry::new();
        reg.insert(make_skill("alpha", "x"));
        assert!(reg.remove("alpha").is_some());
        assert!(reg.is_empty());
    }

    #[test]
    fn save_and_load_roundtrip() {
        // GIVEN: registry with skills
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("reg.json");
        let mut reg = SkillRegistry::new();
        reg.insert(make_skill("alpha", "desc"));
        reg.insert(make_skill("beta", "other"));
        // WHEN
        reg.save(&path).unwrap();
        let loaded = SkillRegistry::load(&path).unwrap();
        // THEN
        assert_eq!(loaded.len(), 2);
        assert!(loaded.get("alpha").is_some());
        assert_eq!(loaded.schema, REGISTRY_SCHEMA);
    }

    #[test]
    fn load_missing_file_returns_empty() {
        // GIVEN: path that does not exist
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("no-such-file.json");
        // WHEN
        let reg = SkillRegistry::load(&path).unwrap();
        // THEN: empty registry (not an error)
        assert!(reg.is_empty());
    }

    #[test]
    fn load_malformed_file_fails() {
        // GIVEN: broken JSON on disk
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("reg.json");
        std::fs::write(&path, "{not valid json").unwrap();
        // WHEN
        let result = SkillRegistry::load(&path);
        // THEN
        assert!(result.is_err());
    }

    #[test]
    fn search_ranks_name_matches_first() {
        // GIVEN: skills where "foo" is in different fields
        let mut reg = SkillRegistry::new();
        reg.insert(make_skill("bar", "body mentions foo here"));
        reg.insert(make_skill("foo", "unrelated"));
        // WHEN
        let hits = reg.search("foo");
        // THEN: name match comes first
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].name, "foo");
    }

    #[test]
    fn search_empty_query_returns_all() {
        let mut reg = SkillRegistry::new();
        reg.insert(make_skill("a", "x"));
        reg.insert(make_skill("b", "y"));
        let hits = reg.search("");
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn search_no_matches_returns_empty() {
        let mut reg = SkillRegistry::new();
        reg.insert(make_skill("alpha", "x"));
        let hits = reg.search("zzzz");
        assert!(hits.is_empty());
    }

    #[test]
    fn search_matches_keywords_and_triggers() {
        // GIVEN
        let mut reg = SkillRegistry::new();
        let mut s = make_skill("k", "plain");
        s.keywords = vec!["trigger-word".to_owned()];
        reg.insert(s);
        // WHEN
        let hits = reg.search("trigger");
        // THEN
        assert_eq!(hits.len(), 1);
    }

    const OLD_REGISTRY: &str = r#"{
  "schema": 1,
  "skills": {
    "legacy": {
      "name": "legacy",
      "description": "a skill from before 4.0.0",
      "body": "Body\n",
      "extra": {
        "metadata": {
          "zeta": "last",
          "alpha": {
            "!custom": {
              "a": 1
            }
          },
          "1": "one",
          "true": "t",
          "1.5": "f",
          "ratio": 1.0,
          "list": [
            {
              "!t": 1
            },
            "plain"
          ]
        }
      }
    }
  }
}"#;

    // E6
    #[test]
    fn old_registry_loads_with_same_values_and_resaves_equal_after_parsing() {
        let tmp = tempfile::tempdir().expect("fixture tempdir creates");
        let path = tmp.path().join("skills.json");
        std::fs::write(&path, OLD_REGISTRY).expect("fixture registry writes");
        let loaded = SkillRegistry::load(&path).expect("fixture registry loads");
        let skill = loaded.get("legacy").expect("fixture contains legacy skill");
        assert_eq!(
            skill.extra["metadata"],
            serde_json::json!({"zeta": "last", "alpha": {"!custom": {"a": 1}}, "1": "one", "true": "t", "1.5": "f", "ratio": 1.0, "list": [{"!t": 1}, "plain"]})
        );
        assert!(skill.extra["metadata"]["ratio"].is_f64());
        let second = tmp.path().join("resaved.json");
        loaded.save(&second).expect("registry saves");
        let reloaded = SkillRegistry::load(&second).expect("resaved registry loads");
        let reskill = reloaded
            .get("legacy")
            .expect("resaved contains legacy skill");
        assert_eq!(reskill.extra, skill.extra);
        let saved_text = std::fs::read_to_string(&second).expect("saved registry reads");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&saved_text)
                .expect("saved registry parses as JSON"),
            serde_json::from_str::<serde_json::Value>(OLD_REGISTRY)
                .expect("fixture parses as JSON")
        );
    }

    // E7
    #[test]
    fn skill_with_sequence_key_registers_with_entry_dropped() {
        let content = "---\nname: n\ndescription: d\nmeta: {[a]: z, ok: 1}\n---\nBody\n";
        let skill = super::super::parser::parse_skill_md(content).expect("fixture skill parses");
        let tmp = tempfile::tempdir().expect("fixture tempdir creates");
        let path = tmp.path().join("skills.json");
        let mut reg = SkillRegistry::new();
        reg.insert(skill);
        reg.save(&path).expect("registry saves");
        let loaded = SkillRegistry::load(&path).expect("registry loads");
        let skill = loaded.get("n").expect("registry contains skill");
        assert_eq!(skill.extra["meta"], serde_json::json!({"ok": 1}));
    }

    // E8c
    #[test]
    fn loading_registry_keeps_raw_value_magic_key_as_plain_map() {
        let text = concat!(
            r#"{"schema":1,"skills":{"r":{"name":"r","#,
            r#""description":"d","body":"b","extra":{"x":{"#,
            r#""$serde_json::private::RawValue":"0"}}}}}"#,
        );
        let tmp = tempfile::tempdir().expect("fixture tempdir creates");
        let path = tmp.path().join("skills.json");
        std::fs::write(&path, text).expect("fixture registry writes");
        let loaded = SkillRegistry::load(&path).expect("fixture registry loads");
        let skill = loaded.get("r").expect("registry contains skill");
        assert_eq!(
            skill.extra["x"],
            serde_json::json!({"$serde_json::private::RawValue": "0"})
        );
    }

    // E6b
    #[test]
    fn resaved_registry_writes_extra_keys_in_sorted_order() {
        let tmp = tempfile::tempdir().expect("fixture tempdir creates");
        let path = tmp.path().join("skills.json");
        std::fs::write(&path, OLD_REGISTRY).expect("fixture registry writes");
        let loaded = SkillRegistry::load(&path).expect("fixture registry loads");
        let second = tmp.path().join("resaved.json");
        loaded.save(&second).expect("registry saves");
        let saved = std::fs::read_to_string(&second).expect("saved registry reads");
        let metadata_pos = saved
            .find("\"metadata\"")
            .expect("saved registry holds metadata");
        let metadata_text = &saved[metadata_pos..];
        let keys = [
            "\"1\"",
            "\"1.5\"",
            "\"alpha\"",
            "\"list\"",
            "\"ratio\"",
            "\"true\"",
            "\"zeta\"",
        ];
        let mut positions = Vec::new();
        for key in keys {
            positions.push(metadata_text.find(key).expect("saved registry holds key"));
        }
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    // E9
    #[test]
    fn registry_with_duplicate_extra_key_refuses_to_load() {
        let text = concat!(
            r#"{"schema":1,"skills":{"d":{"name":"d","#,
            r#""description":"d","body":"b","extra":{"m":{"#,
            r#""1":"a","1":"b"}}}}}"#,
        );
        let tmp = tempfile::tempdir().expect("fixture tempdir creates");
        let path = tmp.path().join("skills.json");
        std::fs::write(&path, text).expect("fixture registry writes");
        let err = SkillRegistry::load(&path).expect_err("a duplicate extra key is refused on load");
        assert!(
            err.to_string().contains("duplicate entry"),
            "unexpected error: {err}"
        );
    }
}
