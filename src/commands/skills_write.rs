// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The skills commands' writes to the registry. Each is one locked load, edit and save through
//! `SkillRegistry::edit_locked`; nothing that can wait on a person or the network runs inside that hold.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use mcp_gateway::config_persistence::lock::NotLocked;
use mcp_gateway::skills::registry::{Edit, NotEdited};
use mcp_gateway::skills::{ImportedSkill, SkillRegistry};

use super::super::{CliExit, fail};

/// `skills import`'s edit: insert `skill`, replacing one of the same name, and save; the value says whether it
/// replaced one.
pub(crate) fn import_edit(skill: ImportedSkill) -> impl FnOnce(&mut SkillRegistry) -> Edit<bool> {
    move |registry| Edit::Save(registry.insert(skill))
}

/// `skills remove`'s edit: remove `name` from the registry as it was loaded under the lock. A name already gone
/// writes nothing and gives `false`.
pub(crate) fn remove_edit(name: &str) -> impl FnOnce(&mut SkillRegistry) -> Edit<bool> + '_ {
    move |registry| match registry.remove(name) {
        Some(_) => Edit::Save(true),
        None => Edit::Leave(false),
    }
}

/// Write the already fetched `skill` into the registry at `path`, waiting up to `wait` for its lock.
pub(crate) fn import_into(
    path: &Path,
    skill: ImportedSkill,
    wait: Duration,
) -> Result<bool, NotEdited> {
    SkillRegistry::edit_locked(path, Instant::now() + wait, import_edit(skill))
}

/// `skills remove`'s look, before any question: the plain unlocked read the read-only commands use. `Err` ends the
/// command (unreadable, or no such skill) having created nothing.
pub(crate) fn look(path: &Path, name: &str) -> Result<(), ExitCode> {
    let registry = SkillRegistry::load(path).map_err(|e| super::registry_unreadable(path, &e))?;
    if registry.skills.contains_key(name) {
        Ok(())
    } else {
        Err(super::skill_not_found(name))
    }
}

/// `skills remove`'s apply, after consent: remove `name` under the lock, waiting up to `wait`. `Ok(false)`: the
/// name was gone by then and nothing was written.
pub(crate) fn apply_remove(path: &Path, name: &str, wait: Duration) -> Result<bool, NotEdited> {
    SkillRegistry::edit_locked(path, Instant::now() + wait, remove_edit(name))
}

/// A registry lock that was not taken: the exit, the config writers' own sentence for it, and a remedy.
pub(crate) fn locked_refusal(path: &Path, e: NotLocked) -> (CliExit, String, String) {
    let remedy = if matches!(e, NotLocked::Busy) {
        "Run the command again once the other writer has finished.".to_owned()
    } else {
        // A bare file name's folder is the current one: `.`, never an empty name.
        let folder = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        format!(
            "Check that {} exists and that you can write to it.",
            folder.display()
        )
    };
    let message = mcp_gateway::config_persistence::not_locked(path, e);
    (CliExit::LocalFailure, message, remedy)
}

/// Print why a registry write did not happen and return its exit.
pub(crate) fn not_edited(path: &Path, e: NotEdited) -> ExitCode {
    match e {
        NotEdited::Locked(e) => {
            let (exit, message, remedy) = locked_refusal(path, e);
            fail(exit, &message, &remedy)
        }
        NotEdited::Unreadable(e) => super::registry_unreadable(path, &e),
        NotEdited::Unsaved(e) => super::registry_unsaved(path, &e),
    }
}
