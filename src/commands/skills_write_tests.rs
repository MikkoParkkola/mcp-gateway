// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows K1 and K9-K13: the skills commands write the registry only through its locked writer. The witness is the
//! registry's bytes on disk or a lock attempt the row makes; sidecar paths are spelled here.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use mcp_gateway::config_persistence::lock::{NotLocked, lock_file_blocking};
use mcp_gateway::skills::registry::{NotEdited, Point, observe};
use mcp_gateway::skills::{SkillRegistry, parse_skill_md};

use super::super::CliExit;
use super::write;

const NO_WAIT: Duration = Duration::ZERO;

fn skill(name: &str) -> mcp_gateway::skills::ImportedSkill {
    parse_skill_md(&format!(
        "---\nname: {name}\ndescription: row skill {name}\n---\nbody of {name}\n"
    ))
    .expect("a row skill parses")
}

/// A canonical folder for one row and the registry path in it.
fn folder() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a folder");
    let canonical = dir.path().canonicalize().expect("canonical folder");
    (dir, canonical)
}

fn holding(path: &Path, names: &[&str]) {
    let mut registry = SkillRegistry::new();
    for name in names {
        registry.insert(skill(name));
    }
    registry.save(path).expect("a row registry is written");
}

/// Skill names in the file, read from its JSON.
fn names_on_disk(path: &Path) -> Vec<String> {
    let bytes = std::fs::read(path).expect("the registry file");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("registry JSON");
    value["skills"]
        .as_object()
        .map(|skills| skills.keys().cloned().collect())
        .unwrap_or_default()
}

/// K1 (SKREG.1's own letter, not its proof): two imports from two threads both land.
#[test]
fn k1_two_imports_from_two_threads() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    let threads: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|name| {
            let path = path.clone();
            std::thread::spawn(move || {
                write::import_into(&path, skill(name), Duration::from_secs(30)).expect("imported")
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("the import thread");
    }
    assert_eq!(names_on_disk(&path), ["a", "b"]);
}

/// The text of the source file `name` under src, as committed.
fn source(name: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    std::fs::read_to_string(root.join(name)).expect("source file")
}

/// K9: no production writer of the registry but `edit_locked`: the commands call no `.save(`, and the registry
/// module holds exactly one, inside `edit_locked`, with no other write of the file.
#[test]
fn k9_no_production_writer_but_the_one() {
    for file in ["commands/skills.rs", "commands/skills_write.rs"] {
        assert_eq!(
            source(file).matches(".save(").count(),
            0,
            "{file} saves the registry itself"
        );
    }
    let registry = source("skills/registry.rs");
    // Production code ends where the module's test rows begin (their part gate); the test-only observer items
    // before it hold no write.
    let production = &registry[..registry
        .find("#[cfg(tp5)]")
        .expect("the registry module has test rows")];
    assert_eq!(production.matches(".save(").count(), 1, "one save call");
    let locked = &production[production.find("fn edit_locked").expect("edit_locked")..];
    // The function ends at its closing brace, the first at method indent: the save must sit in it.
    let locked = &locked[..locked.find("\n    }\n").expect("edit_locked's end")];
    assert!(locked.contains(".save("), "the one save is in edit_locked");
    assert_eq!(
        production.matches("write_atomic(").count(),
        1,
        "write_atomic only in save"
    );
    assert_eq!(production.matches("fs::write").count(), 0, "no other write");
}

/// K10: import fetches before it locks: a source that does not exist fails as today and leaves no sidecar.
#[tokio::test]
async fn k10_import_fetches_before_it_locks() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    let missing = folder.join("no-such-skill").display().to_string();
    let code = super::run_skills_import(missing, Some(path.clone())).await;
    assert_ne!(code, ExitCode::SUCCESS, "a missing source fails");
    assert!(
        !folder.join(".skills.json.lock").exists(),
        "the lock was never reached"
    );
    assert!(!path.exists(), "nothing written");
}

/// K11 (SKREG.2): remove's look, then (as if the person said yes) its apply, while another writer adds `b` in the
/// instant before the apply's load: `a` is removed and `b` is kept.
#[test]
fn k11_remove_removes_by_name_under_the_lock() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &["a"]);
    assert!(write::look(&path, "a").is_ok(), "the look finds a");
    let other = path.clone();
    observe(Some(Box::new(move |point| {
        if point == Point::AfterLock {
            holding(&other, &["a", "b"]);
        }
    })));
    let removed = write::apply_remove(&path, "a", NO_WAIT);
    observe(None);
    assert!(removed.expect("applied"), "a was there under the lock");
    assert_eq!(names_on_disk(&path), ["b"], "b kept, a removed");
}

/// K12 (source form, spec L5): in `run_skills_remove` the question comes before the apply, and the apply is the
/// command's only route to the locked writer. `confirm` reads the real terminal, so no answer can be injected.
#[test]
fn k12_the_question_is_asked_before_the_lock() {
    let skills = source("commands/skills.rs");
    let body = &skills[skills
        .find("fn run_skills_remove")
        .expect("run_skills_remove")..];
    let body = &body[..body.find("\n}\n").expect("its end")];
    let asked = body.find("confirm(").expect("remove asks");
    let applied = body
        .find("write::apply_remove(")
        .expect("remove applies under the lock");
    assert!(asked < applied, "the question comes before the lock");
    assert_eq!(
        body.matches("write::apply_remove(").count(),
        1,
        "the remove body applies once"
    );
    assert_eq!(
        skills.matches("write::apply_remove(").count(),
        1,
        "and nothing else in the file applies a removal"
    );
    assert_eq!(
        skills.matches("edit_locked").count(),
        0,
        "no other route to the writer"
    );
}

/// K13: the commands' words when the lock is held, when it cannot be taken, and for a name gone under the lock.
#[test]
fn k13_the_commands_words() {
    let (_dir, folder) = folder();
    let path = folder.join("skills.json");
    holding(&path, &["a"]);
    let before = std::fs::read(&path).expect("bytes");
    let held = lock_file_blocking(&folder.join(".skills.json.lock"), "the row", Instant::now())
        .expect("the row holds the lock");
    let busy = format!(
        "Not saved: {} is locked by another writer; retry.",
        path.display()
    );
    for (command, result) in [
        ("import", write::import_into(&path, skill("b"), NO_WAIT)),
        ("remove", write::apply_remove(&path, "a", NO_WAIT)),
    ] {
        let Err(NotEdited::Locked(e)) = result else {
            panic!("{command}: busy, got {result:?}");
        };
        let (exit, message, remedy) = write::locked_refusal(&path, e);
        assert_eq!(
            (exit, message.as_str(), remedy.as_str()),
            (
                CliExit::LocalFailure,
                busy.as_str(),
                "Run the command again once the other writer has finished."
            ),
            "{command}"
        );
    }
    drop(held);
    assert_eq!(
        std::fs::read(&path).expect("bytes"),
        before,
        "nothing written"
    );

    // The lock file the busy half left (it is never deleted) gives way to a folder of its name.
    std::fs::remove_file(folder.join(".skills.json.lock")).expect("the lock file goes");
    std::fs::create_dir(folder.join(".skills.json.lock")).expect("a folder where the sidecar goes");
    let Err(NotEdited::Locked(e)) = write::import_into(&path, skill("b"), NO_WAIT) else {
        panic!("cannot lock");
    };
    let (exit, message, remedy) = write::locked_refusal(&path, e);
    assert_eq!(exit, CliExit::LocalFailure);
    assert_eq!(
        remedy,
        format!(
            "Check that {} exists and that you can write to it.",
            folder.display()
        ),
        "the cannot-lock remedy names the registry's folder"
    );
    // A bare file name's folder is the current one, written as `.`, not left empty.
    let (_, _, bare) =
        write::locked_refusal(Path::new("skills.json"), NotLocked::Failed("x".to_owned()));
    assert_eq!(bare, "Check that . exists and that you can write to it.");
    assert!(
        message.starts_with(&format!(
            "Not saved: cannot lock the skill registry (lock file {}): ",
            folder.join(".skills.json.lock").display()
        )),
        "{message}"
    );
    std::fs::remove_dir(folder.join(".skills.json.lock")).expect("the folder goes");
    assert!(
        !write::apply_remove(&path, "zzz", NO_WAIT).expect("a vanished name is no error"),
        "not found under the lock"
    );
    assert_eq!(
        std::fs::read(&path).expect("bytes"),
        before,
        "still nothing written"
    );
}
