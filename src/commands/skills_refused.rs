// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Skill pages with the name of a tool file the gateway refuses, which an
//! earlier `skills generate` may have made. They are listed for the user,
//! never deleted: the name alone does not prove who wrote a page.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use mcp_gateway::capability::{CapabilityDefinition, parse_capability_file};
use mcp_gateway::cli::invoke::ToolCatalogue;

use crate::cli::stdout::println;
use crate::commands::cap::{loader_checks, refuses};
use crate::commands::capability_dirs::CapabilityDirs;
use crate::commands::remote_destination::label;

/// The capability files below `dir`. Hidden names are skipped, as the loader
/// skips them. Links are not followed: a link the loader would follow stays
/// inside `dir`, where its target is found anyway.
fn capability_files(dir: &Path) -> impl Iterator<Item = PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.file_name().to_string_lossy().starts_with('.'))
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(walkdir::DirEntry::into_path)
        .filter(|path| path.extension().is_some_and(|x| x == "yaml" || x == "yml"))
}

/// Whether the loader refuses `cap`. Asked here too, so a file the loader
/// merely did not reach is not called refused.
fn is_refused(cap: &CapabilityDefinition, path: &Path) -> bool {
    !loader_checks(cap, path).is_ok_and(|issues| !refuses(&issues))
}

/// Names of the tools the loader refuses in `dirs`, within `wanted`. A name
/// another file serves is left out: its page is current.
pub(super) async fn names(
    dirs: &CapabilityDirs,
    catalogue: &ToolCatalogue,
    wanted: impl Fn(&CapabilityDefinition) -> bool,
) -> HashSet<String> {
    let dirs: Vec<PathBuf> = match dirs {
        CapabilityDirs::Override(dir) => vec![dir.clone()],
        CapabilityDirs::Configured(dirs) => dirs.iter().map(PathBuf::from).collect(),
    };
    let mut names = HashSet::new();
    for path in dirs.iter().flat_map(|dir| capability_files(dir)) {
        // A file that does not parse names no tool.
        if let Ok(cap) = parse_capability_file(&path).await
            && wanted(&cap)
            && catalogue.find(&cap.name).is_none()
            && is_refused(&cap, &path)
        {
            names.insert(cap.name);
        }
    }
    names
}

/// The entries of `dir`; none when it cannot be read.
fn entries(dir: &Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
}

/// The pages of `names` under `roots`, with the `SKILL.md` beside each that
/// this run did not write. A page reached through a link is listed once.
fn old_pages(names: &HashSet<String>, roots: &[PathBuf], written: &[PathBuf]) -> Vec<PathBuf> {
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let written: HashSet<PathBuf> = written.iter().map(|path| real(path)).collect();
    let mut seen = HashSet::new();
    let mut pages = Vec::new();
    for root in roots {
        let bundles: BTreeSet<PathBuf> = entries(root)
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("mcp-gateway-"))
            })
            .collect();
        for bundle in bundles {
            let mut found: Vec<PathBuf> = entries(&bundle.join("commands"))
                .filter(|page| {
                    page.extension().is_some_and(|ext| ext == "md")
                        && page
                            .file_stem()
                            .and_then(|stem| stem.to_str())
                            .is_some_and(|stem| names.contains(stem))
                })
                .collect();
            found.sort();
            let index = bundle.join("SKILL.md");
            if !found.is_empty() && index.exists() && !written.contains(&real(&bundle)) {
                found.push(index);
            }
            found.retain(|page| seen.insert(real(page)));
            pages.append(&mut found);
        }
    }
    pages
}

/// Print the old pages of `names` in the output folder and the agents'.
pub(super) fn print_old_pages(names: &HashSet<String>, out_dir: &Path, written: &[PathBuf]) {
    if names.is_empty() {
        return;
    }
    let mut roots = vec![out_dir.to_path_buf()];
    let cwd = std::env::current_dir().unwrap_or_default();
    roots.extend(mcp_gateway::skills::default_agent_paths(&cwd));
    for page in old_pages(names, &roots, written) {
        let shown = label(&page.to_string_lossy());
        println!("{shown}: may come from a refused file; check it before you delete it");
    }
}
