// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which node a macOS preview may run (ADR-027): a closed table of
//! three layouts, matched on node's canonical path. Whatever path led there,
//! the gateway starts that canonical file and only its place counts; npm is
//! the one inside the same layout. Every other program outside the system
//! roots, and every Python, is refused by name before any process starts.

use std::path::{Path, PathBuf};

use super::profile::table_reads;
use crate::preview_sandbox::Refusal;
use crate::preview_sandbox::control_msg::FetchStep;

/// The refusal for a program the table does not hold.
pub(super) const UNSUPPORTED: &str = "on macOS in 4.0 a preview runs system tools and \
    node installed with Homebrew, nvm or the node.org installer";

/// The refusal for every Python interpreter.
pub(super) const PYTHON: &str = "Python previews come with uvx previews";

/// Homebrew's prefix on Apple silicon.
const HOMEBREW: &str = "/opt/homebrew";
/// Where the node.org installer puts node and npm.
const INSTALLER: &str = "/usr/local";

/// A system tool, which needs no allow: one the profile's own table reads.
fn system(canonical: &Path) -> bool {
    table_reads(canonical)
}

/// The three supported layouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Layout {
    /// `/opt/homebrew/Cellar/node[@digits]/<v>/bin/node`.
    Homebrew,
    /// `<user home>/.nvm/versions/node/<v>/bin/node`, with that version tree.
    Nvm(PathBuf),
    /// `/usr/local/bin/node`.
    Installer,
}

/// A supported node: its canonical file and its layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Node {
    pub(super) binary: PathBuf,
    pub(super) layout: Layout,
}

/// The parts of `path` below `root`, as strings; `None` when `path` is not
/// under it or a part is not UTF-8.
fn below<'a>(path: &'a Path, root: &Path) -> Option<Vec<&'a str>> {
    path.strip_prefix(root)
        .ok()?
        .iter()
        .map(|part| part.to_str())
        .collect()
}

/// `node`, or `node@` followed by digits only.
fn node_formula(name: &str) -> bool {
    name == "node"
        || name
            .strip_prefix("node@")
            .is_some_and(|major| !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()))
}

/// The layout of the node at `canonical`, or the refusal.
///
/// # Errors
///
/// [`UNSUPPORTED`] for a path no row of the table holds.
pub(super) fn classify(canonical: &Path, user_home: &Path) -> Result<Node, Refusal> {
    let versions = user_home.join(".nvm/versions/node");
    let layout = if let Some(parts) = below(canonical, &Path::new(HOMEBREW).join("Cellar"))
        && let [formula, _version, "bin", "node"] = parts.as_slice()
        && node_formula(formula)
    {
        Layout::Homebrew
    } else if let Some(parts) = below(canonical, &versions)
        && let [version, "bin", "node"] = parts.as_slice()
    {
        Layout::Nvm(versions.join(version))
    } else if canonical == Path::new(INSTALLER).join("bin/node") {
        Layout::Installer
    } else {
        return Err(Refusal::Command(UNSUPPORTED.to_owned()));
    };
    Ok(Node {
        binary: canonical.to_path_buf(),
        layout,
    })
}

/// What a plain command's canonical program needs: nothing for a system
/// tool, its node for a supported node.
///
/// # Errors
///
/// [`PYTHON`] for any Python, [`UNSUPPORTED`] for anything else.
pub(super) fn program(canonical: &Path, user_home: &Path) -> Result<Option<Node>, Refusal> {
    let name = canonical.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.starts_with("python") {
        return Err(Refusal::Command(PYTHON.to_owned()));
    }
    if system(canonical) {
        return Ok(None);
    }
    classify(canonical, user_home).map(Some)
}

/// The node installed beside `npx`, at the path npx was found by: its links
/// are not followed first, as they lead into npm's package.
///
/// # Errors
///
/// No node there, or one [`classify`] refuses.
pub(super) fn beside(npx: &Path, user_home: &Path) -> Result<Node, Refusal> {
    let node = std::fs::canonicalize(npx.with_file_name("node"))
        .map_err(|e| Refusal::Step(format!("finding node beside {} ({e})", npx.display())))?;
    classify(&node, user_home)
}

/// What a node's layout opens in the profile, read only; the profile
/// builder writes the text.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Rules {
    /// Trees readable with everything under them.
    pub(super) trees: Vec<PathBuf>,
    /// Single files readable.
    pub(super) files: Vec<PathBuf>,
    /// Trees denied again after the allows.
    pub(super) denies: Vec<PathBuf>,
    /// Whether the store is opened, which brings two constant rules: each
    /// keg's `npmrc` denied, and OpenSSL's default configuration reopened.
    pub(super) homebrew: bool,
}

impl Node {
    /// npm's package inside this node's layout. Homebrew installs the plain
    /// formula's npm in the shared prefix, and a versioned formula's in that
    /// formula's own keg.
    pub(super) fn npm_package(&self) -> PathBuf {
        let root = match &self.layout {
            Layout::Homebrew => self
                .versioned_keg()
                .unwrap_or_else(|| Path::new(HOMEBREW))
                .to_path_buf(),
            Layout::Nvm(tree) => tree.clone(),
            Layout::Installer => PathBuf::from(INSTALLER),
        };
        root.join("lib/node_modules/npm")
    }

    /// `/opt/homebrew/Cellar/node@<digits>/<v>`, when this node lies in one.
    fn versioned_keg(&self) -> Option<&Path> {
        let keg = self.binary.parent()?.parent()?;
        let formula = keg.parent()?.file_name()?.to_str()?;
        (self.layout == Layout::Homebrew && formula.starts_with("node@")).then_some(keg)
    }

    /// The script this node runs as npm.
    ///
    /// # Errors
    ///
    /// The layout has no npm where it belongs.
    pub(super) fn npm_cli(&self) -> Result<PathBuf, Refusal> {
        let cli = self.npm_package().join("bin/npm-cli.js");
        if cli.is_file() {
            return Ok(cli);
        }
        Err(Refusal::Step(format!(
            "{} (no npm beside this node)",
            FetchStep::Setup.describe()
        )))
    }

    /// npm's own configuration file in the package, where a registry token
    /// may be kept: as named and, when that leads elsewhere, the real file,
    /// since Seatbelt matches the resolved path.
    fn npmrc(&self) -> Vec<PathBuf> {
        let named = self.npm_package().join("npmrc");
        let real = std::fs::canonicalize(&named)
            .ok()
            .filter(|real| *real != named);
        std::iter::once(named).chain(real).collect()
    }

    /// The layout's rules, npm's own `npmrc` denied in each. Homebrew opens
    /// the store as a whole (dependency kegs are reached through `opt`, and
    /// node does not load from its keg alone) plus the shared npm package for
    /// the plain formula; `etc` and `var` stay denied. The other two open
    /// node's file and npm's package, and no global package beside it.
    pub(super) fn rules(&self) -> Rules {
        match self.layout {
            Layout::Homebrew => {
                let prefix = Path::new(HOMEBREW);
                let mut trees = vec![prefix.join("Cellar"), prefix.join("opt")];
                // A versioned keg's npm lies in the store already.
                if self.versioned_keg().is_none() {
                    trees.push(self.npm_package());
                }
                let mut denies = vec![prefix.join("etc"), prefix.join("var")];
                denies.extend(self.npmrc());
                Rules {
                    trees,
                    files: Vec::new(),
                    denies,
                    homebrew: true,
                }
            }
            Layout::Nvm(_) | Layout::Installer => Rules {
                trees: vec![self.npm_package()],
                files: vec![self.binary.clone()],
                denies: self.npmrc(),
                homebrew: false,
            },
        }
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(all(test, target_os = "macos"))]
#[path = "node_mac_tests.rs"]
mod mac_tests;
