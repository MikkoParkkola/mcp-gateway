// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which node a macOS preview may run (ADR-027): a closed table of
//! three layouts, matched on node's canonical path. Whatever path led there,
//! the gateway starts that canonical file and only its place counts; npm is
//! the one inside the same layout. Every other program outside the system
//! roots, and every Python, is refused by name before any process starts.

use std::path::{Path, PathBuf};

use crate::preview_sandbox::Refusal;

/// The refusal for a program the table does not hold.
pub(super) const UNSUPPORTED: &str = "on macOS in 4.0 a preview runs system tools and \
    node installed with Homebrew, nvm or the node.org installer";

/// The refusal for every Python interpreter.
pub(super) const PYTHON: &str = "Python previews come with uvx previews";

/// Homebrew's prefix on Apple silicon.
const HOMEBREW: &str = "/opt/homebrew";
/// Where the node.org installer puts node and npm.
const INSTALLER: &str = "/usr/local";

/// The system roots: their tools need no allow (the baseline reads them).
const SYSTEM: [&str; 4] = ["/bin", "/sbin", "/usr", "/System"];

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
    let system =
        SYSTEM.iter().any(|root| canonical.starts_with(root)) && !canonical.starts_with(INSTALLER);
    if system {
        return Ok(None);
    }
    classify(canonical, user_home).map(Some)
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
    /// Whether Homebrew OpenSSL's default configuration is reopened.
    pub(super) openssl: bool,
}

impl Node {
    /// npm's package inside this node's layout.
    pub(super) fn npm_package(&self) -> PathBuf {
        let root = match &self.layout {
            Layout::Homebrew => PathBuf::from(HOMEBREW),
            Layout::Nvm(tree) => tree.clone(),
            Layout::Installer => PathBuf::from(INSTALLER),
        };
        root.join("lib/node_modules/npm")
    }

    /// The layout's rules. Homebrew: the whole store (node links its
    /// dependency kegs through `opt`, and one keg alone exits at load), npm's
    /// package and nothing else under the prefix, `etc` and `var` denied
    /// again. nvm and the installer: node's file and npm's package only,
    /// never the global packages beside it.
    pub(super) fn rules(&self) -> Rules {
        match self.layout {
            Layout::Homebrew => {
                let prefix = Path::new(HOMEBREW);
                Rules {
                    trees: vec![
                        prefix.join("Cellar"),
                        prefix.join("opt"),
                        self.npm_package(),
                    ],
                    files: Vec::new(),
                    denies: vec![prefix.join("etc"), prefix.join("var")],
                    openssl: true,
                }
            }
            Layout::Nvm(_) | Layout::Installer => Rules {
                trees: vec![self.npm_package()],
                files: vec![self.binary.clone()],
                denies: Vec::new(),
                openssl: false,
            },
        }
    }
}

/// npm's cli for an npx whose canonical file is `npx`: the npm package of
/// `node`'s own layout, never another.
///
/// # Errors
///
/// [`UNSUPPORTED`] when `npx` lies outside that package.
pub(super) fn npm_cli(node: &Node, npx: &Path) -> Result<PathBuf, Refusal> {
    let bin = node.npm_package().join("bin");
    if npx == bin.join("npx-cli.js") {
        Ok(bin.join("npm-cli.js"))
    } else {
        Err(Refusal::Command(UNSUPPORTED.to_owned()))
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
