// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! npm's part of a preview's fetch (ADR-027 step 6), for both systems: the
//! environment npm runs with, the package a spec names, and the reads of
//! what npm installed. Those reads never follow a link and take only regular
//! files, because on macOS the gateway itself makes them, outside the
//! sandbox that wrote the files.
#![cfg_attr(
    not(any(
        test,
        target_os = "linux",
        all(target_os = "macos", feature = "sandbox-fixtures")
    )),
    expect(
        dead_code,
        reason = "until the macOS fetch is switched on, only the Linux helper calls these"
    )
)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use serde_json::Value;

use super::Refusal;

/// Bytes of `package-lock.json` the gateway reads at most.
pub(crate) const LOCK_CAP: u64 = 4 << 20;
/// Bytes of a package's `package.json` read at most.
const MANIFEST_CAP: u64 = 1 << 20;

const NO_ENTRY: &str = "the package has no single entry point";
const OUTSIDE: &str = "the package's entry point is outside the package";

/// The gateway's proxy for one fetch, as npm, uv and the HTTP variables
/// take it: the credential as the password, on loopback by its address.
pub(crate) fn proxy_url(credential: &str, port: u16) -> String {
    format!("http://x:{credential}@127.0.0.1:{port}")
}

/// npm's whole environment for a fetch command. `home` is its home and
/// temporary folder, `path` its PATH, and `config` the folder holding
/// `ca.pem` and the two empty npmrc files.
pub(crate) fn fetch_env(
    credential: &str,
    port: u16,
    path: &str,
    home: &str,
    config: &str,
) -> Vec<(String, String)> {
    let proxy = proxy_url(credential, port);
    let cafile = format!("{config}/ca.pem");
    let user = format!("{config}/empty-user.npmrc");
    let global = format!("{config}/empty-global.npmrc");
    let table: [(&str, &str); 18] = [
        // Where it runs.
        ("HOME", home),
        ("TMPDIR", home),
        ("PATH", path),
        // How it reaches the registry: only through the proxy, over TLS
        // checked against the one bundle.
        ("HTTP_PROXY", &proxy),
        ("npm_config_proxy", &proxy),
        ("HTTPS_PROXY", &proxy),
        ("npm_config_https_proxy", &proxy),
        ("NO_PROXY", ""),
        ("npm_config_registry", "https://registry.npmjs.org/"),
        ("npm_config_cafile", &cafile),
        ("npm_config_strict_ssl", "true"),
        // What it must not do: run scripts, reach git, call home.
        ("npm_config_git", "/nonexistent/git"),
        (
            "npm_config_ignore_scripts",
            mutant!("scripts-run", "false", "true"),
        ),
        ("npm_config_update_notifier", "false"),
        ("npm_config_fund", "false"),
        ("npm_config_audit", "false"),
        // No configuration of the user's or the system's.
        ("npm_config_userconfig", &user),
        ("npm_config_globalconfig", &global),
    ];
    table
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// The package a registry spec names: `pkg@1.2.3` is `pkg`, and a scoped
/// `@s/pkg@1.2.3` is `@s/pkg` (its first `@` opens the scope).
pub(crate) fn package_name(spec: &str) -> &str {
    let scope = usize::from(spec.starts_with('@'));
    spec[scope..]
        .find('@')
        .map_or(spec, |version| &spec[..scope + version])
}

/// The folder `name` under `at`, opened without following a link.
///
/// # Errors
///
/// The open's error. A link gives `ELOOP` or `ENOTDIR`, which one depending
/// on the system and on what it points at; a file gives `ENOTDIR`.
pub(crate) fn open_dir(at: impl AsFd, name: &Path) -> io::Result<OwnedFd> {
    let link = mutant!("folder-link-followed", OFlags::empty(), OFlags::NOFOLLOW);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | link | OFlags::CLOEXEC;
    Ok(rustix::fs::openat(at, name, flags, Mode::empty())?)
}

/// Why a read under the install gave nothing.
#[derive(Debug)]
enum Unread {
    Missing,
    /// A link, or neither a folder nor a regular file.
    NotPlain,
    TooLarge,
    Failed(io::Error),
}

impl From<io::Error> for Unread {
    fn from(error: io::Error) -> Self {
        match rustix::io::Errno::from_io_error(&error) {
            Some(rustix::io::Errno::NOENT) => Self::Missing,
            Some(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => Self::NotPlain,
            _ => Self::Failed(error),
        }
    }
}

impl Unread {
    /// The refusal the bin lookup gives for it.
    fn entry(&self) -> Refusal {
        let reason = match self {
            Self::NotPlain => OUTSIDE,
            Self::Missing | Self::TooLarge | Self::Failed(_) => NO_ENTRY,
        };
        Refusal::Command(reason.to_owned())
    }
}

/// The bytes of the regular file `name` under `at`, at most `cap` of them.
/// The open follows no link and never waits on a FIFO, and the type comes
/// from the opened file. The read takes what it gets up to the first end of
/// file, stopping one byte past the cap to refuse a larger file; it is not
/// a snapshot of a file that changes while it is read.
fn read_plain(at: impl AsFd, name: &Path, cap: u64) -> Result<Vec<u8>, Unread> {
    let mut bytes = Vec::new();
    open_plain(at, name)?
        .take(cap + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(Unread::TooLarge);
    }
    Ok(bytes)
}

/// The regular file `name` under `at`, opened without following a link and
/// without waiting on a FIFO, the type taken from the opened file.
fn open_plain(at: impl AsFd, name: &Path) -> Result<File, Unread> {
    let link = mutant!("file-link-followed", OFlags::empty(), OFlags::NOFOLLOW);
    let flags = OFlags::RDONLY | link | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(at, name, flags, Mode::empty()).map_err(io::Error::from)?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(Unread::NotPlain);
    }
    Ok(file)
}

/// The folder below `start` down `parts`, each opened without following a
/// link; `None` when `parts` is empty.
fn descend(start: &OwnedFd, parts: &[&OsStr]) -> Result<Option<OwnedFd>, Unread> {
    let mut held: Option<OwnedFd> = None;
    for part in parts {
        let next = open_dir(held.as_ref().unwrap_or(start), Path::new(part))?;
        held = Some(next);
    }
    Ok(held)
}

fn no_entry() -> Refusal {
    Refusal::Command(NO_ENTRY.to_owned())
}

/// The parts of `file`, a path that must stay inside the package: `.` is
/// dropped, `..` takes back the part before it (exact here, as no part is a
/// link that could have led elsewhere), and a `..` with nothing before it,
/// a root or a prefix leaves the package.
fn parts_inside(file: &str) -> Result<Vec<&OsStr>, Refusal> {
    let outside = || Refusal::Command(OUTSIDE.to_owned());
    let mut parts = Vec::new();
    for part in Path::new(file).components() {
        match part {
            Component::Normal(name) => parts.push(name),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop().ok_or_else(outside)?;
            }
            Component::RootDir | Component::Prefix(_) => return Err(outside()),
        }
    }
    Ok(parts)
}

/// The folder npm installed a package into (`<home>/pkg`), held open: every
/// later read starts from it, so a link npm left cannot point a read
/// elsewhere.
#[derive(Debug)]
pub(crate) struct Install {
    dir: OwnedFd,
    /// How the run phase names the folder.
    path: PathBuf,
}

impl Install {
    /// The folder `name` under `at`, opened without following a link, which
    /// the run names `path`.
    ///
    /// # Errors
    ///
    /// The open's error.
    pub(crate) fn open(at: impl AsFd, name: &Path, path: PathBuf) -> io::Result<Self> {
        Ok(Self {
            dir: open_dir(at, name)?,
            path,
        })
    }

    /// The lock npm wrote, parsed.
    ///
    /// # Errors
    ///
    /// The lock check's detail: missing, not a plain file, over the cap, or
    /// not JSON.
    pub(crate) fn lock(&self) -> Result<Value, String> {
        let why = |what: &dyn std::fmt::Display| format!("reading the lock ({what})");
        match read_plain(&self.dir, Path::new("package-lock.json"), LOCK_CAP) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| why(&e)),
            Err(Unread::TooLarge) => Err(why(&"over 4 MiB")),
            Err(Unread::Missing) => Err(why(&"npm wrote none")),
            Err(Unread::NotPlain) => Err(why(&"not a plain file")),
            Err(Unread::Failed(error)) => Err(why(&error)),
        }
    }

    /// The file npx would run for `spec`'s package: `bin` as one file, a map
    /// of one entry, or the entry named after the package without its
    /// scope. Each folder on the way and the file itself is opened without
    /// following a link, and the file must be a regular one.
    ///
    /// # Errors
    ///
    /// No single entry point, or one outside the package: a link on the way,
    /// or a `..` that climbs above the package's own folder (a `..` that
    /// stays inside it is taken back, not refused).
    pub(crate) fn bin(&self, spec: &str) -> Result<PathBuf, Refusal> {
        let name = package_name(spec);
        // The plan already refuses such names; this keeps the module from
        // depending on that: one part, or `@scope/name`, each a plain name.
        let scoped = name.starts_with('@');
        // The `@` is not part of the scope, so `@/name` has an empty one.
        let parts: Vec<&str> = name.strip_prefix('@').unwrap_or(name).split('/').collect();
        let plain = |part: &&str| !part.is_empty() && *part != "." && *part != "..";
        if parts.len() != 1 + usize::from(scoped) || !parts.iter().all(plain) {
            return Err(Refusal::Command(OUTSIDE.to_owned()));
        }
        let package = Path::new("node_modules").join(name);
        let package_parts: Vec<&OsStr> = package.iter().collect();
        let dir = descend(&self.dir, &package_parts)
            .map_err(|e| e.entry())?
            .ok_or_else(no_entry)?;
        let manifest: Value = read_plain(&dir, Path::new("package.json"), MANIFEST_CAP)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(no_entry)?;
        let own = name.rsplit('/').next().unwrap_or(name);
        let chosen = match manifest.get("bin") {
            Some(Value::String(one)) => Some(one.as_str()),
            Some(Value::Object(map)) if map.len() == 1 => {
                map.values().next().and_then(Value::as_str)
            }
            Some(Value::Object(map)) => map.get(own).and_then(Value::as_str),
            _ => None,
        }
        .ok_or_else(no_entry)?;
        let parts = parts_inside(chosen)?;
        let (last, folders) = parts.split_last().ok_or_else(no_entry)?;
        let holder = descend(&dir, folders).map_err(|e| e.entry())?;
        open_plain(holder.as_ref().unwrap_or(&dir), Path::new(last)).map_err(|e| e.entry())?;
        let mut file = self.path.join(&package);
        file.extend(parts);
        Ok(file)
    }
}

/// How the run starts the package's bin.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Start<'a> {
    /// The bin itself; its first line picks the interpreter (Linux).
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(dead_code, reason = "only the Linux fetch starts a bin directly")
    )]
    Direct,
    /// `<node> <bin>` with the node the layout check picked (macOS).
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        expect(dead_code, reason = "only the macOS fetch starts a bin by node")
    )]
    ByNode(&'a Path),
}

/// What the run phase runs after a fetch (npm's here; the uv fetch builds
/// one too).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Run {
    /// The file executed.
    pub(crate) program: String,
    /// `argv[0]` onwards.
    pub(crate) argv: Vec<String>,
    /// The run's PATH.
    pub(crate) path: String,
}

/// The run of `spec`'s bin from `install`, with `server_args` after it.
///
/// # Errors
///
/// What [`Install::bin`] refuses, or a path that is not UTF-8.
pub(crate) fn run_after(
    install: &Install,
    spec: &str,
    server_args: &[String],
    node_dir: &str,
    start: Start<'_>,
) -> Result<Run, Refusal> {
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Refusal::Step("the package's entry point is not UTF-8".to_owned()))
    };
    let mut argv = match start {
        Start::Direct => Vec::new(),
        Start::ByNode(node) => vec![text(node)?],
    };
    argv.push(text(&install.bin(spec)?)?);
    argv.extend(server_args.iter().cloned());
    Ok(Run {
        program: argv[0].clone(),
        argv,
        path: format!(
            "{node_dir}:{}",
            install.path.join("node_modules/.bin").display()
        ),
    })
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "npm_tests.rs"]
mod tests;
