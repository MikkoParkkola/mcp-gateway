// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The home and config directories the gateway resolves for a user.
//!
//! Debug builds let a test point both at a fixture (#2368): on Windows
//! `dirs::home_dir()` reads the Known Folder API and ignores `HOME` and
//! `USERPROFILE`, so a child process cannot otherwise be given an isolated
//! home. Release builds compile the override out, and the release job greps
//! the binary for its name.
//!
//! The lib's own tests never use the account's home. In a test build, in every
//! profile, home resolves to the override, else to a private per-process home,
//! so tests on a shared host never contend for one vault lock or read a
//! developer's data dir.
//!
//! Everything else resolves home through here: `clippy.toml` disallows a direct
//! `dirs::home_dir` or `dirs::config_dir` anywhere else in the crate (MIK-8001).

use std::path::PathBuf;

/// The user's home directory.
#[cfg(all(not(test), debug_assertions))]
#[allow(
    clippy::disallowed_methods,
    reason = "the one place the platform lookups are called"
)]
pub(crate) fn home_dir() -> Option<PathBuf> {
    test_override().or_else(dirs::home_dir)
}

/// The user's home directory.
#[cfg(all(not(test), not(debug_assertions)))]
#[allow(
    clippy::disallowed_methods,
    reason = "the one place the platform lookups are called"
)]
pub(crate) fn home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

/// The home a test process resolves: the override, else a private home of its
/// own. Read in every profile, so `cargo test --release` honours the override
/// too. The private home is built only when the override is absent.
#[cfg(test)]
pub(crate) fn home_dir() -> Option<PathBuf> {
    let override_home = test_override();
    let test_home = override_home.is_none().then(test_home);
    resolve_home(override_home, None, test_home)
}

/// The test-home override, the one place any build reads it; a release build
/// has none.
#[cfg(any(test, debug_assertions))]
pub(crate) fn test_override() -> Option<PathBuf> {
    // Empty counts as absent: "" would resolve every path against the working dir.
    std::env::var_os("MCP_GATEWAY_TEST_HOME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// This test process's private home: randomized, owner-only, kept for the
/// whole process and never removed, so a late write cannot find it gone. A
/// bare local run leaves one per process in the user's temp dir; harness runs
/// set the override and build none.
#[cfg(test)]
fn test_home() -> PathBuf {
    static HOME: std::sync::OnceLock<std::sync::Arc<tempfile::TempDir>> =
        std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        crate::test_dir_keep::kept_private_tempdir_prefixed("mcp-gateway-test-home-")
    })
    .path()
    .to_path_buf()
}

/// No home directory could be determined for a `~` path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoHome;

/// The part after a leading `~` or `~/`, with any further leading `/` or `\` trimmed, so `~//x` is `x`.
/// None for anything else: `~user/x`, `x/~`, "" and a remainder that is absolute or has a Windows prefix
/// (`~/C:/x`) after trimming. `~` alone gives "".
pub(crate) fn tilde_rest(path: &str) -> Option<&str> {
    if path == "~" {
        return Some("");
    }
    let rest = path.strip_prefix("~/")?;
    let rest = rest.trim_start_matches(['/', '\\']);
    let probe = std::path::Path::new(rest);
    if probe.has_root() {
        return None;
    }
    if matches!(
        probe.components().next(),
        Some(std::path::Component::Prefix(_))
    ) {
        return None;
    }
    Some(rest)
}

/// `path` with a leading `~`/`~/` replaced by `home`; `Err(NoHome)` for a tilde path when `home` is None.
pub(crate) fn expand_with(path: &str, home: Option<PathBuf>) -> Result<PathBuf, NoHome> {
    let Some(rest) = tilde_rest(path) else {
        return Ok(PathBuf::from(path));
    };
    if let Some(home) = home {
        return Ok(home.join(rest));
    }
    Err(NoHome)
}

/// `expand_with`, falling back to the current directory (`./rest`) when there is no home: the server's
/// and CLI's rule, and the transparency log's.
pub(crate) fn expand_or_cwd_with(path: &str, home: Option<PathBuf>) -> PathBuf {
    expand_with(path, home)
        .unwrap_or_else(|NoHome| PathBuf::from(".").join(tilde_rest(path).unwrap_or("")))
}

/// `expand_or_cwd_with` with the process's home.
pub(crate) fn expand_or_cwd(path: &str) -> PathBuf {
    expand_or_cwd_with(path, home_dir())
}

/// The folder an environment variable such as `CODEX_HOME` names, when it is
/// followed: in a release build, as written. Under a test home (the debug
/// override, or any test build) only a
/// folder inside that home is followed, so a variable a developer or a runner
/// exported cannot lead a test to a real folder. A test build with no
/// known home follows none.
pub(crate) fn env_folder(var: &str) -> Option<PathBuf> {
    let value = std::env::var_os(var).filter(|v| !v.is_empty())?;
    confine(std::path::Path::new(&value))
}

#[cfg(not(any(test, debug_assertions)))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature for all builds; the test-home variants can refuse"
)]
fn confine(dir: &std::path::Path) -> Option<PathBuf> {
    Some(dir.to_path_buf())
}
#[cfg(all(not(test), debug_assertions))]
fn confine(dir: &std::path::Path) -> Option<PathBuf> {
    match test_override() {
        Some(home) => inside(dir, &home),
        None => Some(dir.to_path_buf()),
    }
}
#[cfg(test)]
fn confine(dir: &std::path::Path) -> Option<PathBuf> {
    inside(dir, &home_dir()?)
}

/// `dir` resolved, when it lies inside `home` resolved: canonical paths, so a
/// symlink cannot lead out, and the caller gets the folder that was checked.
#[cfg(any(test, debug_assertions))]
fn inside(dir: &std::path::Path, home: &std::path::Path) -> Option<PathBuf> {
    let dir = std::fs::canonicalize(dir).ok()?;
    dir.starts_with(std::fs::canonicalize(home).ok()?)
        .then_some(dir)
}

/// The OS config directory. Under the test override it follows
/// `XDG_CONFIG_HOME` (which Windows `dirs` ignores), else `<home>/.config`.
#[cfg(all(not(test), debug_assertions, not(target_os = "macos")))]
#[allow(
    clippy::disallowed_methods,
    reason = "the one place the platform lookups are called"
)]
pub(crate) fn config_dir() -> Option<PathBuf> {
    match test_override() {
        Some(home) => Some(
            std::env::var_os("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from),
        ),
        None => dirs::config_dir(),
    }
}

/// The OS config directory.
#[cfg(all(not(test), not(debug_assertions), not(target_os = "macos")))]
#[allow(
    clippy::disallowed_methods,
    reason = "the one place the platform lookups are called"
)]
pub(crate) fn config_dir() -> Option<PathBuf> {
    dirs::config_dir()
}

/// The OS config directory a test process resolves: under the override,
/// `XDG_CONFIG_HOME` else `<override>/.config`; otherwise `<test home>/.config`,
/// with an inherited `XDG_CONFIG_HOME` ignored.
#[cfg(all(test, not(target_os = "macos")))]
pub(crate) fn config_dir() -> Option<PathBuf> {
    let override_home = test_override();
    let test_home = override_home.is_none().then(test_home);
    resolve_config(
        override_home,
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        None,
        test_home,
    )
}

/// The home a lookup resolves to: the test override, else the private test
/// home when one is given, else the platform home.
#[cfg(test)]
pub(crate) fn resolve_home(
    override_home: Option<PathBuf>,
    platform_home: Option<PathBuf>,
    test_home: Option<PathBuf>,
) -> Option<PathBuf> {
    override_home.or(test_home).or(platform_home)
}

/// The config directory a lookup resolves to. Under the override,
/// `XDG_CONFIG_HOME` else `<override>/.config`; without it, `<test_home>/.config`
/// when a test home is given (an inherited `XDG_CONFIG_HOME` is ignored), else
/// the platform config directory.
#[cfg(test)]
pub(crate) fn resolve_config(
    override_home: Option<PathBuf>,
    xdg: Option<PathBuf>,
    platform_config: Option<PathBuf>,
    test_home: Option<PathBuf>,
) -> Option<PathBuf> {
    match override_home {
        Some(home) => Some(xdg.unwrap_or_else(|| home.join(".config"))),
        None => test_home
            .map(|home| home.join(".config"))
            .or(platform_config),
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "home_dir_probe_tests.rs"]
mod probe_tests;

#[cfg(tp3)]
#[cfg(test)]
mod tests {
    use super::*;

    fn p(path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    /// R1.1-R1.3, R1.8: the override wins, then the test home, then the platform.
    #[test]
    fn resolve_home_prefers_override_then_test_home_then_platform() {
        assert_eq!(
            resolve_home(Some(p("/o")), Some(p("/p")), Some(p("/t"))),
            Some(p("/o"))
        );
        assert_eq!(
            resolve_home(None, Some(p("/p")), Some(p("/t"))),
            Some(p("/t"))
        );
        assert_eq!(resolve_home(None, Some(p("/p")), None), Some(p("/p")));
        assert_eq!(resolve_home(None, None, None), None);
    }

    /// R1.4-R1.7, R1.9: XDG counts only under the override; without it the test
    /// home decides, and the platform value is used only outside a test home.
    #[test]
    fn resolve_config_honours_xdg_only_under_the_override() {
        assert_eq!(
            resolve_config(Some(p("/o")), Some(p("/x")), Some(p("/pc")), Some(p("/t"))),
            Some(p("/x"))
        );
        assert_eq!(
            resolve_config(Some(p("/o")), None, Some(p("/pc")), Some(p("/t"))),
            Some(p("/o/.config"))
        );
        assert_eq!(
            resolve_config(None, Some(p("/x")), Some(p("/pc")), Some(p("/t"))),
            Some(p("/t/.config"))
        );
        assert_eq!(
            resolve_config(None, Some(p("/x")), Some(p("/pc")), None),
            Some(p("/pc"))
        );
        assert_eq!(resolve_config(None, None, None, None), None);
    }

    #[test]
    fn tilde_rest_names_home_paths() {
        assert_eq!(tilde_rest("~"), Some(""));
        assert_eq!(tilde_rest("~/x"), Some("x"));
        assert_eq!(tilde_rest("~//x"), Some("x"));
        assert_eq!(tilde_rest("~/\\x"), Some("x"));
        assert_eq!(tilde_rest("~user/x"), None);
        assert_eq!(tilde_rest("x/~"), None);
        assert_eq!(tilde_rest(""), None);
    }

    #[test]
    #[cfg(windows)]
    fn tilde_rest_rejects_a_windows_absolute_remainder() {
        assert_eq!(tilde_rest("~/C:/x"), None);
    }

    #[test]
    fn expand_with_resolves_against_the_given_home() {
        let home = PathBuf::from("/home/test");
        assert_eq!(expand_with("~", Some(home.clone())).unwrap(), home);
        assert_eq!(
            expand_with("~/x", Some(home.clone())).unwrap(),
            home.join("x")
        );
        assert_eq!(
            expand_with("~//x", Some(home.clone())).unwrap(),
            home.join("x")
        );
    }

    #[test]
    fn expand_without_a_home_refuses_or_falls_back_to_cwd() {
        assert_eq!(expand_with("~/x", None), Err(NoHome));
        assert_eq!(expand_or_cwd_with("~/x", None), PathBuf::from("./x"));
    }

    #[test]
    fn non_tilde_path_passes_through_unchanged() {
        let home = Some(PathBuf::from("/home/test"));
        assert_eq!(
            expand_with("x/~", home.clone()).unwrap(),
            PathBuf::from("x/~")
        );
        assert_eq!(expand_with("x/~", None).unwrap(), PathBuf::from("x/~"));
        assert_eq!(expand_or_cwd_with("x/~", home), PathBuf::from("x/~"));
        assert_eq!(expand_or_cwd_with("x/~", None), PathBuf::from("x/~"));
    }
}
