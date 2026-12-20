// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The proxy's directory against the system's socket path limit: a base that
//! makes the longest socket bound there (the Linux launcher's control socket,
//! beside the proxy's) exactly the longest path the system takes binds both;
//! one byte more is refused before anything is made, naming the directory,
//! not a path. Runs on every system.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::super::AllowlistProxy;
use super::{FakeConnect, FakeInterfaces, FakeResolve};

/// The longest socket path the system binds: the address's path field less
/// its terminating zero byte.
const LIMIT: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

/// The longest socket name bound in the proxy's directory: on Linux the
/// launcher puts its control socket beside the proxy's; on macOS the proxy's
/// own is the only one there.
const LONGEST: &str = if cfg!(target_os = "linux") {
    "control.sock"
} else {
    "proxy.sock"
};

/// What the directory adds to its base: a separator, the four-byte prefix,
/// sixteen hex digits, a separator, then the longest socket name.
const ADDED: usize = 1 + 4 + 16 + 1 + LONGEST.len();

/// A fresh directory whose path is exactly `len` bytes, under a short root.
fn base_of(root: &Path, len: usize) -> PathBuf {
    let used = root.as_os_str().len() + 1;
    assert!(
        len > used,
        "the root {} is too long for this row",
        root.display()
    );
    let base = root.join("b".repeat(len - used));
    std::fs::create_dir(&base).expect("make the base");
    assert_eq!(base.as_os_str().len(), len);
    base
}

fn bind(base: &Path) -> std::io::Result<AllowlistProxy> {
    let connect = Arc::new(FakeConnect {
        dials: std::sync::Mutex::new(Vec::new()),
        echo: "127.0.0.1:9".parse().expect("addr"),
        gate: super::Gate::default(),
        on_dial: std::sync::Mutex::new(None),
        hang: std::sync::Mutex::new(None),
        target: std::sync::Mutex::new(None),
    });
    AllowlistProxy::bind(
        Some(base.as_os_str().to_owned()),
        Arc::new(FakeResolve::default()),
        connect,
        Arc::new(FakeInterfaces(std::sync::Mutex::new(Some(Vec::new())))),
    )
}

#[tokio::test]
async fn a_socket_path_at_the_limit_binds_in_a_short_named_directory() {
    let root = tempfile::Builder::new()
        .tempdir_in("/tmp")
        .expect("a short root");
    let base = base_of(root.path(), LIMIT - ADDED);
    let proxy = bind(&base).expect("a directory whose longest socket fits binds");
    let longest = proxy.unix_path().with_file_name(LONGEST);
    assert_eq!(longest.as_os_str().len(), LIMIT);
    if longest != proxy.unix_path() {
        let _control = std::os::unix::net::UnixListener::bind(&longest)
            .expect("the longest socket beside the proxy's binds at exactly the limit");
    }
    // The same base written with a trailing separator builds the same paths.
    let mut slashed = base.as_os_str().to_owned();
    slashed.push("/");
    bind(Path::new(&slashed)).expect("a trailing separator adds no byte to the paths");
    let dir = proxy
        .unix_path()
        .parent()
        .and_then(Path::file_name)
        .expect("the proxy's directory")
        .to_string_lossy()
        .into_owned();
    assert!(
        dir.starts_with("gwp-") && dir.len() == 20,
        "the directory name is the short one: {dir}"
    );
}

#[tokio::test]
async fn one_byte_past_the_limit_is_refused_naming_the_directory() {
    let root = tempfile::Builder::new()
        .tempdir_in("/tmp")
        .expect("a short root");
    let base = base_of(root.path(), LIMIT - ADDED + 1);
    let Err(error) = bind(&base) else {
        panic!("a path one byte past the limit must be refused");
    };
    let text = error.to_string();
    assert!(
        text.contains(&base.display().to_string()) && text.contains("too long"),
        "the refusal names the directory to shorten: {text}"
    );
    assert!(!text.contains(".sock"), "never a socket's path: {text}");
    let made = std::fs::read_dir(&base).expect("read the base").count();
    assert_eq!(made, 0, "nothing was made under the base");
}
