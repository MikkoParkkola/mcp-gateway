// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the shared npm module: the reads of an install follow no link
//! and take only regular files, the proxy is written by address, and the
//! two ways a run starts the bin.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::{Install, Start, fetch_env, package_name, proxy_url, run_after};

const CANARY: &str = "canary text of a file of the user's";

/// An install folder `pkg` in a fresh home, holding package `p` with
/// `bin.js` as its bin, and a canary file beside the home's install.
fn home() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let home = tempfile::tempdir().expect("home");
    let pkg = home.path().join("pkg");
    let package = pkg.join("node_modules/p");
    std::fs::create_dir_all(&package).expect("package");
    std::fs::write(
        package.join("package.json"),
        br#"{"name":"p","bin":"bin.js"}"#,
    )
    .expect("manifest");
    std::fs::write(package.join("bin.js"), b"#!/usr/bin/env node\n").expect("bin");
    std::fs::write(pkg.join("package-lock.json"), br#"{"packages":{}}"#).expect("lock");
    let canary = home.path().join("canary.txt");
    std::fs::write(&canary, CANARY).expect("canary");
    (home, pkg, canary)
}

fn open(pkg: &Path) -> std::io::Result<Install> {
    Install::open(rustix::fs::CWD, pkg, pkg.to_owned())
}

/// Replace the file `path` by a link to `to`.
fn relink(path: &Path, to: &Path) {
    std::fs::remove_file(path).expect("remove");
    symlink(to, path).expect("symlink");
}

/// Kills "the spec's version stays in the name" for both spec shapes.
#[test]
fn a_spec_names_its_package_without_the_version() {
    for (spec, name) in [
        ("p", "p"),
        ("p@1.2.3", "p"),
        ("@s/p", "@s/p"),
        ("@s/p@1.2.3", "@s/p"),
    ] {
        assert_eq!(package_name(spec), name, "{spec}");
    }
}

/// Kills "a name is set twice" and "a proxy variable misses the proxy": on
/// every system the environment names each variable once, every proxy
/// variable holds this fetch's proxy, the scripts stay off, and the trust
/// files come from `config`.
#[test]
fn the_environment_sends_everything_through_this_fetchs_proxy() {
    let env = fetch_env("c0ffee", 41_234, "/n/bin", "/h", "/cfg");
    let names: std::collections::BTreeSet<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names.len(), env.len(), "a name is set twice: {env:?}");
    let value = |name: &str| {
        env.iter()
            .find(|(k, _)| k == name)
            .map_or_else(|| panic!("{name} unset"), |(_, v)| v.as_str())
    };
    let proxy = proxy_url("c0ffee", 41_234);
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "npm_config_proxy",
        "npm_config_https_proxy",
    ] {
        assert_eq!(value(name), proxy, "{name}");
    }
    assert_eq!(value("npm_config_ignore_scripts"), "true");
    assert_eq!(value("npm_config_cafile"), "/cfg/ca.pem");
    assert_eq!(value("HOME"), "/h");
    assert_eq!(value("PATH"), "/n/bin");
}

/// Kills "the proxy is named `localhost`", which does not resolve inside the
/// macOS fetch profile.
#[test]
fn the_proxy_is_written_by_its_loopback_address() {
    assert_eq!(
        proxy_url("c0ffee", 41_234),
        "http://x:c0ffee@127.0.0.1:41234"
    );
}

/// The plain install reads, as the control for the link rows below.
#[test]
fn a_plain_install_reads_its_lock_and_bin() {
    let (_home, pkg, _canary) = home();
    let install = open(&pkg).expect("install");
    install.lock().expect("lock");
    assert_eq!(
        install.bin("p").expect("bin"),
        pkg.join("node_modules/p/bin.js")
    );
}

/// Kills m-follow-link: a link at any part of a read refuses, and the
/// canary's text is in no answer.
#[test]
fn a_link_at_any_part_of_a_read_refuses() {
    let (_home, pkg, canary) = home();
    relink(&pkg.join("package-lock.json"), &canary);
    let refused = open(&pkg)
        .expect("install")
        .lock()
        .expect_err("linked lock");
    assert!(refused.contains("not a plain file"), "{refused}");
    assert!(!refused.contains(CANARY));

    let (_home, pkg, canary) = home();
    relink(&pkg.join("node_modules/p/package.json"), &canary);
    let refused = open(&pkg)
        .expect("install")
        .bin("p")
        .expect_err("linked manifest");
    assert!(!refused.to_string().contains(CANARY));

    let (home_dir, pkg, _canary) = home();
    let elsewhere = home_dir.path().join("elsewhere");
    std::fs::rename(pkg.join("node_modules/p"), &elsewhere).expect("move");
    symlink(&elsewhere, pkg.join("node_modules/p")).expect("symlink");
    let refused = open(&pkg)
        .expect("install")
        .bin("p")
        .expect_err("linked package");
    assert!(
        refused.to_string().contains("outside the package"),
        "{refused}"
    );

    let (home_dir, pkg, _canary) = home();
    let real = home_dir.path().join("real-pkg");
    std::fs::rename(&pkg, &real).expect("move");
    symlink(&real, &pkg).expect("symlink");
    assert!(open(&pkg).is_err(), "a linked install folder opens");
}

/// Kills "the package name is joined as given": a spec whose name is `..`
/// or `../x` names a folder outside `node_modules`, and `@s/..` leaves the
/// scoped package while staying under `node_modules`; each folder holds a
/// real package here, and every such spec refuses without reading it.
#[test]
fn a_package_name_that_leaves_node_modules_refuses() {
    let (_home, pkg, _canary) = home();
    let manifest = br#"{"name":"p","bin":"bin.js"}"#;
    std::fs::create_dir_all(pkg.join("node_modules/@s")).expect("scope");
    for dir in [pkg.clone(), pkg.join("node_modules"), pkg.join("x")] {
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("package.json"), manifest).expect("manifest");
        std::fs::write(dir.join("bin.js"), b"#!/usr/bin/env node\n").expect("bin");
    }
    let install = open(&pkg).expect("install");
    for spec in ["..", "@s/..", "../x", "@s/../x", "./p", "@s/"] {
        let refused = install.bin(spec).expect_err(spec);
        assert!(
            refused.to_string().contains("outside the package"),
            "{spec}: {refused}"
        );
    }
}

/// Kills "the `@` counts as the scope": a spec with an empty scope, `@/p`,
/// refuses even when `node_modules/@/p` holds a real package.
#[test]
fn an_empty_scope_refuses() {
    let (_home, pkg, _canary) = home();
    let package = pkg.join("node_modules/@/p");
    std::fs::create_dir_all(&package).expect("package");
    std::fs::write(
        package.join("package.json"),
        br#"{"name":"p","bin":"bin.js"}"#,
    )
    .expect("manifest");
    std::fs::write(package.join("bin.js"), b"#!/usr/bin/env node\n").expect("bin");
    let refused = open(&pkg)
        .expect("install")
        .bin("@/p")
        .expect_err("empty scope");
    assert!(
        refused.to_string().contains("outside the package"),
        "{refused}"
    );
}

/// Package `p`'s manifest in `pkg`, rewritten with `bin` as its bin.
fn with_bin(pkg: &Path, bin: &str) {
    let manifest = serde_json::json!({"name": "p", "bin": bin}).to_string();
    std::fs::write(pkg.join("node_modules/p/package.json"), manifest).expect("manifest");
}

/// Kills "a `..` in the bin always refuses" and "a `..` may climb out": a
/// parent step that stays in the package runs, as it did on Linux, and one
/// that would leave it refuses.
#[test]
fn a_parent_step_in_the_bin_stays_inside_the_package() {
    let (_home, pkg, _canary) = home();
    let package = pkg.join("node_modules/p");
    std::fs::write(package.join("cli.js"), b"#!/usr/bin/env node\n").expect("cli");
    // `dist` exists, as the old Linux lookup needed it to resolve the path.
    std::fs::create_dir_all(package.join("dist")).expect("dist");
    std::fs::create_dir_all(pkg.join("node_modules/x")).expect("x");
    std::fs::write(pkg.join("node_modules/x/cli.js"), b"").expect("x cli");
    let install = open(&pkg).expect("install");
    with_bin(&pkg, "dist/../cli.js");
    assert_eq!(install.bin("p").expect("dist/.."), package.join("cli.js"));
    for bin in ["../x/cli.js", "dist/../../x/cli.js"] {
        with_bin(&pkg, bin);
        let refused = install.bin("p").expect_err(bin);
        assert!(
            refused.to_string().contains("outside the package"),
            "{bin}: {refused}"
        );
    }
}

/// Kills m-follow-link on the bin's own path: a linked bin file, and a
/// linked folder on the way to it, both refuse, even when the link points
/// inside the package.
#[test]
fn a_link_on_the_way_to_the_bin_refuses() {
    let (_home, pkg, _canary) = home();
    let package = pkg.join("node_modules/p");
    symlink(package.join("bin.js"), package.join("linked.js")).expect("file link");
    std::fs::create_dir_all(package.join("real")).expect("real");
    std::fs::write(package.join("real/cli.js"), b"").expect("real cli");
    symlink(package.join("real"), package.join("lib")).expect("folder link");
    let install = open(&pkg).expect("install");
    for bin in ["linked.js", "lib/cli.js"] {
        with_bin(&pkg, bin);
        let refused = install.bin("p").expect_err(bin);
        assert!(
            refused.to_string().contains("outside the package"),
            "{bin}: {refused}"
        );
    }
}

/// Kills "a FIFO is read": a FIFO as the lock refuses at once instead of
/// waiting for a writer.
#[test]
fn a_fifo_as_the_lock_refuses_without_waiting() {
    let (_home, pkg, _canary) = home();
    let lock = pkg.join("package-lock.json");
    std::fs::remove_file(&lock).expect("remove");
    let made = std::process::Command::new("mkfifo")
        .arg(&lock)
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo {made}");
    let refused = open(&pkg).expect("install").lock().expect_err("fifo");
    assert!(refused.contains("not a plain file"), "{refused}");
}

/// Kills "the run ignores how it starts": direct runs the bin, by node puts
/// the node first; PATH is node's folder, then the install's `.bin`.
#[test]
fn a_run_starts_the_bin_directly_or_by_node() {
    let (_home, pkg, _canary) = home();
    let install = open(&pkg).expect("install");
    let bin = pkg.join("node_modules/p/bin.js").display().to_string();
    let path = format!("/n/bin:{}", pkg.join("node_modules/.bin").display());
    let direct =
        run_after(&install, "p@1", &["-x".into()], "/n/bin", Start::Direct).expect("direct");
    assert_eq!(direct.program, bin);
    assert_eq!(direct.argv, [bin.clone(), "-x".into()]);
    assert_eq!(direct.path, path);
    let node = Path::new("/n/bin/node");
    let by_node = run_after(
        &install,
        "p@1",
        &["-x".into()],
        "/n/bin",
        Start::ByNode(node),
    )
    .expect("by node");
    assert_eq!(by_node.program, "/n/bin/node");
    assert_eq!(by_node.argv, ["/n/bin/node".to_owned(), bin, "-x".into()]);
    assert_eq!(by_node.path, path);
}
