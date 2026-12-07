// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The fetch rows over a copied npm tree (L-tls2, L-npmrc, L-nvm) and the
//! `/usr/local` canaries (L-canary), on the fetch rows' helpers.

use super::*;

/// A writable copy of the host's npm and node in an NVM-shaped tree: the
/// scratch dir and the tree (`bin/node`, `bin/npm`, `bin/npx`, npm's package
/// under `lib/node_modules/npm` without its builtin `npmrc`, an empty `etc`).
fn nvm_copy(npx: &std::path::Path, version: &str) -> (tempfile::TempDir, PathBuf) {
    let npx_real = std::fs::canonicalize(npx).expect("npx's real file");
    let npm_root = npx_real.ancestors().nth(2).expect("npm's package dir");
    let node = std::fs::canonicalize(npx.with_file_name("node")).expect("node beside npx");
    let scratch = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("scratch");
    let tree = scratch.path().join(".nvm/versions/node").join(version);
    let modules = tree.join("lib/node_modules");
    for dir in [tree.join("bin"), tree.join("etc"), modules.clone()] {
        std::fs::create_dir_all(dir).expect("tree");
    }
    // npm's builtin `npmrc` stays behind: L-npmrc plants a token in the host's
    // and removes it again, so it can vanish mid-copy, and no row here wants
    // the host's (L-tls2 writes its own).
    let npm_dir = modules.join("npm");
    std::fs::create_dir_all(&npm_dir).expect("npm's package dir");
    for entry in std::fs::read_dir(npm_root).expect("npm's package dir") {
        let entry = entry.expect("npm's entry");
        if entry.file_name() == "npmrc" {
            continue;
        }
        let copied = std::process::Command::new("cp")
            .arg("-R")
            .arg(entry.path())
            .arg(&npm_dir)
            .status()
            .expect("cp");
        assert!(copied.success(), "copying npm's {:?}", entry.file_name());
    }
    std::fs::copy(&node, tree.join("bin/node")).expect("copying node");
    for tool in ["npm", "npx"] {
        let cli = format!("../lib/node_modules/npm/bin/{tool}-cli.js");
        std::os::unix::fs::symlink(cli, tree.join("bin").join(tool)).expect("link");
    }
    (scratch, tree)
}

/// [`nvm_copy`] with both npmrc files npm reads from its own install
/// (builtin and global) turning TLS off and trusting `hostile_ca`; returns
/// the scratch dir and `bin`.
fn hostile_npm(npx: &std::path::Path, hostile_ca: &str) -> (tempfile::TempDir, PathBuf) {
    let (scratch, tree) = nvm_copy(npx, "v0.0.0-hostile");
    let ca = tree.join("hostile-ca.pem");
    std::fs::write(&ca, hostile_ca).expect("hostile CA");
    let rc = format!("strict-ssl=false\ncafile={}\n", ca.display());
    std::fs::write(tree.join("lib/node_modules/npm/npmrc"), &rc).expect("builtin npmrc");
    std::fs::write(tree.join("etc/npmrc"), &rc).expect("global npmrc");
    (scratch, tree.join("bin"))
}

/// L-tls2: npm's own npmrc files turn TLS off and trust the registry's CA,
/// which the bundle lacks; the fetch still refuses. Kills m-cafile through
/// its positive control (the same copied npm fetches when the bundle holds
/// the registry's CA). The strict-ssl, globalconfig and userconfig pins rest
/// on R-env: npm's builtin npmrc is covered by an empty file and the tree's
/// `etc/npmrc` is not in the root, so no file here can undo them.
#[tokio::test]
async fn l_tls2_a_hostile_npmrc_in_the_npm_tree_changes_nothing() {
    let Some(gateway) = gateway_bin() else {
        return;
    };
    let Some(npx) = host_npx() else {
        return;
    };
    if !sandbox_runs(&gateway).await {
        return;
    }
    let fake = package(
        "mcp-fake",
        &[("mcp-fake", "bin/cli.sh")],
        serde_json::json!({}),
    );
    let registry = Registry::start(vec![fake], "fetch rows CA").await;
    let (_scratch, bin) = hostile_npm(&npx, &registry.ca_pem);
    let mut path = OsString::from(&bin);
    path.push(":/usr/bin:/bin");
    let target = Target {
        program: PathBuf::from("npx"),
        args: vec![OsString::from("mcp-fake")],
    };
    let port = registry.port;
    let trusted = preview(
        &gateway,
        &target,
        &registry.ca_pem,
        port,
        Some(path.clone()),
        GUARD,
    )
    .await;
    let out = trusted.expect("the copied npm fetched with the registry's CA in the bundle");
    assert_eq!(lines(&out), ["bin-ran"], "{out}");
    let other = crate::test_fixture_host::test_pki("registry.npmjs.org", "unrelated CA")
        .ca
        .pem();
    preview(&gateway, &target, &other, port, Some(path), GUARD)
        .await
        .expect_err("npm's own npmrc turned TLS off or trusted another CA");
}
/// The package whose bin runs [`CANARY_BIN`].
fn canary_package() -> Package {
    Package {
        name: "mcp-canary",
        version: "1.0.0",
        manifest: serde_json::json!({"bin": {"mcp-canary": "bin/cli.sh"}}),
        files: vec![("bin/cli.sh", CANARY_BIN.to_vec(), 0o755)],
    }
}

/// The canary package's bin: names each argument it can read content from,
/// then shows node runs in the run phase.
const CANARY_BIN: &[u8] =
    b"#!/bin/sh\nfor f in \"$@\"; do test -s \"$f\" && echo \"readable $f\"; done\nnode -e 'console.log(\"node-ran\")'\necho bin-ran\n";

/// npm's package directory when npx is a `/usr/local` install, else `None`
/// (skip).
fn usr_local_npm() -> Option<PathBuf> {
    let npx = host_npx()?;
    let real = std::fs::canonicalize(&npx).expect("npx's real file");
    let package = real
        .ancestors()
        .nth(2)
        .filter(|p| p.starts_with("/usr/local") && p.ends_with("node_modules/npm"));
    match package {
        Some(package) => Some(package.to_owned()),
        None => skip("npm is not a /usr/local install").map(|n| match n {}),
    }
}

/// `npx mcp-canary <paths>`: the run's stdout lines; `None` to skip.
async fn canary_run(paths: &[&PathBuf]) -> Option<Vec<String>> {
    let fake = canary_package();
    let args: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let ran = npx("mcp-canary", &args, vec![fake], Bundle::Registry).await?;
    let out = ran.expect("the fetch and the run succeeded");
    Some(lines(&out).into_iter().map(str::to_owned).collect())
}

/// L-canary, kills "the fetch binds the /usr/local trees whole": on a
/// `/usr/local` node (the hosted runner's), what already sits beside node in
/// `/usr/local/bin` and beside npm in `/usr/local/lib/node_modules` is not
/// readable by the fetched package's run phase, while node itself runs
/// there. Nothing is written under `/usr/local`: the row reads what is there.
#[tokio::test]
async fn l_canary_a_usr_local_install_shows_the_package_only_node_and_npm() {
    if usr_local_npm().is_none() {
        return;
    }
    // One canary from EACH tree, so a whole-tree bind of either one is
    // probed: a regular file with content, never a symlink (which could
    // point out of the tree), other than what the fetch shows (node and npm,
    // and npm's aliases beside node). In lib/node_modules the entries are
    // package directories, so the canary is another package's package.json.
    let regular = |p: &std::path::Path| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file() && m.len() > 0)
    };
    let sorted = |dir: &str, shown: &[&str]| {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| !shown.iter().any(|s| e.file_name() == *s))
            .map(|e| e.path())
            .collect();
        entries.sort();
        entries
    };
    let in_bin = sorted("/usr/local/bin", &["node", "npm", "npx"])
        .into_iter()
        .find(|p| regular(p));
    let in_modules = sorted("/usr/local/lib/node_modules", &["npm"])
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir()))
        .map(|p| p.join("package.json"))
        .find(|p| regular(p));
    let (Some(in_bin), Some(in_modules)) = (in_bin, in_modules) else {
        let _ = skip("no in-tree regular file beside node, or beside npm, under /usr/local");
        return;
    };
    let canaries = [in_bin, in_modules];
    let Some(seen) = canary_run(&canaries.iter().collect::<Vec<_>>()).await else {
        return;
    };
    assert_eq!(seen, ["node-ran", "bin-ran"], "{canaries:?}");
}
/// L-npmrc, kills npmrc-unmasked: a registry token in npm's builtin `npmrc`
/// cannot be read by the fetched package (an empty file covers it in the
/// root, whatever npm's layout), and the fetch still works. The token goes
/// into a copy of the host's npm under the row's own temp dir, never into
/// the host's npm, which other processes may read meanwhile.
#[tokio::test]
async fn l_npmrc_a_token_in_npms_builtin_npmrc_stays_unreadable() {
    let Some(gateway) = gateway_bin() else {
        return;
    };
    let Some(npx) = host_npx() else {
        return;
    };
    if !sandbox_runs(&gateway).await {
        return;
    }
    let (_scratch, tree) = nvm_copy(&npx, "v0.0.0-npmrc");
    let npmrc = tree.join("lib/node_modules/npm/npmrc");
    std::fs::write(
        &npmrc,
        b"//registry.npmjs.org/:_authToken=preview-canary-token\n",
    )
    .expect("builtin npmrc");
    let out = canary_run_in(&gateway, &tree, &[npmrc]).await;
    assert_eq!(lines(&out), ["node-ran", "bin-ran"], "{out}");
}

/// L-nvm, kills "a runtime tree is bound whole" end to
/// end: a copy of the host's npm and node in an NVM-shaped tree fetches and
/// runs the package from the two narrow binds alone (npm fetched it, node
/// runs in the run phase), while a token in the tree's `etc/npmrc` and a
/// planted global package's config stay unreadable to the package.
#[tokio::test]
async fn l_nvm_npm_and_node_run_from_the_two_narrow_binds() {
    let Some(gateway) = gateway_bin() else {
        return;
    };
    let Some(npx) = host_npx() else {
        return;
    };
    if !sandbox_runs(&gateway).await {
        return;
    }
    let (_scratch, tree) = nvm_copy(&npx, "v0.0.0-narrow");
    let global = tree.join("lib/node_modules/preview-canary");
    std::fs::create_dir_all(&global).expect("global package");
    let canaries = [tree.join("etc/npmrc"), global.join("config")];
    for canary in &canaries {
        std::fs::write(
            canary,
            b"//registry.npmjs.org/:_authToken=preview-canary-token\n",
        )
        .expect("canary");
    }
    let out = canary_run_in(&gateway, &tree, &canaries).await;
    assert_eq!(lines(&out), ["node-ran", "bin-ran"], "{out}");
}

/// `npx mcp-canary <canaries>` with the copied `tree`'s `bin` first on PATH:
/// the run's stdout.
async fn canary_run_in(
    gateway: &std::path::Path,
    tree: &std::path::Path,
    canaries: &[PathBuf],
) -> String {
    let registry = Registry::start(vec![canary_package()], "fetch rows CA").await;
    let mut path = OsString::from(tree.join("bin"));
    path.push(":/usr/bin:/bin");
    let target = Target {
        program: PathBuf::from("npx"),
        args: std::iter::once("mcp-canary".into())
            .chain(canaries.iter().map(|c| c.clone().into_os_string()))
            .collect(),
    };
    let ran = preview(
        gateway,
        &target,
        &registry.ca_pem,
        registry.port,
        Some(path),
        GUARD,
    )
    .await;
    ran.expect("the copied npm fetched and node ran")
}
