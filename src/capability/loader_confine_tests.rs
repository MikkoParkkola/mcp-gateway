// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Confined, bounded capability reads: every capability file is read through
//! one reader that never leaves its root, never blocks on a special file and
//! stops at fixed bounds. Unix rows: links and FIFOs.

use std::path::Path;
use std::sync::Arc;

use tempfile::TempDir;

use super::CapabilityLoader;
use crate::capability::{CapabilityBackend, CapabilityExecutor};

fn yaml(name: &str) -> String {
    format!(
        "name: {name}\ndescription: A test capability\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.example.com\n      path: /test\n"
    )
}

fn write(dir: &Path, rel: &str, name: &str) {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, yaml(name)).unwrap();
}

fn root(dir: &TempDir) -> &str {
    dir.path().to_str().unwrap()
}

fn names(files: &[super::LoadedCapability]) -> Vec<String> {
    let mut names: Vec<String> = files.iter().map(|f| f.definition.name.clone()).collect();
    names.sort();
    names
}

/// A FIFO named like a capability. Nothing ever writes it: a reader that
/// opens it blocking waits forever.
fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo {}", path.display());
}

/// Release a reader parked in a blocking open of `path`, so a red run ends.
fn release(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path);
}

/// MIK-11350.READ.1 (T24): a link out of its root is not read.
#[tokio::test]
async fn a_link_out_of_its_root_is_not_read() {
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    write(outside.path(), "x.yaml", "outside");
    std::os::unix::fs::symlink(outside.path().join("x.yaml"), dir.path().join("link.yaml"))
        .unwrap();
    write(dir.path(), "inside.yaml", "inside");

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir))
        .await
        .unwrap();

    assert_eq!(
        names(&loaded.files),
        ["inside"],
        "the outside file is not served"
    );
}

/// MIK-11350.READ.1 (T24): a directory link out of its root is not descended.
#[tokio::test]
async fn a_directory_link_out_of_its_root_is_not_descended() {
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    write(outside.path(), "x.yaml", "outside");
    std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir))
        .await
        .unwrap();

    assert!(
        loaded.files.is_empty(),
        "nothing outside the root is served"
    );
}

/// MIK-11350.READ.2 (T34): a FIFO named x.yaml does not block the load.
#[tokio::test]
async fn a_fifo_does_not_block_the_load() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "real.yaml", "real");
    let pipe = dir.path().join("x.yaml");
    fifo(&pipe);

    let load = CapabilityLoader::load_directory_with_paths(root(&dir));
    let outcome = tokio::time::timeout(crate::test_wait::HANG_BOUND, load).await;
    release(&pipe);

    let loaded = outcome.expect("the load ends").unwrap();
    assert_eq!(names(&loaded.files), ["real"]);
}

/// MIK-11350.READ.2 (T34): a single-file read of a FIFO does not block.
#[tokio::test]
async fn a_single_file_read_of_a_fifo_does_not_block() {
    let dir = TempDir::new().unwrap();
    let pipe = dir.path().join("x.yaml");
    fifo(&pipe);

    let read = crate::capability::parse_capability_file(&pipe);
    let outcome = tokio::time::timeout(crate::test_wait::HANG_BOUND, read).await;
    release(&pipe);

    assert!(
        outcome.expect("the read ends").is_err(),
        "a FIFO is not a capability"
    );
}

/// MIK-11350.READ.2 (T34): the rug-pull scan run before every reload does not
/// block on a FIFO.
#[tokio::test]
async fn the_rug_pull_scan_does_not_block_on_a_fifo() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "real.yaml", "real");
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()));
    backend.load_from_directory(root(&dir)).await.unwrap();
    let pipe = dir.path().join("x.yaml");
    fifo(&pipe);

    let scan = backend.detect_rug_pulls();
    let outcome = tokio::time::timeout(crate::test_wait::HANG_BOUND, scan).await;
    release(&pipe);

    assert!(outcome.expect("the scan ends").is_empty());
}

/// MIK-11350.READ.3 (T35): a directory link to its own ancestor ends the walk
/// as a bound; the rest of the root still loads.
#[tokio::test]
async fn a_directory_cycle_ends_as_a_bound_and_the_rest_loads() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "sub/real.yaml", "real");
    std::os::unix::fs::symlink(dir.path(), dir.path().join("sub/loop")).unwrap();

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir))
        .await
        .expect("a cycle is a bound, not a failed directory");

    assert_eq!(
        names(&loaded.files),
        ["real"],
        "served once, not once per lap"
    );
}

/// MIK-11350.READ.3 (T35): a file over the 1 MiB bound is not read.
#[tokio::test]
async fn a_file_over_the_size_bound_is_not_read() {
    let dir = TempDir::new().unwrap();
    let padding = "#".repeat(1024 * 1024);
    std::fs::write(
        dir.path().join("big.yaml"),
        format!("{}{padding}\n", yaml("big")),
    )
    .unwrap();
    write(dir.path(), "small.yaml", "small");

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir))
        .await
        .unwrap();

    assert_eq!(names(&loaded.files), ["small"]);
}

/// MIK-11350.READ.6 (T52): a final link inside the root is read like the file
/// it names. Guard: green before and after.
#[tokio::test]
async fn a_final_link_inside_the_root_is_read() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), ".store/x.yaml", "linked");
    std::os::unix::fs::symlink(
        dir.path().join(".store/x.yaml"),
        dir.path().join("link.yaml"),
    )
    .unwrap();

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir))
        .await
        .unwrap();

    assert_eq!(names(&loaded.files), ["linked"]);
    // The key stays the lexical path under the root, not the link's target.
    assert_eq!(
        loaded.files[0].path,
        super::source_path(root(&dir), &dir.path().join("link.yaml"))
    );
}

/// MIK-11350.READ.6 (T51): a directory link inside the root to a sibling
/// subtree is walked. Guard: green before and after.
#[tokio::test]
async fn a_directory_link_inside_the_root_is_walked() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "real/x.yaml", "x");
    std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("alias")).unwrap();

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir))
        .await
        .unwrap();

    assert_eq!(loaded.files.len(), 2, "both paths are read");
}

/// A subdirectory that cannot be listed fails the root, as before the
/// reader: what lies below it is unknown, so the load must not look complete.
#[tokio::test]
async fn an_unlistable_subdirectory_fails_the_root() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        // Root lists a mode-000 directory; the row needs a refused listing.
        return;
    }
    let dir = TempDir::new().unwrap();
    write(dir.path(), "ok.yaml", "ok");
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir)).await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(loaded.is_err(), "the root failed to load");
}

/// The root error names the first subdirectory that failed and why, not only
/// how many; a later failure never replaces it.
#[tokio::test]
async fn the_root_error_names_the_first_failing_subdirectory() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        // Root lists a mode-000 directory; the row needs a refused listing.
        return;
    }
    let dir = TempDir::new().unwrap();
    write(dir.path(), "ok.yaml", "ok");
    let first = dir.path().join("a_locked");
    let second = dir.path().join("b_locked");
    for locked in [&first, &second] {
        std::fs::create_dir(locked).unwrap();
        std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    }

    let loaded = CapabilityLoader::load_directory_with_paths(root(&dir)).await;
    for locked in [&first, &second] {
        std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let message = loaded.err().expect("the root failed to load").to_string();
    assert!(message.contains("a_locked"), "{message}");
    assert!(!message.contains("b_locked"), "{message}");
}

/// The root error carries the count, the first failing path and its reason
/// together, from a synthetic coverage: no permission trick, so it also runs
/// under a root-run CI job.
#[test]
fn the_root_error_carries_the_count_the_first_path_and_the_reason() {
    use crate::capability::reader::{Coverage, Why};
    let mut coverage = Coverage::default();
    coverage.unlist(
        "/caps/a".into(),
        "open",
        Why::Failed(std::io::ErrorKind::PermissionDenied),
    );
    coverage.unlist(
        "/caps/b".into(),
        "list",
        Why::Failed(std::io::ErrorKind::NotFound),
    );

    let message = super::unlisted_root_error(Path::new("/caps"), &coverage).to_string();

    assert!(
        message.contains("2 subdirectory listing(s) failed"),
        "{message}"
    );
    assert!(message.contains("/caps/a"), "{message}");
    assert!(!message.contains("/caps/b"), "{message}");
    assert!(message.contains("PermissionDenied"), "{message}");
}
