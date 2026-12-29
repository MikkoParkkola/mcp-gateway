// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How a real preview image ends, with the real `hdiutil` on macOS only: the
//! next run clears what a killed gateway left attached.

use std::time::Duration;

use super::super::super::super::home::{PreviewDir, Root};
use super::super::super::leftovers::{GatewayFolder, clear_leftovers};
use super::super::super::{Hdiutil, Image, bound};
use super::super::cleanup_detach;
use super::{keep, serial};

/// Set in the child this row starts: where its root lives.
const CHILD_BASE: &str = "PREVIEW_LEFTOVER_CHILD_BASE";

#[test]
fn a_killed_gateways_attached_image_is_cleared_by_the_next_run() {
    if let Some(base) = std::env::var_os(CHILD_BASE) {
        // The child: a gateway run whose every tool step holds its lock as
        // stdin, killed with its preview home attached.
        let base = std::path::PathBuf::from(base);
        let root = Root::open(&base).expect("the root");
        let own = GatewayFolder::make(&root).expect("a gateway folder");
        let mut tool = Hdiutil::system();
        tool.hold = Some(own.lock());
        let dir = PreviewDir::make(&root, own.path(), "p").expect("a preview folder");
        let image = Image::make(&tool, dir).expect("the image attaches");
        std::fs::File::create(base.join("ready")).expect("ready");
        std::mem::forget(image);
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let _serial = serial();
    let temp = tempfile::tempdir().expect("a temporary base");
    let row = format!(
        "{}::a_killed_gateways_attached_image_is_cleared_by_the_next_run",
        module_path!().split_once("::").map_or("", |(_, rest)| rest)
    );
    let mut child = crate::test_home::test_binary()
        .args([row.as_str(), "--exact", "--test-threads", "1"])
        .env(CHILD_BASE, temp.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the child gateway");
    let ready = temp.path().join("ready");
    let end = std::time::Instant::now() + Duration::from_secs(90);
    while !ready.exists() && std::time::Instant::now() < end {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        ready.exists(),
        "the child attached its image before it was killed"
    );
    let root = Root::open(temp.path()).expect("the root");
    let lock = std::fs::read_dir(root.path())
        .expect("the root")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "lock"))
        .expect("the dead gateway's lock file");
    let folder = lock.with_extension("");
    let image = folder.join("p/home.sparseimage");
    let tool = Hdiutil::system();
    // A complete listing must show our image once, at our mount point: an
    // unreadable one proves nothing.
    let attached = bound(&tool, &image)
        .only_at(&folder.join("p/home"))
        .is_some();
    // The next run: its own folder, then the clearing step.
    let own = GatewayFolder::make(&root).expect("our own folder");
    let report = clear_leftovers(&tool, &root, &own, Duration::from_secs(20));
    let cleared = !image.exists() && !folder.exists() && !lock.exists();
    if !cleared {
        // A helper still holding the lock, or a refused detach.
        let _ = cleanup_detach(&folder.join("p/home"), temp.path());
        keep(temp);
    }
    assert!(
        attached,
        "the listing showed our image at our mount point after the kill"
    );
    assert_eq!(
        report.cleared, 1,
        "the lock was free (no disk-image helper kept it through stdin) and the image was cleared: {report:?}"
    );
    assert!(cleared, "image, folder and lock file are gone");
}
