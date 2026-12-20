// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The preview home's disk image. Anywhere, through a fake tool run by
//! `/bin/sh`: a missing tool, a failed create, a failed attach, an attach
//! that reports success with nothing mounted, and a hung step each refuse
//! with the step named and leave no preview directory. On macOS, with the
//! real `hdiutil`: writing past 1 GiB inside the home fails, a plain detach
//! ends it and removes its directory, and a detach that fails keeps the
//! directory.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::super::home::{PreviewDir, Root};
use super::{Hdiutil, Image};
use crate::preview_sandbox::Refusal;

/// A root under a fresh temporary base and a fresh preview directory in it,
/// with that directory's path for checks after it is consumed.
fn preview_dir() -> (tempfile::TempDir, PreviewDir, PathBuf) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let root = Root::open(temp.path()).expect("the root");
    let gateway = root.path().join("g");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&gateway)
        .expect("a gateway directory");
    let dir = PreviewDir::make(&root, &gateway, "p").expect("a preview directory");
    let path = dir.path().to_path_buf();
    (temp, dir, path)
}

/// A fake tool: `/bin/sh` running `script` with the step's arguments.
fn fake(base: &Path, script: &str) -> Hdiutil {
    let file = base.join("fake-hdiutil.sh");
    std::fs::write(&file, script).expect("write the fake tool");
    Hdiutil {
        program: PathBuf::from("/bin/sh"),
        lead: vec![file.into_os_string()],
        create: Duration::from_secs(5),
        attach: Duration::from_secs(5),
        detach: Duration::from_secs(1),
        forced: Duration::from_secs(1),
    }
}

/// Makes the image file (the last argument) and exits 0 at every step but
/// `failing`; mounts nothing.
fn script(failing: &str) -> String {
    format!(
        "for a; do last=$a; done\n\
         [ \"$1\" = {failing} ] && exit 1\n\
         [ \"$1\" = create ] && : > \"$last\"\n\
         exit 0\n"
    )
}

fn step(made: Result<Image, Refusal>) -> String {
    match made {
        Err(Refusal::Step(text)) => text,
        Err(other) => panic!("expected a step refusal, got {other:?}"),
        Ok(_) => panic!("expected a refusal, the image was made"),
    }
}

#[test]
fn the_system_tool_is_hdiutil_by_absolute_path_with_fixed_deadlines() {
    let tool = Hdiutil::system();
    assert_eq!(tool.program, Path::new("/usr/bin/hdiutil"));
    assert!(
        tool.lead.is_empty(),
        "no leading arguments for the real tool"
    );
    assert_eq!(
        [tool.create, tool.attach, tool.detach, tool.forced],
        [30, 30, 10, 5].map(Duration::from_secs)
    );
}

#[test]
fn a_missing_tool_refuses_by_name_and_cleans_up() {
    let (temp, dir, path) = preview_dir();
    let mut tool = fake(temp.path(), &script("none"));
    tool.program = temp.path().join("no-such-tool");
    let made = Image::make(&tool, dir);
    assert!(
        matches!(made, Err(Refusal::MissingTool("hdiutil"))),
        "{made:?}"
    );
    assert!(!path.exists(), "the preview directory is removed");
}

#[test]
fn a_failed_step_refuses_naming_it_and_cleans_up() {
    let cases = [
        ("create", "creating the preview home image"),
        ("attach", "attaching the preview home image"),
        // Every step exits 0, yet nothing is mounted: the home is refused.
        ("none", "not mounted"),
    ];
    for (failing, named) in cases {
        let (temp, dir, path) = preview_dir();
        let text = step(Image::make(&fake(temp.path(), &script(failing)), dir));
        assert!(text.contains(named), "{failing}: {text}");
        assert!(!path.exists(), "{failing}: nothing is left behind");
    }
}

#[test]
fn a_hung_step_is_ended_at_its_deadline() {
    let (temp, dir, path) = preview_dir();
    let mut tool = fake(temp.path(), "exec sleep 30\n");
    tool.create = Duration::from_secs(1);
    let started = Instant::now();
    let text = step(Image::make(&tool, dir));
    let took = started.elapsed();
    assert!(text.contains("creating the preview home image"), "{text}");
    // The fake sleeps 30 s: ending well before that shows the deadline cut it.
    assert!(
        took < Duration::from_secs(20),
        "the hung create was not waited out: {took:?}"
    );
    assert!(!path.exists());
}

/// Write files of at most 256 MiB each into `home`, every write limited to
/// what the file and a 1 GiB-plus-margin total still allow, until a write
/// fails or the total is reached; the bytes written.
#[cfg(target_os = "macos")]
fn fill(home: &Path) -> u64 {
    use std::io::Write as _;
    const PER_FILE: u64 = 256 << 20;
    const TOTAL: u64 = (1 << 30) + (64 << 20);
    let chunk = vec![0xA5u8; 8 << 20];
    let mut total = 0u64;
    let mut n = 0u32;
    while total < TOTAL {
        let Ok(mut file) = std::fs::File::create(home.join(format!("fill-{n}"))) else {
            return total;
        };
        n += 1;
        let mut in_file = 0u64;
        while in_file < PER_FILE && total < TOTAL {
            let room = (PER_FILE - in_file).min(TOTAL - total);
            let len = usize::try_from(room).map_or(chunk.len(), |r| r.min(chunk.len()));
            match file.write(&chunk[..len]) {
                Ok(0) | Err(_) => return total,
                Ok(written) => {
                    let written = written as u64;
                    in_file += written;
                    total += written;
                }
            }
        }
        if file.sync_all().is_err() {
            return total;
        }
    }
    total
}

#[cfg(target_os = "macos")]
#[test]
fn the_real_image_bounds_the_home_at_one_gib_and_detaches_plainly() {
    use super::Detached;
    const MIB: u64 = 1 << 20;
    let (_temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let image = Image::make(&tool, dir).expect("hdiutil makes the home");
    let home = image.home().path().to_path_buf();
    let written = fill(&home);
    // Detached before any assertion, so a failing one leaves nothing mounted.
    let detached = image.detach(&tool);
    assert_eq!(detached, Detached::Plain, "the plain detach ends it");
    assert!(
        !home.exists() && !path.exists(),
        "home and directory are gone"
    );
    assert!(
        written >= 900 * MIB,
        "the first 900 MiB fit (positive control): wrote {} MiB",
        written / MIB
    );
    assert!(
        written < 1024 * MIB,
        "writing stopped below 1 GiB: wrote {} MiB",
        written / MIB
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_detach_that_fails_keeps_the_directory() {
    use super::Detached;
    let (temp, dir, path) = preview_dir();
    let tool = Hdiutil::system();
    let image = Image::make(&tool, dir).expect("hdiutil makes the home");
    let home = image.home().path().to_path_buf();
    let broken = fake(temp.path(), "exit 1\n");
    assert_eq!(image.detach(&broken), Detached::Failed);
    assert!(path.exists(), "the directory stays for the sweep");
    // Clean up through the real tool.
    assert_ne!(super::detach_mount(&tool, &home), Detached::Failed);
}
