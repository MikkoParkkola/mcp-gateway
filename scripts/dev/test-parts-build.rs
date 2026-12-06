// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which parts of the lib test code this build compiles.
//!
//! The lib test binary is too large for one compile on a 16 GB runner, so its test modules are split into `N`
//! parts by a `#[cfg(tpK)]` line (`scripts/dev/test_parts.py` keeps them, `scripts/dev/test-parts.tsv` says which
//! part a directory is in). `MCP_GATEWAY_TEST_PART=K` builds part K only and sets `tp_partial`, under which the
//! crate root allows the dead code a partial build leaves. `0` builds no part: the code every part shares, which is
//! how that floor is measured. Unset, every part compiles, so local `cargo test`, `cargo build` and the release build
//! are unchanged. The script also lists the web UI's asset files for the shell ([`ui_assets`]) and, through its
//! own module ([`official_build`]), marks an official release build for the daily heartbeat; nothing else
//! happens here.

use std::fmt::Write as _;
use std::path::Path;

#[path = "official-build.rs"]
mod official_build;

/// The extensions the web UI serves; any other file in its folder (index.html, licence texts) is not an asset.
const SERVED: &[&str] = &["css", "js", "json", "woff2", "svg", "png"];

fn main() {
    const N: u32 = 5;
    println!("cargo::rerun-if-env-changed=MCP_GATEWAY_TEST_PART");
    for k in 1..=N {
        println!("cargo::rustc-check-cfg=cfg(tp{k})");
    }
    println!("cargo::rustc-check-cfg=cfg(tp_partial)");
    match std::env::var("MCP_GATEWAY_TEST_PART") {
        Ok(value) => {
            let k: u32 =
                value.parse().ok().filter(|k| *k <= N).unwrap_or_else(|| {
                    panic!("MCP_GATEWAY_TEST_PART must be 0..={N}, got {value:?}")
                });
            if k > 0 {
                println!("cargo::rustc-cfg=tp{k}");
            }
            println!("cargo::rustc-cfg=tp_partial");
        }
        Err(std::env::VarError::NotPresent) => {
            for k in 1..=N {
                println!("cargo::rustc-cfg=tp{k}");
            }
        }
        Err(err) => panic!("MCP_GATEWAY_TEST_PART must be 0..={N}: {err}"),
    }
    ui_assets();
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    official_build::emit(Path::new(&manifest));
}

/// Writes `OUT_DIR/ui_assets.bin` and `OUT_DIR/ui_assets.idx`: every served file under `src/gateway/ui/shell`,
/// its bytes in the blob and one `path under shell/<TAB>byte length` line in the index, sorted by that path. The
/// path is joined from its components with '/', never from a platform
/// path, so the index is byte-identical on every host. A
/// missing folder (the Dockerfile's dependency-cache build has no src) writes an empty list; the real build then
/// fails closed, since the document names assets the empty set lacks. The folder line matters beyond the folder:
/// any rerun line turns off cargo's whole-package default, so without it an added asset would leave a stale list.
fn ui_assets() {
    println!("cargo::rerun-if-changed=src/gateway/ui/shell");
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let mut found = Vec::new();
    walk(
        &Path::new(&manifest).join("src/gateway/ui/shell"),
        &mut Vec::new(),
        &mut found,
    );
    found.sort();
    // Data, not code: the crate's source pins refuse `include!` in production code (the walk cannot see what it
    // splices in), so the list goes out as a byte blob and a text index the shell splits at startup.
    let mut blob = Vec::new();
    let mut index = String::new();
    for parts in &found {
        let rel = parts.join("/");
        // The index is one `path<TAB>length` line per asset, so a path holding a tab or a line break could not be
        // read back: refuse it here, at build, rather than serve a set the shell cannot split.
        assert!(
            !rel.contains(['\t', '\n', '\r']),
            "asset path {rel:?} holds a tab or a line break, which the asset index cannot carry"
        );
        let bytes = std::fs::read(Path::new(&manifest).join("src/gateway/ui/shell").join(&rel))
            .expect("read a served asset");
        writeln!(index, "{rel}\t{}", bytes.len()).expect("write to a String");
        blob.extend_from_slice(&bytes);
    }
    let out = std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR");
    std::fs::write(Path::new(&out).join("ui_assets.bin"), blob)
        .expect("write OUT_DIR/ui_assets.bin");
    std::fs::write(Path::new(&out).join("ui_assets.idx"), index)
        .expect("write OUT_DIR/ui_assets.idx");
}

/// Collects the served files under `dir` as path components below the asset folder; a missing folder adds none.
fn walk(dir: &Path, prefix: &mut Vec<String>, found: &mut Vec<Vec<String>>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read an asset folder entry");
        let name = entry.file_name().into_string().unwrap_or_else(|raw| {
            panic!("asset file name is not UTF-8: {}", raw.to_string_lossy())
        });
        prefix.push(name);
        if entry.file_type().expect("an asset entry's type").is_dir() {
            walk(&entry.path(), prefix, found);
        } else if prefix
            .last()
            .and_then(|n| n.rsplit_once('.'))
            .is_some_and(|(_, ext)| SERVED.contains(&ext))
        {
            found.push(prefix.clone());
        }
        prefix.pop();
    }
}
