// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! T10: the fetch rows' fake resolver and dialer exist only in tests. No
//! shipped build may carry a seam that redirects a sandbox's connections, so
//! every file a production build compiles must be free of them, and the one
//! production call into the proxy-taking launcher passes `System` for both.

use std::path::{Path, PathBuf};

use crate::test_source_text::production_text;

/// The fakes' names: the scan's list, each with its positive control below.
const FAKES: [&str; 2] = ["TestDialer", "TestResolve"];

/// Every `.rs` file under `dir` whose module declaration survives the
/// production text that declares it: the files a production build compiles.
/// A leaf file can declare a sibling through `#[path]` (its plain `mod x;`
/// means `leaf/x.rs`, not a sibling), so the quoted file names in every leaf
/// found join the declaring text until nothing new turns up.
fn production_files(dir: &Path, parent_text: &str, out: &mut Vec<PathBuf>) {
    let mut text = parent_text.to_owned();
    let mut seen: Vec<PathBuf> = Vec::new();
    loop {
        let found = seen.len();
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if seen.contains(&path) {
                continue;
            }
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_owned();
            if path.is_dir() {
                // A directory module's own text: `dir/mod.rs`, or `dir.rs` beside it.
                let own = if path.join("mod.rs").exists() {
                    path.join("mod.rs")
                } else {
                    path.with_extension("rs")
                };
                if declared(&text, &name, &path)
                    && let Ok(own_text) = std::fs::read_to_string(&own)
                {
                    seen.push(path.clone());
                    out.push(own);
                    production_files(&path, &production_text(&own_text), out);
                }
            } else if path.extension().is_some_and(|e| e == "rs")
                && name != "mod"
                && declared(&text, &name, &path)
            {
                let leaf = production_text(&std::fs::read_to_string(&path).expect("source"));
                // Only the quoted names: `declared` matches a `#[path]` by them.
                for quoted in leaf.split('"').skip(1).step_by(2) {
                    text.push_str(" \"");
                    text.push_str(quoted);
                    text.push('"');
                }
                seen.push(path.clone());
                out.push(path);
            }
        }
        if seen.len() == found {
            break;
        }
    }
}

/// Every production file under `src/preview_sandbox`, module files included.
fn production_sources() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/preview_sandbox");
    let top = production_text(&std::fs::read_to_string(root.join("mod.rs")).expect("mod.rs"));
    let mut files = vec![root.join("mod.rs")];
    production_files(&root, &top, &mut files);
    // A directory module written as `dir.rs` is reached as a directory and
    // as a leaf: listed once.
    files.sort();
    files.dedup();
    // Positive control: the scan reaches nested production files.
    for known in ["linux/mod.rs", "linux/relay.rs", "linux/fetch_step.rs"] {
        assert!(
            files.iter().any(|f| f.ends_with(known)),
            "the scan reached {known}"
        );
    }
    files
}

/// `mod name` (or a `#[path]` naming the file) in the parent's production text.
fn declared(parent_text: &str, name: &str, path: &Path) -> bool {
    let file = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or_default();
    parent_text.contains(&format!("mod {name};"))
        || parent_text.contains(&format!("mod {name} {{"))
        || parent_text.contains(&format!("\"{file}\""))
}

/// Kills "a fake dialer or resolver reaches a shipped build" (the fetch rows'
/// module declared without `cfg(test)`, or a fake defined in a production
/// file), with a positive control: the fakes exist, in a test-only module.
#[test]
fn t10_the_fetch_fakes_are_test_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/preview_sandbox");
    let files = production_sources();
    assert!(
        files.iter().any(|f| f.ends_with("linux/mod.rs")),
        "the scan reached the Linux module"
    );
    for file in &files {
        let text = production_text(&std::fs::read_to_string(file).expect("source"));
        for fake in FAKES {
            assert!(
                !text.contains(fake),
                "{fake} in a production file: {}",
                file.display()
            );
        }
    }
    let shared = root.join("fetch_registry_tests.rs");
    let shared = std::fs::read_to_string(shared).expect("the fake registry");
    for fake in FAKES {
        assert!(
            shared.contains(&format!("struct {fake}")),
            "positive control: {fake} is defined"
        );
    }
    for test_only in [
        "fetch_registry_tests.rs",
        "fetch_rows.rs",
        "fetch_tests/mod.rs",
        "fetch_tests/npm_rows.rs",
    ] {
        assert!(
            !files.iter().any(|f| f.ends_with(test_only)),
            "{test_only} compiles only in tests"
        );
    }
}

/// Kills "the macOS fetch ships with a seam in place of the real part": the
/// one production set of its parts takes the resolver, the dialer and the
/// proxy's own address reader from `System`. `Order::new` alone hands it to a
/// fetch, as only this file can call `Order::with`; the launch names no part.
#[test]
fn t10_the_macos_fetch_starts_with_the_systems_own_parts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/preview_sandbox/macos");
    let text =
        |file: &str| production_text(&std::fs::read_to_string(root.join(file)).expect("source"));
    let (fetch, launch) = (text("fetch.rs"), text("launch.rs"));
    assert_eq!(fetch.matches("Arc::new(System)").count(), 3, "{fetch}");
    assert_eq!(fetch.matches("Seams {").count(), 2, "the type and its impl");
    let new = "Self::with(deadline, ca_bundle, Seams::system())";
    assert_eq!(fetch.matches(new).count(), 1, "production's order");
    assert_eq!(fetch.matches("Self::with(").count(), 1, "and no other");
    assert_eq!(fetch.matches("Order::with(").count(), 0, "by either name");
    assert_eq!(fetch.matches("    fn with(").count(), 1, "private");
    assert_eq!(launch.matches("Seams").count(), 0);
    assert!(launch.contains("order: Order"), "it takes one ready made");
}

/// The fetch phase is built in one production place, `start_phased`, from
/// the resolver and dialer it is given, and the only production call of
/// `start_phased`, in the Linux module, passes `System` as both. A
/// `Phase::Fetch { .. } =>` is a match pattern, not a construction (positive
/// control: the launcher's match has one).
#[test]
fn t10_production_passes_system_to_the_proxy() {
    let mut built: Vec<(PathBuf, String)> = Vec::new();
    let mut calls: Vec<(PathBuf, String)> = Vec::new();
    let mut patterns = 0;
    for file in production_sources() {
        let text = production_text(&std::fs::read_to_string(&file).expect("source"));
        for (at, _) in text.match_indices("Phase::Fetch {") {
            let fields = &text[at..at + text[at..].find('}').expect("the fields close")];
            let after = &text[at + fields.len() + 1..];
            if after.trim_start().starts_with("=>") {
                patterns += 1;
            } else {
                built.push((file.clone(), fields.to_owned()));
            }
        }
        for (at, _) in text.match_indices("start_phased(") {
            if !text[..at].ends_with("fn ") {
                let call = &text[at..];
                let args = &call[..call.find(".await").expect("the call is awaited")];
                calls.push((file.clone(), args.to_owned()));
            }
        }
    }
    assert!(
        patterns >= 1,
        "positive control: the launcher matches the phase"
    );
    assert_eq!(built.len(), 1, "one production construction: {built:?}");
    let (file, fields) = &built[0];
    assert!(file.ends_with("linux/mod.rs"), "{}", file.display());
    let fields: String = fields.split_whitespace().collect();
    assert_eq!(
        fields, "Phase::Fetch{resolve,connect",
        "the phase takes what it is given"
    );
    assert_eq!(calls.len(), 1, "one production call: {calls:?}");
    let (file, args) = &calls[0];
    assert!(file.ends_with("linux/mod.rs"), "{}", file.display());
    assert_eq!(args.matches("Arc::new(System)").count(), 2, "{args}");
    assert_eq!(args.matches("Arc::new(").count(), 2, "{args}");
}
