// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two guards for the post-merge packaged suite (`packaged-suite.yml`), which runs the tests from the unpacked
//! published crate and so sees what a pull request's checkout run cannot.
//!
//! 1. The workspace's other crates (`crates/`) are not in the published crate (cargo packages each member on its
//!    own), so a test that walks them must go through `test_wait::nested_crate_sources`, which skips there. A plain
//!    `root.join` of that folder panics in the packaged run, or, with a lenient walk, passes over nothing in a checkout.
//! 2. A tool an integration test needs through `common/required.rs` fails its rows in required mode when the
//!    packaged run's runner lacks it, so each one is installed by the packaged job before its test step, or is
//!    carried by that job's runner image. In the packaged crate the workflow is not shipped: `repo_file` skips the
//!    tool half there (through `skip_unshipped`) and panics in a checkout where the file is missing.
//!    Limit: a file already in the census that starts needing a new tool is caught only at its entry's review.

use std::path::Path;

use super::packaged::{PinnedFile, crate_root, repo_file};
use crate::test_source_files::rust_files;

/// The one file that may name the nested crates' folder: it holds the shared reader.
const READER: &str = "src/test_wait.rs";

/// Whether `text` names the nested crates' folder: the folder's name as a whole string, or a `join` of a quoted path
/// under it. A fixture path in another string (a scanner's sample file name) is not a read and is not matched. Spelled
/// in pieces, so this file does not name it.
fn names_nested_crates(text: &str) -> bool {
    text.contains(concat!("\"cra", "tes\"")) || text.contains(concat!("join(\"cra", "tes/"))
}

/// Mutant: put a `root.join` of the folder back in any test (src/log_escape_tests.rs had one); this row names that
/// file.
#[test]
fn only_the_shared_reader_names_the_nested_crates_folder() {
    let root = crate_root();
    let mut files = Vec::new();
    for tree in ["src", "tests"] {
        rust_files(&root.join(tree), &mut files);
    }
    assert!(files.len() > 100, "the walk saw {} files", files.len());
    let mut naming = Vec::new();
    for file in &files {
        let rel = slash_rel(root, file);
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{rel}: {e}"));
        if rel != READER && names_nested_crates(&text) {
            naming.push(rel);
        }
    }
    naming.sort();
    assert!(
        naming.is_empty(),
        "these name the nested crates' folder; walk it through test_wait::nested_crate_sources, which skips in the \
         packaged crate: {naming:?}"
    );
}

/// The needle's own cases: the name as a string and a joined path under it are caught; a longer word and a fixture
/// path in a plain string are not.
#[test]
fn the_nested_crates_needle_reads_a_name_or_a_joined_path() {
    let quoted = concat!("join(\"cra", "tes\")");
    let below = concat!("join(\"cra", "tes/inner\")");
    let longer = concat!("\"cra", "tes_io\"");
    let fixture = concat!("\"cra", "tes/nested/src/x.rs\"");
    assert!(names_nested_crates(quoted) && names_nested_crates(below));
    assert!(!names_nested_crates(longer) && !names_nested_crates(fixture));
}

fn slash_rel(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Each integration test file using `common/required.rs` whose required skips name programs, and those programs.
const NEEDS_TOOLS: [(&str, &[&str]); 1] =
    [("tests/completion_shells.rs", &["fish", "pwsh", "bash"])];

/// Each other user, and what its required skips are about instead of a program.
const NEEDS_NO_TOOL: [(&str, &str); 5] = [
    (
        "tests/integration_tests.rs",
        "a running gateway and its admin key",
    ),
    (
        "tests/private_home_rule.rs",
        "includes it for private_home_rule/refusals.rs",
    ),
    ("tests/private_home_rule/refusals.rs", "Windows short names"),
    ("tests/setup_export_url.rs", "an IPv6 loopback"),
    ("tests/tls_refuse_existing.rs", "a non-root user"),
];

/// Programs the packaged job's runner image has without an install step: (program, `runs-on` image, reason). A
/// changed image fails the row, so the entry is reviewed again.
const RUNNER_IMAGE: [(&str, &str, &str); 2] = [
    (
        "pwsh",
        "ubuntu-24.04",
        "GitHub's ubuntu-24.04 runner image ships PowerShell",
    ),
    ("bash", "ubuntu-24.04", "the runner's own shell"),
];

/// The step the packaged tests run in; check_swap_jobs.py finds the job by the same name.
const TEST_STEP: &str = "- name: Run the tests from the packaged crate";

/// Whether `workflow` installs `tool` with apt before its test step: a line holding `apt-get install` and the tool
/// as one word, above [`TEST_STEP`]. The file holds the one packaged job.
fn installs_before_tests(workflow: &str, tool: &str) -> bool {
    let before = workflow.split(TEST_STEP).next().unwrap_or_default();
    workflow.contains(TEST_STEP)
        && before.lines().any(|line| {
            line.contains("apt-get install") && line.split_whitespace().any(|word| word == tool)
        })
}

/// The packaged job's `runs-on` value.
fn runs_on(workflow: &str) -> Option<&str> {
    workflow
        .lines()
        .find_map(|line| line.trim().strip_prefix("runs-on:"))
        .map(str::trim)
}

/// Mutant: drop the "Install fish" step from packaged-suite.yml (or move it below the test step); this row names
/// fish. Second mutant: remove a census entry; the census half names the unclassified file.
#[test]
fn every_tool_a_required_skip_names_reaches_the_packaged_run() {
    let root = crate_root();
    let mut files = Vec::new();
    rust_files(&root.join("tests"), &mut files);
    let mut users: Vec<String> = files
        .iter()
        .filter(|file| {
            let text =
                std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            text.contains("common/required.rs") || text.contains("required::skip_or_fail")
        })
        .map(|file| slash_rel(root, file))
        .filter(|rel| rel != "tests/common/required.rs")
        .collect();
    users.sort();
    let mut census: Vec<String> = NEEDS_TOOLS
        .iter()
        .map(|(file, _)| (*file).to_owned())
        .chain(NEEDS_NO_TOOL.iter().map(|(file, _)| (*file).to_owned()))
        .collect();
    census.sort();
    assert_eq!(
        users, census,
        "every file using common/required.rs is classified in NEEDS_TOOLS or NEEDS_NO_TOOL"
    );
    let Some(workflow) = repo_file(PinnedFile::PackagedSuiteWorkflow) else {
        return;
    };
    let image = runs_on(&workflow).expect("the packaged job names its runner");
    let mut missing = Vec::new();
    for (file, tools) in NEEDS_TOOLS {
        for tool in tools {
            let carried = RUNNER_IMAGE
                .iter()
                .any(|(t, on, _)| t == tool && *on == image);
            if !installs_before_tests(&workflow, tool) && !carried {
                missing.push(format!("{tool} (needed by {file}; runner {image})"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "the packaged job neither installs these before its test step nor does its runner image carry them: \
         {missing:?}"
    );
}
