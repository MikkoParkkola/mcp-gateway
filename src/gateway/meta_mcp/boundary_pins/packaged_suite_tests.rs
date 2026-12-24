// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two guards for the post-merge packaged suite (`packaged-suite.yml`), which runs the tests from the unpacked
//! published crate and so sees what a pull request's checkout run cannot.
//!
//! 1. The workspace's other crates (`crates/`) are not in the published crate (cargo packages each member on its
//!    own), so a test that walks them must go through `test_wait::nested_crates_dir`, which skips there. A plain
//!    `root.join` of that folder panics in the packaged run, or, with a lenient walk, passes over nothing in a checkout.
//! 2. A tool an integration test needs through `common/required.rs` fails its rows in required mode when the
//!    packaged run's runner lacks it, so each one is installed by the packaged job before its test step, or is
//!    carried by that job's runner image. In the packaged crate the workflow is not shipped: `repo_file` skips the
//!    tool half there (through `skip_unshipped`) and panics in a checkout where the file is missing.
//!    Limit: a file already in the census that starts needing a new tool is caught only at its entry's review.

use super::packaged::{PinnedFile, crate_root, repo_file};
use crate::test_source_files::rust_files;
use crate::test_wait::slash_path;

/// The one file that may name the nested crates' folder: it holds the shared reader.
const READER: &str = "src/test_wait.rs";

/// Whether `text` names the nested crates' folder: the folder's name as a whole string, or a `join` of a quoted path
/// under it, each also with a leading `./`. A fixture path in another string (a scanner's sample file name) is not a read and is not matched. Spelled
/// in pieces, so this file does not name it.
fn names_nested_crates(text: &str) -> bool {
    ["\"", "\"./"].iter().any(|open| {
        let name = format!("{open}cra{}", "tes");
        text.contains(&format!("{name}\"")) || text.contains(&format!("join({name}/"))
    })
}

/// Mutant: put a `root.join` of the folder back in any test (`src/log_escape_tests.rs` had one); this row names that
/// file. Limits: a join split over lines, or a folder name reached through an alias or a `const`, is not seen.
#[test]
fn only_the_shared_reader_names_the_nested_crates_folder() {
    let root = crate_root();
    let mut files = Vec::new();
    for tree in ["src", "tests", "examples"] {
        rust_files(&root.join(tree), &mut files);
    }
    assert!(files.len() > 100, "the walk saw {} files", files.len());
    let mut naming = Vec::new();
    for file in &files {
        let rel = slash_path(root, file);
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{rel}: {e}"));
        if rel != READER && names_nested_crates(&text) {
            naming.push(rel);
        }
    }
    naming.sort();
    assert!(
        naming.is_empty(),
        "these name the nested crates' folder; reach it through test_wait::nested_crates_dir, which skips in the \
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
    let dotted = concat!("join(\"./cra", "tes\")");
    let dotted_below = concat!("join(\"./cra", "tes/inner\")");
    assert!(
        names_nested_crates(dotted) && names_nested_crates(dotted_below),
        "./ spelling"
    );
    assert!(!names_nested_crates(longer) && !names_nested_crates(fixture));
}

/// Each integration test file using `common/required.rs` whose required skips name programs, and those programs.
const NEEDS_TOOLS: [(&str, &[&str]); 1] =
    [("tests/completion_shells.rs", &["fish", "pwsh", "bash"])];

/// Each other test target using it, and what its required skips are about instead of a program.
const NEEDS_NO_TOOL: [(&str, &str); 5] = [
    (
        "tests/integration_tests.rs",
        "a running gateway and its admin key",
    ),
    (
        "tests/preview_sandbox_macos.rs",
        "a non-loopback address and a second group for this user (macOS only)",
    ),
    (
        "tests/private_home_rule.rs",
        "Windows 8.3 short names (its refusals module)",
    ),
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

/// The step the packaged tests run in; `scripts/ci/check_swap_jobs.py` finds the job by the same name.
const TEST_STEP: &str = "- name: Run the tests from the packaged crate";

/// Whether `workflow` installs `tool` with apt before its test step: in an unconditional step (no `if:`) above
/// [`TEST_STEP`], one of its [`shell_lines`] holds `apt-get install` and the tool as one word. The file holds the
/// one packaged job, so a step above the test step is in that job.
fn installs_before_tests(workflow: &str, tool: &str) -> bool {
    let Some(at) = workflow.find(TEST_STEP) else {
        return false;
    };
    let step_indent = workflow[..at].len() - workflow[..at].trim_end_matches(' ').len();
    let mut steps: Vec<Vec<&str>> = Vec::new();
    for line in workflow[..at].lines() {
        let indent = line.len() - line.trim_start().len();
        if indent == step_indent && line.trim_start().starts_with("- ") {
            steps.push(Vec::new());
        }
        if let Some(step) = steps.last_mut() {
            step.push(line.trim());
        }
    }
    steps.iter().any(|step| {
        let conditional = step
            .iter()
            .any(|line| line.trim_start_matches("- ").starts_with("if:"));
        !conditional
            && shell_lines(step).iter().any(|line| {
                line.contains("apt-get install") && line.split_whitespace().any(|word| word == tool)
            })
    })
}

/// A step's lines as the shell reads them, roughly: from a word starting with `#` on is a comment and dropped, and
/// a line ending in `\` is joined to the next. Quotes are not looked into, so a quoted `#` also starts a comment.
fn shell_lines(step: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut held = String::new();
    for line in step {
        let words: Vec<&str> = line
            .split_whitespace()
            .take_while(|word| !word.starts_with('#'))
            .collect();
        let code = words.join(" ");
        match code.strip_suffix('\\') {
            Some(prefix) => {
                held.push_str(prefix);
                held.push(' ');
            }
            None => out.push(std::mem::take(&mut held) + &code),
        }
    }
    out.push(held);
    out
}

/// The installer's own cases: an unconditional step installs; a commented line, a conditional step and a step below
/// the test step do not.
#[test]
fn the_install_check_reads_unconditional_steps_above_the_test_step() {
    let job = |steps: &str| format!("    steps:\n{steps}      {TEST_STEP}\n        run: go\n");
    let plain =
        job("      - name: Install\n        run: |\n          sudo apt-get install -y fish\n");
    let commented =
        job("      - name: Install\n        run: |\n          # sudo apt-get install -y fish\n");
    let gated = job(
        "      - name: Install\n        if: matrix.x\n        run: sudo apt-get install -y fish\n",
    );
    let below = format!(
        "{}      - name: Late\n        run: sudo apt-get install -y fish\n",
        job("")
    );
    assert!(installs_before_tests(&plain, "fish"));
    let continued = job(
        "      - name: Install\n        run: |\n          sudo apt-get install -y \\\n            fish\n",
    );
    assert!(installs_before_tests(&continued, "fish"), "continued line");
    let trailing = job("      - name: Install\n        run: sudo apt-get install -y curl # fish\n");
    assert!(
        !installs_before_tests(&trailing, "fish"),
        "trailing comment"
    );
    for (case, text) in [("commented", commented), ("gated", gated), ("below", below)] {
        assert!(!installs_before_tests(&text, "fish"), "{case}");
    }
}

/// The census key of a test source: its test target (`tests/<name>.rs`), so a module reached through a parent
/// (`tests/<name>/<module>.rs`) is classified by the target that compiles it. `tests/common/` is shared by every
/// target and is not one.
fn test_target(rel: &str) -> Option<String> {
    let inner = rel.strip_prefix("tests/")?;
    match inner.split_once('/') {
        None => Some(rel.to_owned()),
        Some(("common", _)) => None,
        Some((target, _)) => Some(format!("tests/{target}.rs")),
    }
}

/// The packaged job's `runs-on` value.
fn runs_on(workflow: &str) -> Option<&str> {
    workflow
        .lines()
        .find_map(|line| line.trim().strip_prefix("runs-on:"))
        .map(str::trim)
}

/// Whether a test source uses required mode: directly, or by including a `tests/common` helper in `helpers` (file
/// stems) that does, through `#[path = "common/<stem>.rs"]` or `common::<stem>::`.
fn reaches_required(text: &str, helpers: &[String]) -> bool {
    text.contains("common/required.rs")
        || text.contains("required::skip_or_fail")
        || helpers.iter().any(|stem| {
            text.contains(&format!("common/{stem}.rs"))
                || text.contains(&format!("common::{stem}::"))
        })
}

/// A target that includes a helper using required mode is a user too; one including another helper is not.
#[test]
fn a_target_reaches_required_mode_through_a_shared_helper() {
    let helpers = ["shells".to_owned()];
    assert!(reaches_required(
        "#[path = \"common/shells.rs\"]\nmod shells;",
        &helpers
    ));
    assert!(reaches_required("use common::shells::run;", &helpers));
    assert!(!reaches_required(
        "#[path = \"common/pty.rs\"]\nmod pty;",
        &helpers
    ));
}

/// Mutant: drop the "Install fish" step from packaged-suite.yml (or move it below the test step); this row names
/// fish. Second mutant: remove a census entry; the census half names the unclassified file.
#[test]
fn every_tool_a_required_skip_names_reaches_the_packaged_run() {
    let root = crate_root();
    let mut files = Vec::new();
    rust_files(&root.join("tests"), &mut files);
    // Shared helpers under tests/common that use required mode themselves, by file stem.
    let helpers: Vec<String> = files
        .iter()
        .filter_map(|file| {
            let rel = slash_path(root, file);
            let stem = rel.strip_prefix("tests/common/")?.strip_suffix(".rs")?;
            let text = std::fs::read_to_string(file).ok()?;
            (stem != "required" && reaches_required(&text, &[])).then(|| stem.to_owned())
        })
        .collect();
    let mut users: Vec<String> = files
        .iter()
        .filter(|file| {
            let text =
                std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            reaches_required(&text, &helpers)
        })
        .filter_map(|file| test_target(&slash_path(root, file)))
        .collect();
    users.sort();
    users.dedup();
    let mut census: Vec<String> = NEEDS_TOOLS
        .iter()
        .map(|(file, _)| (*file).to_owned())
        .chain(NEEDS_NO_TOOL.iter().map(|(file, _)| (*file).to_owned()))
        .collect();
    census.sort();
    let listed = census.len();
    census.dedup();
    assert_eq!(
        listed,
        census.len(),
        "a test target is in both lists, or twice in one"
    );
    // Both ways: a target that uses required mode is listed, and a listed target still uses it.
    assert_eq!(
        users, census,
        "every test target using common/required.rs is classified in NEEDS_TOOLS or NEEDS_NO_TOOL, and only those"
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
