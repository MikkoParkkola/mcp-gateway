// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Heartbeat official-build wiring scans (test plan W1-W6): the marker is set
//! where release builds are made and read where the version is reported. It
//! picks the version a build reports, never whether it sends. Split from
//! `heartbeat_scans` (D10-D12, DOC1) to keep both under the file-size ceiling.
//!
//! How each row reads repository files, by whether the published crate ships
//! them: W1, W2 and W4 read release.yml, ci.yml and the Dockerfile, which the
//! crate leaves out, through [`PinnedFile`] and `repo_file`, so they skip in a
//! packaged crate. W3 lists the whole workflows directory, which no single
//! pinned file covers, so it reads it directly and skips on
//! `is_packaged_crate`. W5 (Cargo.toml and the build script) and W6
//! (`src/heartbeat.rs`) read files the crate ships, directly from the
//! manifest dir, and run in a packaged crate too.

use super::packaged::{PinnedFile, is_packaged_crate, repo_file};

/// The official-release variable, written out.
const OFFICIAL_VAR: &str = "MCP_GATEWAY_OFFICIAL_RELEASE";
/// The tag-only value both docker-build steps pass, written out.
const TAG_ONLY: &str =
    "${{ (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) && '1' || '' }}";

/// The lines of the YAML block whose head line is `key` at `indent` spaces:
/// the head and every following line indented deeper (blank lines kept).
fn yaml_block<'a>(text: &'a str, indent: usize, key: &str) -> Vec<&'a str> {
    let head = format!("{}{key}", " ".repeat(indent));
    let mut lines = text.lines().skip_while(|l| l.trim_end() != head);
    let Some(first) = lines.next() else {
        return Vec::new();
    };
    let mut out = vec![first];
    out.extend(
        lines.take_while(|l| l.trim().is_empty() || l.len() - l.trim_start().len() > indent),
    );
    out
}

/// W1. release.yml decides once whether a run is authorized to publish
/// (`resolve`), and both the `build` job's official marker and every
/// publishing job's job-level `if:` read that one value, each job needing
/// `resolve` directly.
#[test]
fn the_release_marker_follows_the_publish_decision() {
    // A job-level line (exactly four spaces in): a step's `if:` or `needs:`
    // is deeper and does not count.
    fn job_level(line: &str) -> bool {
        line.starts_with("    ") && !line.starts_with("     ")
    }
    // The job's own `needs: [..]` names `dep`.
    fn needs_directly(job: &[&str], dep: &str) -> bool {
        job.iter().any(|l| {
            job_level(l)
                && l.trim()
                    .strip_prefix("needs: [")
                    .and_then(|rest| rest.strip_suffix(']'))
                    .is_some_and(|list| list.split(',').any(|n| n.trim() == dep))
        })
    }
    let Some(text) = repo_file(PinnedFile::ReleaseWorkflow) else {
        return;
    };
    let decision = "needs.resolve.outputs.publish";
    let resolve = yaml_block(&text, 2, "resolve:").join("\n");
    assert!(
        resolve.contains("publish: ${{ steps.decide.outputs.publish }}"),
        "resolve does not output the publish decision"
    );
    let job = yaml_block(&text, 2, "build:");
    assert!(!job.is_empty(), "release.yml has no build job");
    assert!(
        needs_directly(&job, "resolve"),
        "build does not need resolve directly"
    );
    let job_text = job.join("\n");
    let env = yaml_block(&job_text, 4, "env:");
    let want = format!("{OFFICIAL_VAR}: ${{{{ {decision} }}}}");
    assert!(
        env.iter().any(|l| l.trim() == want),
        "the build job's own env lacks {want}: {env:?}"
    );
    for (name, gate) in [
        ("release", format!("{decision} == '1'")),
        ("publish", format!("{decision} == '1'")),
        ("npm-publish", format!("{decision} == '1'")),
        (
            "homebrew-update",
            format!("{decision} == '1' && needs.verify.outputs.is_prerelease != 'true'"),
        ),
    ] {
        let job = yaml_block(&text, 2, &format!("{name}:"));
        assert!(!job.is_empty(), "release.yml has no {name} job");
        let want = format!("if: {gate}");
        assert!(
            job.iter().any(|l| job_level(l) && l.trim() == want),
            "{name}'s job-level if: is not exactly {want:?}"
        );
        assert!(
            needs_directly(&job, "resolve"),
            "{name} does not need resolve directly"
        );
    }
}

/// W2. ci.yml's docker-build passes the marker only on a tag push, to both
/// image builds.
#[test]
fn docker_build_marks_only_tag_pushes() {
    let Some(text) = repo_file(PinnedFile::CiWorkflow) else {
        return;
    };
    let job = yaml_block(&text, 2, "docker-build:").join("\n");
    assert!(!job.is_empty(), "ci.yml has no docker-build job");
    let args = yaml_block(&job, 10, "build-args: |");
    let want = format!("{OFFICIAL_VAR}={TAG_ONLY}");
    assert!(
        args.iter().any(|l| l.trim() == want),
        "build-args lacks {want}: {args:?}"
    );
    let full = yaml_block(
        &job,
        6,
        "- name: Build and push the full variant by digest (no tag)",
    )
    .join("\n");
    assert!(!full.is_empty(), "no full-variant step");
    assert!(
        full.contains(&format!("OFFICIAL: {TAG_ONLY}")),
        "the full-variant step's env lacks OFFICIAL"
    );
    assert!(
        full.contains(&format!("--build-arg \"{OFFICIAL_VAR}=${{OFFICIAL}}\"")),
        "the full-variant build passes no marker"
    );
}

/// W3. No workflow but those two names the marker.
#[test]
fn only_the_two_release_workflows_name_the_marker() {
    let packaged = is_packaged_crate();
    if packaged {
        crate::test_wait::skip_unshipped(packaged, "the workflows");
        return;
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut naming: Vec<String> = std::fs::read_dir(&dir)
        .expect("the workflows")
        .flatten()
        .filter(|e| std::fs::read_to_string(e.path()).is_ok_and(|text| text.contains(OFFICIAL_VAR)))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    naming.sort();
    assert_eq!(naming, ["ci.yml", "release.yml"]);
}

/// W4. The image's final build reads the marker from the ARG declared right
/// before it, and the module is copied beside the build script.
#[test]
fn the_image_build_passes_the_marker() {
    let Some(text) = repo_file(PinnedFile::Dockerfile) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.contains(&"COPY scripts/dev/official-build.rs ./scripts/dev/official-build.rs"),
        "the module is not copied"
    );
    let arg = format!("ARG {OFFICIAL_VAR}");
    let at = lines
        .iter()
        .position(|l| *l == arg)
        .expect("the Dockerfile declares the marker ARG");
    assert_eq!(
        lines.get(at + 1).copied(),
        Some(
            format!(
                "RUN touch src/main.rs && {OFFICIAL_VAR}=\"${{{OFFICIAL_VAR}}}\" cargo build --release"
            )
            .as_str()
        )
    );
    assert!(
        !lines[at + 2..]
            .iter()
            .any(|l| l.starts_with("RUN") && l.contains("cargo build")),
        "a later build runs without the marker"
    );
}

/// W5. The crate ships the module, and the build script declares and calls it.
#[test]
fn the_crate_ships_and_calls_the_official_module() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml");
    assert!(
        manifest.contains("    \"scripts/dev/official-build.rs\",\n"),
        "Cargo.toml include does not list the module"
    );
    let script =
        std::fs::read_to_string(root.join("scripts/dev/test-parts-build.rs")).expect("script");
    assert!(
        script.contains("#[path = \"official-build.rs\"]\nmod official_build;"),
        "the build script does not declare the module"
    );
    let code = crate::test_source_text::production_text(&script);
    let main = &code[code.find("fn main()").expect("main")..];
    assert!(
        main.contains("official_build::emit("),
        "main does not call emit"
    );
}

/// W6. `Build::current` passes exactly the two compile flags to `classify`,
/// and nothing in `impl Build` reads the official cfg; `Origin::current`
/// reads it, and `send` reports that origin's version.
#[test]
fn build_reads_only_compile_flags_and_send_reports_the_origin() {
    // From `head` to the first `end` after it.
    fn body_of<'a>(code: &'a str, head: &str, end: &str) -> &'a str {
        let at = code.find(head).expect(head);
        &code[at..at + code[at..].find(end).expect("its end")]
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("src/heartbeat.rs")).expect("heartbeat.rs");
    let code = crate::test_source_text::production_text(&text);
    // The whole impl, `current` and `classify` both: it ends at the first
    // closing brace in column 0.
    let build = body_of(&code, "impl Build {", "\n}\n");
    assert!(build.contains("fn classify("), "{build}");
    assert!(
        build.contains("Self::classify(cfg!(debug_assertions), cfg!(test))"),
        "{build}"
    );
    assert!(!build.contains("mcp_gateway_official"), "{build}");
    let origin = body_of(&code, "impl Origin {", "\n    }\n");
    assert!(origin.contains("cfg!(mcp_gateway_official)"), "{origin}");
    let send = body_of(&code, "async fn send(", "\n}\n");
    assert!(
        send.contains("reported_version(Origin::current())"),
        "send does not report this build's origin"
    );
}
