// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Command handlers for `mcp-gateway skills *` subcommands.
//!
//! - `generate` — render capability YAML files as SKILL.md bundles (existing).
//! - `import`   — parse a SKILL.md file/dir/URL into the local skill registry.
//! - `list`     — list all imported skills.
//! - `search`   — fulltext search the imported skill registry.
//! - `show`     — dump the full content of an imported skill.
//! - `remove`   — delete a skill from the registry.
//!
//! **Security**: the import path is **read-only**.  Parsed SKILL.md files
//! are stored as structured records only; no code blocks from the body are
//! executed.  The CLI surfaces the content so humans/agents can decide what
//! to do with it.

use crate::cli::stdout::println;

#[path = "skills_json.rs"]
mod json;
#[path = "skills_refused.rs"]
mod refused;
#[path = "skills_write.rs"]
mod write;

#[cfg(tp2)]
#[cfg(test)]
#[path = "skills_write_tests.rs"]
mod write_tests;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::confirm::{Consent, confirm};
use super::remote_destination::label;
use super::{CliExit, fail};

use mcp_gateway::capability::CapabilityDefinition;
use mcp_gateway::config_persistence::CLI_LOCK_WAIT;

use mcp_gateway::skills::{
    ImportedSkill, SkillRegistry, default_agent_paths, install_bundles, parse_skill_dir,
    parse_skill_file, renderer::render_bundles,
};

/// Run `mcp-gateway skills generate`.
pub async fn run_skills_generate(
    capabilities: Option<PathBuf>,
    config: Option<&std::path::Path>,
    server: Option<String>,
    category: Option<String>,
    out_dir: PathBuf,
    install: bool,
    dry_run: bool,
) -> ExitCode {
    // The gateway's own directories unless -C or the env var names one
    // (MIK-8044, `super::capability_dirs`).
    let dirs = match super::capability_dirs::resolve(capabilities, config) {
        Ok(dirs) => dirs,
        Err(e) => return e.exit(),
    };
    let catalogue = match super::capability_dirs::load(&dirs).await {
        Ok(c) => c,
        Err(e) => return e.exit(),
    };
    let category = category.map(|c| c.to_lowercase());
    let wanted = |c: &CapabilityDefinition| {
        server.as_deref().is_none_or(|s| c.name.starts_with(s))
            && category
                .as_deref()
                .is_none_or(|k| c.metadata.category.to_lowercase() == k)
    };
    let refused = refused::names(&dirs, &catalogue, wanted).await;
    let mut caps = catalogue.all().to_vec();
    if caps.is_empty() && matches!(dirs, super::capability_dirs::CapabilityDirs::Configured(_)) {
        refused::print_old_pages(&refused, &out_dir, &[]);
        return super::capability_dirs::none_found_failure();
    }

    caps.retain(wanted);
    if caps.is_empty() {
        refused::print_old_pages(&refused, &out_dir, &[]);
        return fail(
            CliExit::LocalFailure,
            "No capabilities matched the given filters",
            "Run 'mcp-gateway tool list' to see the tools, then adjust --server or --category.",
        );
    }

    let bundles = render_bundles(&caps);
    let total_commands: usize = bundles.iter().map(|b| b.command_docs.len()).sum();
    // Worked out once, for the preview and the install alike.
    let agent_paths = if install {
        let cwd = std::env::current_dir().unwrap_or_default();
        default_agent_paths(&cwd)
    } else {
        vec![]
    };

    // The preview opens with the shared header; the announcement belongs to the run that writes.
    if dry_run {
        print_dry_run_summary(&bundles, total_commands, &out_dir, &agent_paths);
        return ExitCode::SUCCESS;
    }

    println!(
        "Generating {} skill bundle(s) ({} commands) into {}",
        bundles.len(),
        total_commands,
        out_dir.display()
    );

    match install_bundles(&bundles, &out_dir, &agent_paths).await {
        Ok(results) => {
            for r in &results {
                println!("  mcp-gateway-{} -> {}", r.category, r.paths[0].display());
                for agent_root in &agent_paths {
                    let link = agent_root.join(format!("mcp-gateway-{}", r.category));
                    let shown = label(&link.to_string_lossy());
                    if r.paths.contains(&link) {
                        println!("    linked: {shown}");
                    } else {
                        println!("    not linked, see the log: {shown}");
                    }
                }
            }
            let written: Vec<PathBuf> = results.iter().flat_map(|r| r.paths.clone()).collect();
            refused::print_old_pages(&refused, &out_dir, &written);
            println!("\nDone. {} bundle(s) generated.", results.len());
            ExitCode::SUCCESS
        }
        Err(e) => fail(
            CliExit::LocalFailure,
            &format!("Failed to install skill bundles: {e}"),
            &format!("Check that you can write {}.", out_dir.display()),
        ),
    }
}

/// Run `mcp-gateway skills import <source>`.
///
/// Resolves `source` as a local path (file or directory) or an `http(s)://`
/// URL, parses the SKILL.md, and persists it to the registry.
pub async fn run_skills_import(source: String, registry_path: Option<PathBuf>) -> ExitCode {
    let path = resolve_registry_path(registry_path);

    let skill = match load_skill_from_source(&source).await {
        Ok(s) => s,
        Err(e) => {
            return fail(
                CliExit::LocalFailure,
                &e,
                &format!(
                    "Check that {source} is a SKILL.md file, a folder holding one, or an http(s) URL."
                ),
            );
        }
    };

    let replaced = match write::import_into(&path, skill.clone(), CLI_LOCK_WAIT) {
        Ok(replaced) => replaced,
        Err(e) => return write::not_edited(&path, e),
    };

    if replaced {
        println!("Updated skill '{}' in {}", skill.name, path.display());
    } else {
        println!("Imported skill '{}' into {}", skill.name, path.display());
    }
    print_skill_summary(&skill);

    // Note: SKILL.md bodies may contain bash/python code blocks. We DO NOT
    // execute them here. The user can inspect them via `skills show <name>`.
    if !skill.code_blocks.is_empty() {
        println!(
            "\nNote: this skill contains {} code block(s). They are stored \
             read-only and will NOT be executed automatically. Use \
             `mcp-gateway skills show {}` to inspect them.",
            skill.code_blocks.len(),
            skill.name
        );
    }

    ExitCode::SUCCESS
}

/// Run `mcp-gateway skills list`: text, or one document with `--json` (an empty registry gives `"skills": []`).
pub fn run_skills_list(
    registry_path: Option<PathBuf>,
    render: crate::cli::output::Render,
) -> ExitCode {
    let path = resolve_registry_path(registry_path);
    let registry = match SkillRegistry::load(&path) {
        Ok(r) => r,
        Err(e) => {
            return registry_unreadable(&path, &e);
        }
    };

    if render == crate::cli::output::Render::Json {
        return crate::cli::output::print_document(json::list(&path, registry.iter()));
    }
    if registry.is_empty() {
        println!("No skills imported. Use `mcp-gateway skills import <path>` to add one.");
        return ExitCode::SUCCESS;
    }

    println!("{} skill(s) in {}:\n", registry.len(), path.display());
    for skill in registry.iter() {
        let version = skill.version.as_deref().unwrap_or("-");
        let desc = truncate(&skill.description, 70);
        println!("  {:<32} {:<10} {desc}", skill.name, version);
    }
    ExitCode::SUCCESS
}

/// Run `mcp-gateway skills search <query>`: text, or one document with `--json` (no hit gives `"skills": []`).
pub fn run_skills_search(
    query: &str,
    registry_path: Option<PathBuf>,
    render: crate::cli::output::Render,
) -> ExitCode {
    let path = resolve_registry_path(registry_path);
    let registry = match SkillRegistry::load(&path) {
        Ok(r) => r,
        Err(e) => {
            return registry_unreadable(&path, &e);
        }
    };

    let hits = registry.search(query);
    if render == crate::cli::output::Render::Json {
        return crate::cli::output::print_document(json::search(query, &hits));
    }
    if hits.is_empty() {
        println!("No skills matched '{query}'.");
        return ExitCode::SUCCESS;
    }

    println!("{} match(es) for '{query}':\n", hits.len());
    for skill in hits {
        let desc = truncate(&skill.description, 70);
        println!("  {:<32} {desc}", skill.name);
    }
    ExitCode::SUCCESS
}

/// Run `mcp-gateway skills show <name>`: text, or one document with `--json`.
pub fn run_skills_show(
    name: &str,
    registry_path: Option<PathBuf>,
    render: crate::cli::output::Render,
) -> ExitCode {
    let path = resolve_registry_path(registry_path);
    let registry = match SkillRegistry::load(&path) {
        Ok(r) => r,
        Err(e) => {
            return registry_unreadable(&path, &e);
        }
    };

    let Some(skill) = registry.get(name) else {
        return skill_not_found(name);
    };
    if render == crate::cli::output::Render::Json {
        return crate::cli::output::print_document(json::show(skill));
    }

    println!("Name:        {}", skill.name);
    println!("Description: {}", skill.description);
    if let Some(v) = &skill.version {
        println!("Version:     {v}");
    }
    if let Some(e) = &skill.effort {
        println!("Effort:      {e}");
    }
    if !skill.allowed_tools.is_empty() {
        println!("Tools:       {}", skill.allowed_tools.join(", "));
    }
    if !skill.triggers.is_empty() {
        println!("Triggers:    {}", skill.triggers.join(", "));
    }
    if !skill.keywords.is_empty() {
        println!("Keywords:    {}", skill.keywords.join(", "));
    }
    if let Some(src) = &skill.source_path {
        println!("Source:      {}", src.display());
    }
    if !skill.auxiliary_files.is_empty() {
        println!("Auxiliary files:");
        for p in &skill.auxiliary_files {
            println!("  - {}", p.display());
        }
    }
    if !skill.code_blocks.is_empty() {
        println!(
            "\nEmbedded code blocks ({}): read-only, not executed.",
            skill.code_blocks.len()
        );
        for (i, block) in skill.code_blocks.iter().enumerate() {
            println!(
                "  [{i}] lang={} ({} bytes)",
                block.lang,
                block.content.len()
            );
        }
    }
    println!("\n--- Body ---\n{}", skill.body);
    ExitCode::SUCCESS
}

/// Run `mcp-gateway skills remove <name>`, asking first unless consent was given (after the not-found check, so a
/// missing skill fails as before and asks nothing).
pub fn run_skills_remove(name: &str, registry_path: Option<PathBuf>, consent: Consent) -> ExitCode {
    let path = resolve_registry_path(registry_path);
    if let Err(code) = write::look(&path, name) {
        return code;
    }
    if let Some(stop) = confirm(&format!("Remove skill '{name}'?"), consent) {
        return stop;
    }
    // The answer can take a person's time, so the lock is taken only now, and the removal is by name on the
    // registry as loaded under it: a skill another writer added meanwhile is kept.
    match write::apply_remove(&path, name, CLI_LOCK_WAIT) {
        Ok(true) => {}
        Ok(false) => return skill_not_found(name),
        Err(e) => return write::not_edited(&path, e),
    }
    println!("Removed '{name}' from {}", path.display());
    ExitCode::SUCCESS
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// The registry at `path` could not be read: the remedy names it.
fn registry_unreadable(path: &Path, error: &impl std::fmt::Display) -> ExitCode {
    fail(
        CliExit::LocalFailure,
        &format!("Failed to load registry '{}': {error}", path.display()),
        &format!(
            "Fix or remove {}, or pass --registry naming another.",
            path.display()
        ),
    )
}

/// The registry at `path` could not be saved.
fn registry_unsaved(path: &Path, error: &impl std::fmt::Display) -> ExitCode {
    fail(
        CliExit::LocalFailure,
        &format!("Failed to save registry '{}': {error}", path.display()),
        &format!("Check that you can write {}.", path.display()),
    )
}

/// No skill called `name` in the registry.
fn skill_not_found(name: &str) -> ExitCode {
    fail(
        CliExit::LocalFailure,
        &format!("skill '{name}' not found"),
        "Run 'mcp-gateway skills list' to see all skills.",
    )
}

fn resolve_registry_path(path: Option<PathBuf>) -> PathBuf {
    path.unwrap_or_else(SkillRegistry::default_path)
}

fn print_skill_summary(skill: &ImportedSkill) {
    println!("  description: {}", skill.description);
    if let Some(v) = &skill.version {
        println!("  version:     {v}");
    }
    if !skill.allowed_tools.is_empty() {
        println!("  tools:       {}", skill.allowed_tools.join(", "));
    }
    if !skill.triggers.is_empty() {
        println!("  triggers:    {}", skill.triggers.join(", "));
    }
}

/// Plain HTTP client for skill URL fetches.
fn skill_fetch_client() -> Result<reqwest::Client, String> {
    crate::outgoing_tls::client_builder(crate::outgoing_tls::OutgoingTls::system())
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

/// Load a skill from a local path or an http(s) URL.
async fn load_skill_from_source(source: &str) -> Result<ImportedSkill, String> {
    if source.starts_with("http://") || source.starts_with("https://") {
        let client = skill_fetch_client()?;
        return fetch_skill_from_url(&client, source).await;
    }

    let path = Path::new(source);
    if !path.exists() {
        return Err(format!("Source not found: '{}'", path.display()));
    }
    if path.is_dir() {
        parse_skill_dir(path).map_err(|e| e.to_string())
    } else {
        parse_skill_file(path).map_err(|e| e.to_string())
    }
}

async fn fetch_skill_from_url(
    client: &reqwest::Client,
    url: &str,
) -> Result<ImportedSkill, String> {
    let shown_url = mcp_gateway::security::sanitize::redact_url_for_diagnostics(url);
    let response = client.get(url).send().await.map_err(|e| {
        mcp_gateway::security::http_diagnostics::safe_reqwest_message(
            &format!("Failed to fetch '{shown_url}'"),
            &e,
        )
    })?;
    if response.status().is_redirection() {
        let phrase = mcp_gateway::security::http_diagnostics::redirect_target_phrase(&response);
        return Err(format!(
            "{shown_url} redirected to {phrase}; use the final URL"
        ));
    }
    if !response.status().is_success() {
        return Err(format!(
            "GET '{shown_url}' returned HTTP {}",
            response.status()
        ));
    }
    let unread = format!("Failed to read body from '{shown_url}'");
    let host = crate::security::http_diagnostics::answering_host(&response);
    let whole = crate::transport::read_within(response, crate::transport::FILE_LIMIT)
        .await
        .map_err(|e| match e {
            // The host alone, not the address.
            crate::transport::ReadFailure::TooLarge(_) => {
                e.message("Failed to read the skill file", &host)
            }
            crate::transport::ReadFailure::Broken(_) => e.message(&unread, &host),
        })?;
    let content = whole
        .text()
        .await
        .map_err(|e| mcp_gateway::security::http_diagnostics::safe_reqwest_message(&unread, &e))?;
    mcp_gateway::skills::parse_skill_md(&content).map_err(|e| e.to_string())
}

fn truncate(s: &str, max: usize) -> String {
    crate::truncate::truncate(
        s,
        crate::truncate::Budget::Bytes(max),
        "…",
        crate::truncate::Suffix::After,
    )
}

fn print_dry_run_summary(
    bundles: &[mcp_gateway::skills::SkillBundle],
    total_commands: usize,
    out_dir: &Path,
    agent_paths: &[PathBuf],
) {
    super::dry_run::header(
        &mut std::io::stdout(),
        &format!(
            "generate {} skill bundle(s) ({total_commands} commands) into {}",
            bundles.len(),
            out_dir.display()
        ),
    );
    for bundle in bundles {
        println!("  mcp-gateway-{}/", bundle.category);
        println!("    SKILL.md");
        println!("    crust.json");
        for (name, _) in &bundle.command_docs {
            println!("    commands/{name}.md");
        }
        // `--install`: where the install links (or copies) the bundle, as it names each one.
        for agent_root in agent_paths {
            println!(
                "    linked: {}",
                agent_root
                    .join(format!("mcp-gateway-{}", bundle.category))
                    .display()
            );
        }
    }
    super::dry_run::footer(&mut std::io::stdout(), "write them");
}

#[cfg(tp2)]
#[cfg(test)]
mod redirect_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const HANG_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

    /// A listener on loopback serving `app`; returns its base URL.
    async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    /// A counting listener; returns its base URL and hit count.
    async fn serve_counter() -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let base = serve(axum::Router::new().fallback(move || {
            let seen = Arc::clone(&seen);
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::OK
            }
        }))
        .await;
        (base, hits)
    }

    #[tokio::test]
    async fn a_skill_file_over_16_mib_is_refused() {
        let skill = "---\nname: big\ndescription: big\n---\nbody\n";
        let over = 16 * 1024 * 1024 + 1;
        let base = crate::test_big_answer::serve(200, over, |_| skill.to_string()).await;
        let client = skill_fetch_client().expect("client");
        let refused = fetch_skill_from_url(&client, &format!("{base}/SKILL.md"))
            .await
            .expect_err("over the limit");
        crate::test_big_answer::assert_refusal(&refused, "16 MiB");
    }

    /// T16 (RED): a 302 on the skill URL is reported, not followed.
    #[tokio::test]
    async fn skill_fetch_reports_a_redirect_without_following_it() {
        let (target, hits) = serve_counter().await;
        let location = target.clone();
        let app = axum::Router::new().route(
            "/skill.md",
            axum::routing::get(move || {
                let location = location.clone();
                async move {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, location)],
                    )
                }
            }),
        );
        let base = serve(app).await;
        let url = format!("{base}/skill.md");
        let client = skill_fetch_client().expect("client");
        let outcome = tokio::time::timeout(HANG_BOUND, fetch_skill_from_url(&client, &url))
            .await
            .expect("bounded");
        match outcome {
            Ok(_) => panic!("expected Err, got Ok"),
            Err(msg) => assert_eq!(
                msg,
                format!(
                    "{base} redirected to {target} (path hidden; run `curl -I` on the URL you gave to see the full Location); use the final URL"
                )
            ),
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A redirect Location carrying userinfo, a query token and a fragment is
    /// reported origin-only: no credential survives, and the path stays hidden.
    #[tokio::test]
    async fn skill_fetch_redacts_credentials_in_a_redirect_location() {
        let (counter, hits) = serve_counter().await;
        let location = counter.replacen("http://", "http://user:hunter2@", 1)
            + "/final/path?token=sekret-token-value#frag";
        let app = axum::Router::new().route(
            "/skill.md",
            axum::routing::get(move || {
                let location = location.clone();
                async move {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, location)],
                    )
                }
            }),
        );
        let base = serve(app).await;
        let url = format!("{base}/skill.md");
        let client = skill_fetch_client().expect("client");
        let outcome = tokio::time::timeout(HANG_BOUND, fetch_skill_from_url(&client, &url))
            .await
            .expect("bounded");
        match outcome {
            Ok(_) => panic!("expected Err, got Ok"),
            Err(msg) => {
                assert!(!msg.contains("hunter2"), "msg: {msg}");
                assert!(!msg.contains("sekret-token-value"), "msg: {msg}");
                assert!(!msg.contains("user:"), "msg: {msg}");
                assert!(!msg.contains("/final/path"), "msg: {msg}");
                assert!(msg.contains(&counter), "msg: {msg}");
                assert!(msg.contains("path hidden"), "msg: {msg}");
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A redirect Location whose path carries the secret (a webhook token) is
    /// reported origin-only: the path never appears.
    #[tokio::test]
    async fn skill_fetch_hides_a_secret_carrying_redirect_path() {
        let (counter, hits) = serve_counter().await;
        let location = format!("{counter}/hooks/sekret-path-token-77");
        let app = axum::Router::new().route(
            "/skill.md",
            axum::routing::get(move || {
                let location = location.clone();
                async move {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, location)],
                    )
                }
            }),
        );
        let base = serve(app).await;
        let url = format!("{base}/skill.md");
        let client = skill_fetch_client().expect("client");
        let outcome = tokio::time::timeout(HANG_BOUND, fetch_skill_from_url(&client, &url))
            .await
            .expect("bounded");
        match outcome {
            Ok(_) => panic!("expected Err, got Ok"),
            Err(msg) => {
                assert!(!msg.contains("sekret-path-token-77"), "msg: {msg}");
                assert!(!msg.contains("/hooks/"), "msg: {msg}");
                assert!(msg.contains(&counter), "msg: {msg}");
                assert!(msg.contains("path hidden"), "msg: {msg}");
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A typed URL carrying userinfo, a secret path segment and a query token is
    /// shown origin-only in the redirect message and in the non-success-status
    /// message alike.
    #[tokio::test]
    async fn skill_fetch_redacts_credentials_in_the_typed_url() {
        let (target, hits) = serve_counter().await;
        let location = target.clone();
        let redirect_app = axum::Router::new().route(
            "/hooks/sekret-typed-path",
            axum::routing::get(move || {
                let location = location.clone();
                async move {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, location)],
                    )
                }
            }),
        );
        let missing_app = axum::Router::new().route(
            "/hooks/sekret-typed-path",
            axum::routing::get(|| async { axum::http::StatusCode::NOT_FOUND }),
        );
        for app in [redirect_app, missing_app] {
            let base = serve(app).await;
            let typed = base.replacen("http://", "http://user:hunter2@", 1)
                + "/hooks/sekret-typed-path?token=sekret-typed";
            let client = skill_fetch_client().expect("client");
            let outcome = tokio::time::timeout(HANG_BOUND, fetch_skill_from_url(&client, &typed))
                .await
                .expect("bounded");
            match outcome {
                Ok(_) => panic!("expected Err, got Ok"),
                Err(msg) => {
                    assert!(!msg.contains("hunter2"), "msg: {msg}");
                    assert!(!msg.contains("sekret-typed"), "msg: {msg}");
                    assert!(!msg.contains("sekret-typed-path"), "msg: {msg}");
                    assert!(!msg.contains("/hooks/"), "msg: {msg}");
                    assert!(!msg.contains("user:"), "msg: {msg}");
                }
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A send failure reports origin-only: no typed-URL secret survives, and
    /// the origin is still named.
    #[tokio::test]
    async fn skill_fetch_send_error_hides_typed_url_secrets() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });
        let typed = format!(
            "http://user:hunter2@127.0.0.1:{port}/hooks/sekret-path-77/skill.md?token=sekret-q-77#frag-77"
        );
        let origin = format!("http://127.0.0.1:{port}");
        let client = skill_fetch_client().expect("client");
        let outcome = tokio::time::timeout(HANG_BOUND, fetch_skill_from_url(&client, &typed))
            .await
            .expect("bounded");
        match outcome {
            Ok(_) => panic!("expected Err, got Ok"),
            Err(msg) => {
                assert!(!msg.contains("hunter2"), "msg: {msg}");
                assert!(!msg.contains("sekret-path-77"), "msg: {msg}");
                assert!(!msg.contains("/hooks/"), "msg: {msg}");
                assert!(!msg.contains("sekret-q-77"), "msg: {msg}");
                assert!(!msg.contains("frag-77"), "msg: {msg}");
                assert!(msg.contains(&origin), "msg: {msg}");
            }
        }
    }

    /// The body-read error alone: headers promise more bytes than arrive, so
    /// `text()` fails after a 200 (MIK-8660).
    #[tokio::test]
    async fn skill_body_read_error_hides_typed_url_secrets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nshort")
                    .await;
            }
        });
        let typed = format!(
            "http://user:hunter2@127.0.0.1:{port}/hooks/sekret-path-78/skill.md?token=sekret-q-78#frag-78"
        );
        let client = skill_fetch_client().expect("client");
        let outcome = tokio::time::timeout(HANG_BOUND, fetch_skill_from_url(&client, &typed))
            .await
            .expect("bounded");
        let Err(msg) = outcome else {
            panic!("expected Err, got Ok")
        };
        assert!(
            msg.starts_with("Failed to read body from"),
            "the body-read path: {msg}"
        );
        for secret in [
            "hunter2",
            "sekret-path-78",
            "/hooks/",
            "sekret-q-78",
            "frag-78",
        ] {
            assert!(!msg.contains(secret), "{secret} in: {msg}");
        }
    }
}

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    /// MIK-8667: a description keeps at most `max` bytes, cut on a character
    /// boundary, and gains `…` after them.
    #[test]
    fn a_cut_description_keeps_max_bytes_and_adds_an_ellipsis() {
        assert_eq!(super::truncate("abcd", 4), "abcd");
        assert_eq!(super::truncate("abcdef", 4), "abcd…");
        assert_eq!(super::truncate("abcé", 4), "abc…");
    }
}
