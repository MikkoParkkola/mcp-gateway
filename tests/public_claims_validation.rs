// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#[path = "public_claims/catalog.rs"]
mod catalog;
#[path = "public_claims/release.rs"]
mod release;

use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use mcp_gateway::{
    backend::BackendRegistry,
    config::{Config, FailsafeConfig, WebhookConfig},
    config_reload::{LiveConfig, ReloadContext},
    gateway::{
        WebhookRegistry,
        test_helpers::{CallerStanding, MetaMcp},
    },
    honest_task_tokens::{
        DIRECT_TOKENS_PER_TOOL, META_TOKENS_PER_TOOL, README_META_TOOLS,
        representative_discovery_response_tokens,
    },
    protocol::{JsonRpcResponse, RequestId, ToolsListResult},
    stats::UsageStats,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct PublicClaims {
    meta_tools: MetaToolClaims,
    /// Runnable capabilities: the shipped YAML inventory minus `held_capabilities`.
    capability_count: usize,
    held_capabilities: Vec<HeldCapability>,
    held_operations: Vec<HeldOperation>,
    startup_benchmark: StartupBenchmark,
    readme_token_savings: TokenSavingsClaim,
    context_space: ContextSpace,
}

impl PublicClaims {
    /// Modeled tokens of `tools` definitions when a client loads them all.
    fn direct_tokens(&self, tools: u64) -> u64 {
        tools * self.readme_token_savings.direct_tokens_per_tool
    }
}

/// How much of a context window tool definitions take. The gateway's side is
/// measured by `tests/context_space.rs`, which also holds this file to it.
#[derive(Debug, Deserialize)]
struct ContextSpace {
    window_tokens: u64,
    catalogue_sizes: Vec<u64>,
    gateway_list_bytes: u64,
    bytes_per_token: u64,
}

impl ContextSpace {
    fn gateway_tokens(&self) -> u64 {
        self.gateway_list_bytes / self.bytes_per_token
    }

    /// The gateway's tokens as the pages print them, to the nearest hundred.
    fn served_tokens(&self) -> String {
        grouped((self.gateway_tokens() + 50) / 100 * 100)
    }

    /// `tokens` as a share of the window; past a full window, how many fit.
    fn share(&self, tokens: u64) -> String {
        let tenths = |whole: u64| format!("{}.{}", whole / 10, whole % 10);
        if tokens <= self.window_tokens {
            format!("{}%", tenths(tokens * 1000 / self.window_tokens))
        } else {
            format!(
                "{} times the window",
                tenths(tokens * 10 / self.window_tokens)
            )
        }
    }
}

/// `1500000` as `1,500,000`.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// The percentages of the 2026-09-04 test of one short lookup, as printed.
fn old_live_percentages() -> Vec<String> {
    let artifact: serde_json::Value = serde_json::from_str(&read_repo_file(
        "benchmarks/results/mik-6977-live-agent-2026-09-04.json",
    ))
    .expect("the checked-in result is valid JSON");
    let mut printed = vec!["16.1%".to_string()];
    for row in artifact["summary"].as_array().expect("summary rows") {
        let saved = row["measured_input_token_savings_percent"]
            .as_f64()
            .expect("a percentage");
        printed.push(format!("{:.2}%", saved.abs()));
    }
    assert_eq!(printed.len(), 5, "four sizes and the range's upper end");
    printed
}

/// A shipped capability that loads but does not run, and why.
#[derive(Debug, Deserialize)]
struct HeldCapability {
    name: String,
    reason: String,
}

/// One operation of a runnable capability that is not offered, and why.
#[derive(Debug, Deserialize)]
struct HeldOperation {
    capability: String,
    operation: String,
    reason: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct MetaToolClaims {
    /// Which caller the counts below are quantified over. Both are what an
    /// **admin** caller is served; a Standard caller is served five fewer in the benchmark
    /// (`ADMIN_META_TOOLS`), which
    /// `readme_benchmark_surface_shrinks_by_the_admin_set_for_a_standard_caller`
    /// pins. Published rather than left implicit because a reader who assumes
    /// the wrong standing reads every number here off by five.
    standing: String,
    minimum: usize,
    readme_benchmark: usize,
}

#[derive(Debug, Deserialize)]
struct StartupBenchmark {
    command: String,
    mean_ms: f64,
}

#[derive(Debug, Deserialize)]
struct TokenSavingsClaim {
    direct_tools: u64,
    direct_tokens_per_tool: u64,
    /// Where `direct_tokens_per_tool` comes from. It is assumed, not measured,
    /// and the README's savings figure is only honest while this says so.
    direct_tokens_per_tool_basis: String,
    gateway_tools: u64,
    gateway_tokens_per_tool: u64,
    requests: u64,
    input_cost_per_million_usd: f64,
}

fn repo_file(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn read_repo_file(path: &str) -> String {
    fs::read_to_string(repo_file(path)).unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
}

fn load_claims() -> PublicClaims {
    serde_json::from_str(&read_repo_file("benchmarks/public_claims.json"))
        .expect("benchmarks/public_claims.json should be valid JSON")
}

fn decode_tools_list(response: JsonRpcResponse) -> ToolsListResult {
    serde_json::from_value(response.result.expect("tools/list should return a result"))
        .expect("tools/list result should deserialize")
}

fn meta_tool_count(meta_mcp: &MetaMcp) -> usize {
    decode_tools_list(meta_mcp.handle_tools_list(RequestId::Number(1)))
        .tools
        .len()
}

fn make_reload_context(backends: Arc<BackendRegistry>) -> Arc<ReloadContext> {
    Arc::new(
        ReloadContext::new(
            repo_file("examples/gateway-full.yaml"),
            Arc::new(LiveConfig::new(Config::default())),
            backends,
            FailsafeConfig::default(),
            Duration::from_secs(300),
        )
        .expect("the registry pairs with the config"),
    )
}

fn operational_meta_mcp() -> MetaMcp {
    let backends = Arc::new(BackendRegistry::new());
    let meta_mcp = MetaMcp::with_features(
        Arc::clone(&backends),
        None,
        Some(Arc::new(UsageStats::new())),
        None,
        Duration::from_secs(60),
    );
    meta_mcp.set_reload_context(make_reload_context(Arc::clone(&backends)));
    // The benchmark scenario is the shipped default, and `webhooks.enabled`
    // defaults to true, so the surface a real HTTP deployment serves includes
    // `gateway_webhook_status`. Omitting the registry here would quote a
    // token saving no default install actually gets.
    meta_mcp.set_webhook_registry(Arc::new(parking_lot::RwLock::new(WebhookRegistry::new(
        WebhookConfig::default(),
    ))));
    meta_mcp
}

fn live_meta_tool_counts() -> MetaToolClaims {
    MetaToolClaims {
        // `handle_tools_list` lists at admin standing, so that is the standing
        // both counts are measured at, and the string the claims file has to
        // carry. Editing the file to say "standard" without moving the
        // derivation off this entry point fails here.
        standing: "admin".to_string(),
        minimum: meta_tool_count(&MetaMcp::new(Arc::new(BackendRegistry::new()))),
        readme_benchmark: meta_tool_count(&operational_meta_mcp()),
    }
}

fn capability_floor(count: usize) -> usize {
    (count / 10) * 10
}

#[allow(
    clippy::cast_precision_loss,
    reason = "claim inputs are far below the integer precision limit of f64"
)]
fn readme_savings_metrics(claims: &PublicClaims) -> (u64, f64, f64) {
    let direct_tokens = claims.readme_token_savings.direct_tools
        * claims.readme_token_savings.direct_tokens_per_tool;
    let gateway_tokens = claims.readme_token_savings.gateway_tools
        * claims.readme_token_savings.gateway_tokens_per_tool;
    let savings_percent = (1.0 - gateway_tokens as f64 / direct_tokens as f64) * 100.0;
    let savings_usd = ((direct_tokens - gateway_tokens) as f64
        * claims.readme_token_savings.requests as f64
        / 1_000_000.0)
        * claims.readme_token_savings.input_cost_per_million_usd;
    (gateway_tokens, savings_percent, savings_usd)
}

const PUBLIC_CLAIM_SURFACES: &[&str] = &[
    "README.md",
    "docs/BENCHMARKS.md",
    "docs/QUICKSTART.md",
    "docs/ARCHITECTURE.md",
    "examples/gateway-full.yaml",
    "llms.txt",
    "demo.tape",
    "src/lib.rs",
    "src/main.rs",
    "src/cli/mod.rs",
    "src/cli/command.rs",
    "Cargo.toml",
    "homebrew/mcp-gateway.rb",
    "npm/package.json",
    ".github/workflows/release.yml",
    "ARCHITECTURE.md",
    "codebase-map.md",
    "docs/blog/security-aware-mcp-gateway.md",
    "docs/design/RFC-0081-intelligent-tool-surfacing.md",
    "docs/legal/dependency-licenses.tsv",
    "src/commands/mod.rs",
    "src/gateway/meta_mcp_helpers.rs",
    "src/gateway/server/support.rs",
];

const BANNED_PUBLIC_PHRASES: &[&str] = &[
    "4 gateway meta-tools",
    "4 meta-tools",
    "~400 gateway tokens",
    "97% savings",
    "$219 saved per 1K",
    "pay the token cost of 4",
    "Meta-Tools (4)",
    "~95%",
    "~500ms",
    "OWASP_Agentic_AI-10%2F10_covered",
    "OWASP Agentic AI 10/10",
    "~95% context token savings",
    "95% context tokens",
    "95% savings",
];

#[test]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn canonical_meta_tool_counts_match_live_runtime() {
    let claims = load_claims();
    let actual = live_meta_tool_counts();

    assert_eq!(
        actual, claims.meta_tools,
        "public claims file should track the live Meta-MCP tool count matrix"
    );
    assert_eq!(
        claims.readme_token_savings.gateway_tools as usize, claims.meta_tools.readme_benchmark,
        "README token-savings scenario should use the benchmark Meta-MCP tool count"
    );
}

/// The published pair is admin-standing, and this is what the other standing
/// costs. Recorded as a test rather than a published claim because no prose
/// quotes it: its job is to keep `meta_tools.standing` from becoming a label
/// nobody can check, and to fail if the admin set is ever disclosed to a
/// caller that cannot dispatch it.
#[test]
fn readme_benchmark_surface_shrinks_by_the_admin_set_for_a_standard_caller() {
    let claims = load_claims();
    let served = decode_tools_list(operational_meta_mcp().handle_tools_list_for_session(
        RequestId::Number(1),
        None,
        mcp_gateway::gateway::test_helpers::InvokeScope::unscoped(CallerStanding::Standard),
    ))
    .tools;
    let names: Vec<&str> = served.iter().map(|t| t.name.as_str()).collect();

    for admin_only in [
        "gateway_kill_server",
        "gateway_revive_server",
        "gateway_reload_config",
        "gateway_reload_capabilities",
        "gateway_webhook_status",
    ] {
        assert!(
            !names.contains(&admin_only),
            "a Standard caller must not be shown {admin_only}, served {names:?}"
        );
    }
    assert_eq!(
        served.len(),
        claims.meta_tools.readme_benchmark - 5,
        "the Standard-standing surface is the published admin benchmark of {} \
         minus the five admin meta-tools it serves, served {names:?}",
        claims.meta_tools.readme_benchmark
    );
}

#[test]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn readme_quantitative_claims_match_canonical_benchmark_data() {
    let claims = load_claims();
    let readme = read_repo_file("README.md");
    // Rendered, not cast: these are non-negative measured values whose only
    // use is the string in the doc, and a cast would need two lint waivers to
    // say the same thing.
    let rounded_startup_ms = format!("{:.0}", claims.startup_benchmark.mean_ms.round());

    assert!(
        readme.contains(&format!(
            "{} tools minimum, {} in the README benchmark scenario",
            claims.meta_tools.minimum, claims.meta_tools.readme_benchmark
        )),
        "README should advertise the canonical Meta-MCP tool-count range"
    );
    // The quickstart prints the same count a second time, in a sentence the
    // assertion above does not reach. It drifted to `~15` and stayed there,
    // for exactly that reason, so pin the figure where a new reader meets it
    // first. Derived from the claims file, never spelled.
    assert!(
        readme.contains(&format!(
            "at a flat `{} tools` instead of",
            claims.meta_tools.readme_benchmark
        )),
        "README quickstart should advertise the canonical benchmark tool count"
    );
    assert!(
        readme.contains(&format!(
            "capabilities-{}%2B-",
            capability_floor(claims.capability_count)
        )),
        "README capability badge should advertise the canonical capability floor"
    );
    assert!(
        readme.contains(&format!(
            "**{}+ built-in capabilities**",
            capability_floor(claims.capability_count)
        )),
        "README should advertise the canonical built-in capability floor"
    );
    assert!(
        readme.contains(&format!(
            "[{}+ built-in](capabilities/)",
            capability_floor(claims.capability_count)
        )),
        "README capability table should advertise the canonical built-in capability floor"
    );
    let served = claims.context_space.served_tokens();
    for expected in [
        format!(
            "| **100 tools connected** | 15,000 tokens (modeled) | ~{served} tokens (measured) |"
        ),
        format!(
            "| **10,000 tools connected** | {} tokens (modeled), {} | ~{served} tokens (measured) |",
            grouped(claims.direct_tokens(10_000)),
            claims
                .context_space
                .share(claims.direct_tokens(10_000))
                .replace("the window", "a 200,000-token window"),
        ),
        format!("about {served} tokens of tool definitions whether 100 or 10,000 tools"),
    ] {
        assert!(
            readme.contains(&expected),
            "README should state the context space from public_claims.json: {expected}"
        );
    }
    assert!(
        readme.contains("Finding a tool adds a search step"),
        "README must state the price beside the gain"
    );
    for old in old_live_percentages() {
        assert!(
            !readme.contains(&old),
            "README must not judge the product by one short lookup: {old}"
        );
    }
    // Derived, not spelled: the figure moved from 89% to 93% when the meta
    // surface was compacted, and a guard naming the old string would have gone
    // on passing while checking a percentage the README no longer prints.
    let schema_only_figure = format!("{:.0}%", readme_savings_metrics(&claims).1.round());
    assert!(
        !readme
            .chars()
            .take(900)
            .collect::<String>()
            .contains(&schema_only_figure),
        "README lede must not lead with the schema-only {schema_only_figure} figure"
    );
    // The startup figure times `--help`, not a restart or a reload, so it must
    // not be quoted as the cost of a config change.
    assert!(
        !readme.contains(&format!("Restart gateway (~{rounded_startup_ms}ms)")),
        "README must not present the `--help` startup benchmark as a restart time"
    );
    assert!(
        readme.contains(&format!("| **Startup time** | ~{rounded_startup_ms}ms |")),
        "README performance table should include the canonical rounded startup metric"
    );
    assert!(
        readme.contains(
            "Capability YAMLs hot-reload automatically after file changes, no restart needed."
        ),
        "README should describe hot-reload qualitatively instead of with an unsupported timing claim"
    );
    assert!(
        !readme.contains("hot-reload in ~500ms"),
        "README should not advertise an unsupported hot-reload timing claim"
    );
}

#[test]
fn honest_model_constants_match_canonical_claims() {
    let claims = load_claims();
    assert_eq!(
        DIRECT_TOKENS_PER_TOOL,
        claims.readme_token_savings.direct_tokens_per_tool
    );
    assert_eq!(
        META_TOKENS_PER_TOOL,
        claims.readme_token_savings.gateway_tokens_per_tool
    );
    assert_eq!(README_META_TOOLS, claims.readme_token_savings.gateway_tools);
    assert!(
        !claims
            .readme_token_savings
            .direct_tokens_per_tool_basis
            .trim()
            .is_empty(),
        "readme_token_savings.direct_tokens_per_tool_basis must say where the per-tool figure comes from"
    );
    assert!(representative_discovery_response_tokens() > 0);
    assert!(repo_file("benchmarks/discovery_response_fixture.json").is_file());
}

#[test]
fn benchmark_docs_reference_canonical_claim_source_and_reproduction_commands() {
    let claims = load_claims();
    let benchmarks = read_repo_file("docs/BENCHMARKS.md");

    assert!(
        benchmarks.contains("benchmarks/public_claims.json"),
        "benchmark docs should point readers to the canonical machine-readable claims file"
    );
    assert!(
        benchmarks.contains("Public quantitative claims are tracked"),
        "benchmark docs should describe the public claims file accurately"
    );
    assert!(
        !benchmarks.contains("Last updated:"),
        "benchmark docs should avoid hard-coded update timestamps that drift independently of the claims file"
    );
    assert!(
        benchmarks.contains("Built-in capability YAMLs"),
        "benchmark docs should describe the canonical capability inventory claim"
    );
    assert!(
        benchmarks.contains(&format!(
            "{} minimum / {} README benchmark",
            claims.meta_tools.minimum, claims.meta_tools.readme_benchmark
        )),
        "benchmark docs should describe the canonical Meta-MCP tool-count matrix"
    );
    assert!(
        benchmarks.contains(&format!(
            "{} runnable (marketed as {}+)",
            claims.capability_count,
            capability_floor(claims.capability_count)
        )),
        "benchmark docs should include the canonical capability count and marketed floor"
    );
    assert!(
        benchmarks.contains("find capabilities -name '*.yaml' -not -path '*/examples/*' \\| wc -l"),
        "benchmark docs should include the canonical capability inventory command"
    );
    assert!(
        benchmarks.contains(&claims.startup_benchmark.command),
        "benchmark docs should include the canonical startup command"
    );
    assert!(
        benchmarks.contains("python3 benchmarks/token_savings.py --scenario readme"),
        "benchmark docs should describe how to reproduce the README token-savings scenario"
    );
    assert!(
        benchmarks.contains("python3 benchmarks/live_agent_tool_selection.py"),
        "benchmark docs should describe how to reproduce the live completed-task measurement"
    );
}

/// The page leads with context space; the old result is still told, after
/// everything else, with its numbers, its result and its limits.
#[test]
fn benchmark_docs_lead_with_context_space_and_still_tell_the_old_result() {
    let claims = load_claims();
    let benchmarks = read_repo_file("docs/BENCHMARKS.md");
    let (page, old_test) = benchmarks
        .split_once("## An older test: one short lookup")
        .expect("benchmark docs should keep the old live result");
    for told in [
        "no measured saving",
        "more input\ntokens in every pair",
        "The gateway was not running.",
        "It does not answer the context question",
        "benchmarks/results/mik-6977-live-agent-2026-09-04.json",
    ] {
        assert!(
            old_test.contains(told),
            "the old result should say {told:?}"
        );
    }
    for percentage in old_live_percentages() {
        assert!(
            !page.contains(&percentage),
            "the page must not judge the product by one short lookup: {percentage}"
        );
    }
    for percentage in &old_live_percentages()[1..] {
        assert!(
            old_test.contains(percentage),
            "the old result must stay disclosed: {percentage}"
        );
    }

    let space = &claims.context_space;
    let served = space.served_tokens();
    let mut at = benchmarks
        .find("## Context space")
        .expect("benchmark docs should lead with context space");
    assert_eq!(
        benchmarks.find("\n## "),
        Some(at - 1),
        "context space should be the first section"
    );
    assert!(
        page.contains("(modeled) |") && page.contains("(measured) |"),
        "the table must say which side is a model and which is measured"
    );
    for &tools in &space.catalogue_sizes {
        let direct = claims.direct_tokens(tools);
        let row = format!(
            "| {} | {} tokens | {} | ~{served} tokens | {} |",
            grouped(tools),
            grouped(direct),
            space.share(direct),
            space.share(space.gateway_tokens())
        );
        let found = benchmarks[at..]
            .find(&row)
            .unwrap_or_else(|| panic!("the first table should have the row {row}"));
        at += found;
    }
    for told in [
        "assumption, not a measurement",
        "clients that load every definition up front",
        "on demand pays less",
        "finding a tool adds a search step",
        "**Not measured.** How often a session has to compact",
        "cargo test --test context_space",
    ] {
        assert!(page.contains(told), "benchmark docs should say {told:?}");
    }
    assert!(
        page.contains(&format!("{} bytes", grouped(space.gateway_list_bytes))),
        "benchmark docs should state the measured size from public_claims.json"
    );
}

#[test]
fn benchmark_docs_label_the_first_request_model() {
    let claims = load_claims();
    let benchmarks = read_repo_file("docs/BENCHMARKS.md");
    let (gateway_tokens, savings_percent, savings_usd) = readme_savings_metrics(&claims);

    assert!(
        benchmarks.contains("schema-only"),
        "benchmark docs must label the first-request percentage as schema-only math"
    );
    assert!(
        benchmarks.contains(&format!("~{gateway_tokens} gateway tokens")),
        "benchmark docs should derive the gateway schema-token claim from public_claims.json"
    );
    assert!(
        benchmarks.contains(&format!("**{:.0}% smaller**", savings_percent.round())),
        "benchmark docs should derive the rounded schema reduction from public_claims.json"
    );
    assert!(
        benchmarks.contains(&format!("**${:.0} per 1K requests**", savings_usd.round())),
        "benchmark docs should derive the modeled request-cost delta from public_claims.json"
    );
    assert!(
        benchmarks.contains("honest_task_tokens"),
        "benchmark docs must name the extra-turn task-token model"
    );
    assert!(
        benchmarks.contains(&format!(
            "~{:.0}ms",
            claims.startup_benchmark.mean_ms.round()
        )),
        "benchmark docs should include the canonical rounded startup metric"
    );
}

#[test]
fn token_savings_benchmark_tracks_readme_meta_tool_surface() {
    let script = read_repo_file("benchmarks/token_savings.py");

    assert!(
        script.contains("public_claims.json"),
        "token benchmark should load the canonical public claims file"
    );
    assert!(
        script.contains("\"gateway_list_tools\""),
        "token benchmark must include gateway_list_tools so the published meta-tool count stays accurate"
    );
    assert!(
        script.contains("\"gateway_reload_config\""),
        "token benchmark should model the README benchmark's operational tool surface"
    );
    assert!(
        script.contains("len(GATEWAY_TOOLS)"),
        "token benchmark should derive the gateway tool count from the canonical tool list"
    );
    assert!(
        !script.contains("Only 4 gateway tools are registered"),
        "token benchmark should not describe the obsolete 4-tool deployment"
    );
    assert!(
        !script.contains("~95%+"),
        "token benchmark should not hard-code stale savings percentages"
    );
    assert!(
        !script.contains("always 3"),
        "token benchmark should not hard-code the obsolete 3-tool assumption"
    );
}

#[test]
fn public_surfaces_do_not_retain_obsolete_meta_mcp_claims() {
    for path in PUBLIC_CLAIM_SURFACES {
        let contents = read_repo_file(path);
        for phrase in BANNED_PUBLIC_PHRASES {
            assert!(
                !contents.contains(phrase),
                "{path} should not retain the obsolete public claim phrase {phrase:?}"
            );
        }
    }
}
