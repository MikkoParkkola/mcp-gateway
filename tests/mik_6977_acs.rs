// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-6977: honest task-token math and currently-checkable public claims.

use mcp_gateway::honest_task_tokens::{
    DEFAULT_EXTRA_TURNS, TOOL_COUNTS, schema_only_first_request, task_token_matrix, task_tokens,
};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

fn repo_file(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn readme() -> String {
    fs::read_to_string(repo_file("README.md")).expect("README.md")
}

fn read(path: &str) -> String {
    fs::read_to_string(repo_file(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The figures behind the context-space pages, from the claims file.
#[derive(Deserialize)]
struct Claims {
    readme_token_savings: TokenSavings,
    gateway_tool_list: GatewayToolList,
}

#[derive(Deserialize)]
struct TokenSavings {
    direct_tokens_per_tool: u64,
    gateway_tokens_per_tool: u64,
    gateway_tokens_per_tool_basis: PerToolBasis,
}

/// The measured list whose size the modelled tokens per gateway tool come from.
#[derive(Deserialize)]
struct PerToolBasis {
    tools: u64,
    bytes: u64,
}

/// The real `tools/list` answer of a released gateway in front of a stand-in
/// server, one size for each catalogue connected behind it.
#[derive(Deserialize)]
struct GatewayToolList {
    release: String,
    tools: u64,
    measured: Vec<MeasuredList>,
    bytes_per_token: u64,
}

#[derive(Deserialize)]
struct MeasuredList {
    connected_tools: u64,
    bytes: u64,
}

impl GatewayToolList {
    fn max_bytes(&self) -> u64 {
        let sizes = self.measured.iter().map(|list| list.bytes);
        sizes.max().expect("measured sizes")
    }

    /// Rounded up, so the published size is never below the measured one.
    fn published_tokens(&self) -> u64 {
        self.max_bytes()
            .div_ceil(self.bytes_per_token)
            .next_multiple_of(100)
    }
}

fn claims() -> Claims {
    serde_json::from_str(&read("benchmarks/public_claims.json")).expect("valid claims JSON")
}

/// `1500000` as `1,500,000`, the way the pages print it.
fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Share of the 200,000-token window the pages compare against, in percent.
#[allow(
    clippy::cast_precision_loss,
    reason = "token counts here are far below the integer precision limit of f64"
)]
fn window_share(tokens: u64) -> String {
    format!("{}%", (tokens * 100) as f64 / 200_000.0)
}

/// The benefit leads both pages, every figure follows from the claims file, and
/// each one says at the number whether it is modelled or measured.
#[test]
fn context_space_figures_follow_the_claims_file_and_name_their_kind() {
    let claims = claims();
    let per_tool = claims.readme_token_savings.direct_tokens_per_tool;
    let list = &claims.gateway_tool_list;
    let sizes: Vec<u64> = list.measured.iter().map(|m| m.connected_tools).collect();
    assert_eq!(sizes, [100, 1000, 10_000], "the three sizes the pages name");
    let gateway_tokens = list.published_tokens();
    let gateway = grouped(gateway_tokens);
    let readme = readme();
    let benchmarks = read("docs/BENCHMARKS.md");

    let first_section = benchmarks
        .split("\n## ")
        .nth(1)
        .expect("benchmark docs should have sections");
    assert!(
        first_section.starts_with("Context space"),
        "benchmark docs should open with the context the gateway leaves free"
    );
    for tools in sizes {
        let direct = tools * per_tool;
        let row = format!(
            "| {} | {} | {} | {gateway} | {} |",
            grouped(tools),
            grouped(direct),
            window_share(direct),
            window_share(gateway_tokens),
        );
        assert!(
            first_section.lines().any(|line| line == row),
            "context table should contain the derived row {row}"
        );
        let row = format!(
            "| **Context used, {} tools connected** | ~{} tokens (modelled) | ~{gateway} tokens (measured size) |",
            grouped(tools),
            grouped(direct)
        );
        assert!(
            readme.lines().any(|line| line == row),
            "README comparison should contain the derived row {row}"
        );
    }
    for heading in [
        "loads every definition (modelled)",
        "through the gateway (measured size, 4 bytes per token)",
    ] {
        assert!(
            first_section.contains(heading),
            "the context table must name the kind of number: {heading}"
        );
    }
}

/// The pages name the measured release and its size, and every copy of the
/// figure agrees with the claims file.
#[test]
fn every_copy_of_the_measured_list_size_follows_the_claims_file() {
    let claims = claims();
    let list = &claims.gateway_tool_list;
    let gateway = grouped(list.published_tokens());
    let basis = &claims.readme_token_savings.gateway_tokens_per_tool_basis;
    let tokens = basis.bytes.div_ceil(list.bytes_per_token);
    assert_eq!(
        tokens.div_ceil(basis.tools),
        claims.readme_token_savings.gateway_tokens_per_tool,
        "the modelled tokens per gateway tool come from the measured list"
    );

    let benchmarks = read("docs/BENCHMARKS.md");
    let unwrapped = benchmarks.split_whitespace().collect::<Vec<_>>().join(" ");
    let bytes = grouped(list.max_bytes());
    for fact in [
        format!("**Measured:** release {} on macOS", list.release),
        format!("{} tools and {bytes} bytes", list.tools),
    ] {
        assert!(
            unwrapped.contains(&fact),
            "benchmark docs should say: {fact}"
        );
    }
    let claim = format!(
        "| Gateway tool list, release {} | {} tools, ~{gateway} tokens (measured size), with 100 to 10,000 tools connected | `benchmarks/public_claims.json` |",
        list.release, list.tools
    );
    assert!(
        benchmarks.lines().any(|line| line == claim),
        "the claims table should contain the row {claim}"
    );
    let llms = read("llms.txt");
    let sent = format!(
        "release {} sends ~{gateway} tokens of tool definitions (measured size, {} bytes per token)",
        list.release, list.bytes_per_token
    );
    assert!(llms.contains(&sent), "llms.txt should say: {sent}");
    // Every printed copy is counted, so one that is changed alone is found.
    for (page, text, copies) in [
        ("README.md", readme(), 5),
        ("docs/BENCHMARKS.md", benchmarks, 1),
        ("llms.txt", llms, 1),
    ] {
        assert_eq!(
            text.matches(&format!("~{gateway}")).count(),
            copies,
            "{page} should print ~{gateway} {copies} time(s)"
        );
    }
}

#[test]
fn mik6977_bench_1_matrix_exists_and_can_lose() {
    assert_eq!(TOOL_COUNTS, [50, 100, 200, 500]);
    assert_eq!(DEFAULT_EXTRA_TURNS, 2);
    let rows = task_token_matrix(27_000);
    assert_eq!(rows.len(), 4);
    let lose = task_tokens(100, 2, 27_000);
    assert!(
        !lose.meta_wins(),
        "the task model must count host context again on the extra request"
    );
    let schema = schema_only_first_request(100);
    assert!(schema.meta_wins());
}

/// The schema-only figure is derived, not spelled: it has moved more
/// than once as the meta surface and its measured size changed, and a guard hard-coding the old string
/// would have gone on passing while checking a percentage the README no longer
/// prints.
#[test]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn mik6977_claim_1_readme_does_not_lead_with_the_unqualified_schema_only_figure() {
    let text = readme();
    let figure = format!(
        "{:.0}%",
        schema_only_first_request(100).savings_percent.round()
    );
    let lede = text.chars().take(900).collect::<String>();
    assert!(
        !lede.contains(&figure),
        "lede must not lead with the schema-only {figure} figure: {lede}"
    );
    if text.contains(&figure) {
        assert!(
            text.contains("schema-only") || text.contains("first-request model"),
            "README must label any {figure} math as schema-only / first-request"
        );
    }
    assert!(
        text.contains("(docs/BENCHMARKS.md)"),
        "README must link the page that carries the method and the measured extra turn"
    );
}

/// The cost of searching first is disclosed once, in the footnote that closes
/// the benchmark page, and the first table points to it. Its two figures come
/// from the checked-in result file and appear on no other public page.
#[test]
fn mik6977_claim_4_the_extra_turn_is_disclosed_in_one_closing_footnote() {
    let docs = read("docs/BENCHMARKS.md");
    let (body, footnote) = docs
        .trim_end()
        .rsplit_once('\n')
        .expect("benchmark docs have more than one line");
    assert!(
        footnote.starts_with("[^lookup]: "),
        "the benchmark page must close with the footnote: {footnote}"
    );
    assert!(
        body.contains("[^lookup]"),
        "the first table must point to the footnote"
    );
    let artifact: serde_json::Value = serde_json::from_str(&read(
        "benchmarks/results/mik-6977-live-agent-2026-09-04.json",
    ))
    .expect("valid live benchmark JSON");
    let trials = artifact["trials"].as_array().expect("trial rows");
    let field = |trial: &serde_json::Value, name: &str| trial[name].as_u64().expect("a count");
    let mut pairs = 0;
    for direct in trials.iter().filter(|trial| trial["mode"] == "direct") {
        let searched: Vec<_> = trials
            .iter()
            .filter(|trial| {
                trial["mode"] == "meta"
                    && trial["n_tools"] == direct["n_tools"]
                    && trial["trial"] == direct["trial"]
            })
            .collect();
        assert_eq!(searched.len(), 1, "each direct run has one matching run");
        assert!(field(searched[0], "input_tokens") > field(direct, "input_tokens"));
        assert_eq!(
            field(searched[0], "extra_turns"),
            field(direct, "extra_turns") + 1
        );
        pairs += 1;
    }
    assert_eq!(pairs, 8, "the footnote says eight matched pairs");
    let extra: Vec<f64> = artifact["summary"]
        .as_array()
        .expect("summary rows")
        .iter()
        .map(|row| {
            -row["measured_input_token_savings_percent"]
                .as_f64()
                .expect("measured input-token delta")
        })
        .collect();
    let least = extra.iter().copied().fold(f64::INFINITY, f64::min);
    let most = extra.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let result = format!("{least:.1} to {most:.1}% on average by list length");
    for fact in [
        "more input tokens in all eight matched pairs",
        result.as_str(),
        "one more turn",
        "the gateway not running",
        "nothing about context space",
        "This test covered one short lookup",
        "only the first page",
        "(../benchmarks/results/mik-6977-live-agent-2026-09-04.json)",
    ] {
        assert!(footnote.contains(fact), "the footnote must say: {fact}");
    }
    let (readme, llms) = (readme(), read("llms.txt"));
    for (page, text) in [
        ("the rest of the benchmark page", body),
        ("README.md", readme.as_str()),
        ("llms.txt", llms.as_str()),
    ] {
        assert!(
            !text.contains("more input tokens") && !text.contains(&format!("{most:.1}%")),
            "the old result belongs in the footnote, not in {page}"
        );
    }
}

#[test]
fn mik6977_claim_2_hash_pin_and_owasp_are_not_overclaimed() {
    let text = readme();
    let lower = text.to_lowercase();
    assert!(
        lower.contains("optional") && lower.contains("pin"),
        "README must say capability hash-pinning is optional"
    );
    assert!(
        !text.contains("OWASP_Agentic_AI-10%2F10_covered"),
        "README must not badge OWASP 10/10 as if certified"
    );
    assert!(
        lower.contains("self-assessed") || lower.contains("self-attested"),
        "OWASP coverage must be labelled self-assessed"
    );
    let show_hn = read("docs/show-hn.md").to_lowercase();
    assert!(
        show_hn.contains("unpinned files still load"),
        "Show HN must not imply every capability is hash-pinned"
    );
    let sovereign = read("docs/blog/sovereign-stack-2026-04.md");
    assert!(
        sovereign.contains("PolyForm Noncommercial by default")
            && sovereign.contains("separately licensed MIT core"),
        "the sovereign-stack post must state the runnable gateway's mixed license"
    );
}

#[test]
fn mik6977_bench_2_live_artifact_covers_the_matrix_and_can_lose() {
    let artifact: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(repo_file(
            "benchmarks/results/mik-6977-live-agent-2026-09-04.json",
        ))
        .expect("live benchmark artifact"),
    )
    .expect("valid live benchmark JSON");
    assert_eq!(artifact["schema_version"], "mik-6977.live-agent.v1");
    assert_eq!(
        artifact["method"]["system_under_test"],
        "isolated benchmark MCP server; the mcp-gateway binary is not in the request path"
    );
    assert!(
        artifact["method"]["meta_surface"]
            .as_str()
            .is_some_and(|surface| surface.contains("two synthetic tools"))
    );
    assert_eq!(
        artifact["method"]["catalog_sizes"],
        serde_json::json!([50, 100, 200, 500])
    );
    assert_eq!(artifact["trials"].as_array().map(Vec::len), Some(16));

    for trial in artifact["trials"].as_array().expect("trial rows") {
        assert_eq!(trial["process_exit"], 0);
        assert!(trial["input_tokens"].as_u64().is_some());
        assert!(trial["total_tokens"].as_u64().is_some());
        assert!(trial["latency_ms"].as_f64().is_some());
        assert!(trial["selection_correct"].as_bool().is_some());
        assert!(trial["task_success"].as_bool().is_some());
        assert!(trial["extra_turns"].as_u64().is_some());
        assert!(
            trial["turn_completed_events"]
                .as_u64()
                .is_some_and(|count| count > 0),
            "each trial must record the number of aggregated turn.completed events"
        );
        assert_eq!(trial["errors"].as_array().map(Vec::len), Some(0));
        let expected_tool = trial["expected_tool"].as_str().expect("expected tool");
        let expected_index = expected_tool.rsplit('_').next().expect("tool index");
        let expected_response = format!(
            "BENCH_OK_{}_n{}_t{}: evidence bundle {} retrieved",
            trial["mode"].as_str().expect("mode"),
            trial["n_tools"].as_u64().expect("tool count"),
            trial["trial"].as_u64().expect("trial number"),
            expected_index
        );
        let recomputed_success = trial["selection_correct"] == true
            && trial["process_exit"] == 0
            && trial["final_message"]
                .as_str()
                .is_some_and(|message| message.contains(&expected_response));
        assert_eq!(
            trial["task_success"], recomputed_success,
            "task success must be derived from the exact server response"
        );
    }

    let rows = artifact["summary"].as_array().expect("summary rows");
    assert_eq!(rows.len(), 4);
}

#[test]
fn mik6977_claim_3_compact_surfaces_match_the_canonical_tool_counts() {
    let llms = read("llms.txt");

    // Derived from the canonical claim rather than repeated as a literal. Four
    // surfaces quote this count and every one of them drifted the last time it
    // moved -- the benchmark reproducer refused to import, and three doc
    // surfaces advertised the superseded number for a week. A hand-maintained
    // literal here would have passed through all of it.
    let claims: serde_json::Value =
        serde_json::from_str(&read("benchmarks/public_claims.json")).expect("public_claims.json");
    let scenario_tools = claims["readme_token_savings"]["gateway_tools"]
        .as_u64()
        .expect("readme_token_savings.gateway_tools");
    let minimum_tools = claims["meta_tools"]["minimum"]
        .as_u64()
        .expect("meta_tools.minimum");

    let library_docs = read("src/lib.rs");
    assert!(library_docs.contains(&format!("{minimum_tools} tools minimum")));
    assert!(library_docs.contains(&format!(
        "{scenario_tools} in the README benchmark scenario"
    )));

    assert!(llms.contains(&format!("{scenario_tools} Meta-MCP tools in context")));
    assert!(llms.contains(&format!(
        "{scenario_tools} in the README benchmark scenario"
    )));
    assert!(read("docs/show-hn.md").contains(&format!("{scenario_tools} in the README scenario")));

    let benchmark_docs = read("docs/BENCHMARKS.md");
    assert!(benchmark_docs.contains("python3 benchmarks/live_agent_tool_selection.py"));
    let runner = read("benchmarks/live_agent_tool_selection.py");
    assert!(!runner.contains("from datetime import UTC"));
    let token_script = read("benchmarks/token_savings.py");
    assert!(token_script.contains("default=\"live\""));
    assert!(token_script.contains("--host-context-tokens-per-request"));
}
