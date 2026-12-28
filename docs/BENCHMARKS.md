# MCP Gateway Benchmarks

## Context space

The gateway keeps the context window free for the work. A client that loads every tool
definition gives up more of its window with each server you connect. Through the gateway
it loads one small set of tools, and every connected tool stays within reach of a search.

| Tools connected | All definitions loaded by the client (modeled) | Share of a 200,000-token window | Through the gateway (measured) | Share of the window |
|---:|---:|---:|---:|---:|
| 100 | 15,000 tokens | 7.5% | ~{{TOKENS}} tokens | {{SHARE}}% |
| 1,000 | 150,000 tokens | 75.0% | ~{{TOKENS}} tokens | {{SHARE}}% |
| 10,000 | 1,500,000 tokens | 7.5 times the window | ~{{TOKENS}} tokens | {{SHARE}}% |

**The price:** finding a tool adds a search step before the call.

- **Modeled side.** 150 tokens per tool is an assumption, not a measurement; its source is
  in the claims file below. It describes clients that load every definition up front. A
  client that loads definitions on demand pays less.
- **Measured side.** `tests/context_space.rs` starts the gateway in front of a stand-in
  server with 100, 1,000 and 10,000 tools and reads the tool list a client receives as
  administrator, who sees the most tools: {{BYTES}} bytes of definitions, the same at all
  three sizes except for the digits of the tool count it states. At each size a search
  finds one named tool and a call reaches it. Tokens are estimated at four bytes each.
- **Not measured.** How often a session has to compact, and how many tokens it uses in
  total.

```bash
cargo test --test context_space -- --nocapture
```

## Where the numbers live

Public quantitative claims are tracked in [benchmarks/public_claims.json](../benchmarks/public_claims.json) and validated in CI by `tests/public_claims_validation.rs`.

## Build Information

| Metric | Value |
|--------|-------|
| Rust Version | 1.95+ (Edition 2024) |
| Binary Size | ~12-13 MB (release, stripped) |
| Source / test counts | Intentionally not hard-coded here |

## Canonical Public Claims

| Claim | Value | Source |
|------|-------|--------|
| Meta-tools exposed to the AI | 9 minimum / 11 README benchmark | `benchmarks/public_claims.json` |
| Built-in capability YAMLs | 141 runnable (marketed as 140+) | `benchmarks/public_claims.json` + `find capabilities -name '*.yaml' -not -path '*/examples/*' \| wc -l` (142 files) minus the 1 `held_capabilities` in that file |
| Startup time | ~8ms | `hyperfine --shell=none --warmup 3 --runs 20 'target/release/mcp-gateway --help'` |
| Tool definitions through the gateway | {{BYTES}} bytes at 100, 1,000 and 10,000 connected tools | `cargo test --test context_space` |
| One short lookup, start to finish | no measured saving; see [the note at the end](#an-older-test-one-short-lookup) | `benchmarks/results/mik-6977-live-agent-2026-09-04.json` |
| Schema-only model | 100 tools → ~1100 gateway schema tokens → 93% smaller first request; not completed-task cost | `python3 benchmarks/token_savings.py --scenario readme` |

## Startup Performance

```
$ hyperfine --shell=none --warmup 3 --runs 20 'target/release/mcp-gateway --help'

Benchmark: target/release/mcp-gateway --help
  Time (mean ± σ):       8.0 ms ±   1.2 ms
  Range (min … max):     5.4 ms …   9.7 ms
```

**Startup time: ~8ms** - Fast enough for CLI and server use.

## Schema-only first-request model

```bash
python3 benchmarks/token_savings.py --scenario readme
python3 benchmarks/token_savings.py --scenario readme --json
```

Reference scenario assumptions:

- 100 direct tools at ~150 tokens each
- 11 Meta-MCP tools in the README benchmark scenario at ~100 tokens each
- 1,000 requests
- Claude Opus input pricing at $15 / million tokens

The base discovery quartet stays constant, and the README benchmark scenario adds kill/revive, disabled-capability listing, workflow state control, config reload and capability reload. Surfacing webhook status adds the 11th tool. Stats, cost report, playbooks and profile controls are not in the modelled surface: each is listed only where the configuration that backs it exists, and a deployment with all of them is served 17. The count is an admin caller's; a caller without admin standing is served five fewer, since webhook status reads every caller's traffic and is admin-only.

This yields the schema-only first-request numbers: **~1100 gateway tokens** and **93% smaller**, with a modeled **$209 per 1K requests**. It is not a completed-task saving. Discovery turns (`gateway_search_tools` then `gateway_invoke`) reload the host context and Meta-MCP surface while carrying earlier responses forward.

At 50–100 tools, the direct-path observations imply roughly 24,900–27,500 non-schema host tokens per request. Using 27,000 puts the simple crossover near 107 tools: schema savings must cover both the extra request's host context and its carried discovery output. Catalog compaction invalidates the extrapolation above that boundary.

The in-tree `honest_task_tokens` model therefore requires an explicit host-context size. Its discovery fixture is a synthetic L0 lower bound with the exact `build_search_response` envelope, not a production capture. Run `python3 benchmarks/token_savings.py` to see the checked-in live result, including selection, task completion, latency, turns, and task tokens.

## Memory Usage

TBD - Run under production load

## Request Latency

Workload-dependent. Use your real backend mix for end-to-end latency measurements; synthetic single-number claims are intentionally avoided here.

## Comparison

| Gateway | Startup | Binary Size | Language |
|---------|---------|-------------|----------|
| mcp-gateway | ~8ms | ~12MB | Rust |
| (Node.js equiv) | ~100ms | N/A | TypeScript |

## Running Benchmarks

```bash
# Build release
cargo build --release

# Startup time
hyperfine --shell=none --warmup 3 'target/release/mcp-gateway --help'

# README token-savings scenario
python3 benchmarks/token_savings.py --scenario readme

# Size of the tool list at 100, 1,000 and 10,000 connected tools
cargo test --test context_space -- --nocapture

# Code stats
scc . --exclude-dir target --exclude-dir .git
```

## An older test: one short lookup

On 2026-09-04, Codex with `gpt-5.6-luna` fetched one exact item from generated lists of
50 to 500 tools, once with every tool listed and once with only a search tool and a call
tool. Both ways found the right tool in all eight pairs. The search way used more input
tokens in every pair and took one more turn, so there is no measured saving on a task
this short:

| Tools | Input tokens saved by searching, mean |
|---:|---:|
| 50 | -16.11% |
| 100 | -12.35% |
| 200 | -1.22% |
| 500 | -1.40% |

It does not answer the context question at the top of this page:

- The gateway was not running. A test server offered two stand-in tools instead.
- Direct mean total task tokens grew from 70,165 to 79,974 between 50 and 100 tools and
  then stayed level, because the client shortened the longer lists itself.
- One lookup ends long before a context window fills up. The test counts the tokens of a
  whole task, not the room left for the work.

It used one model and two trials per size, so it says little about other models or longer
work. Every trial is in
[the result file](../benchmarks/results/mik-6977-live-agent-2026-09-04.json); to repeat it:

```bash
python3 benchmarks/live_agent_tool_selection.py \
  --sizes 50,100,200,500 --trials 2 --jobs 4 \
  --output-json /tmp/one-short-lookup.json
```
