# MCP Gateway Benchmarks

## Context space

Connect as many tools as you like: the agent's context holds one small set of gateway
tools, and everything else is a search away. That leaves the window to the work.

| Tools connected | Tokens when the client loads every definition (modelled) | Share of a 200,000-token window | Tokens through the gateway (measured size, 4 bytes per token) | Share of the window |
|---:|---:|---:|---:|---:|
| 100 | 15,000 | 7.5% | 3,100 | 1.55% |
| 1,000 | 150,000 | 75% | 3,100 | 1.55% |
| 10,000 | 1,500,000 | 750% | 3,100 | 1.55% |

With 10,000 tools, a client that loads everything has no room left to work. Through the
gateway the same catalog is within reach and about 98% of the window stays free of tool
definitions.[^lookup]

- **Modelled:** 150 tokens for each tool, an assumption whose source is in the claims file
  below, for a client that loads every definition up front. A client that loads
  definitions on demand uses less.
- **Measured:** `tests/context_space.rs` runs the gateway in front of one stand-in server
  that lists 100, 1,000 and then 10,000 tools. It reads the tool list an administrator
  receives, the longest one: 12,287 bytes at most. The token figure is that size at four
  bytes per token, rounded up. At each size a search finds one named tool and a call reaches it.

The size test runs on macOS and Linux:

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
| Built-in capability YAMLs | 129 runnable (marketed as 120+) | `benchmarks/public_claims.json` + `find capabilities -name '*.yaml' -not -path '*/examples/*' \| wc -l` (130 files) minus the 1 `held_capabilities` in that file |
| Startup time | ~8ms | `hyperfine --shell=none --warmup 3 --runs 20 'target/release/mcp-gateway --help'` |
| Gateway tool list | ~3,100 tokens (measured size), with 100 to 10,000 tools connected | `cargo test --test context_space` |
| Model (schema-only), 11 gateway tools | 100 tools → ~3080 gateway tokens → 79% smaller | `python3 benchmarks/token_savings.py --scenario readme` |

## Startup Performance

```
$ hyperfine --shell=none --warmup 3 --runs 20 'target/release/mcp-gateway --help'

Benchmark: target/release/mcp-gateway --help
  Time (mean ± σ):       8.0 ms ±   1.2 ms
  Range (min … max):     5.4 ms …   9.7 ms
```

**Startup time: ~8ms** - Fast enough for CLI and server use.

## How the model works

```bash
python3 benchmarks/token_savings.py --scenario readme
python3 benchmarks/token_savings.py --scenario readme --json
```

Reference scenario assumptions:

- 100 direct tools at ~150 tokens each
- 11 Meta-MCP tools in the README benchmark scenario at ~280 tokens each
- 1,000 requests
- Claude Opus input pricing at $15 / million tokens

The base discovery quartet stays constant, and the README benchmark scenario adds kill/revive, disabled-capability listing, workflow state control, config reload and capability reload. Surfacing webhook status adds the 11th tool. Stats, cost report, playbooks and profile controls are not in the modelled surface: each is listed only where the configuration that backs it exists, and a deployment with all of them is served 17. The count is an admin caller's; a caller without admin standing is served five fewer, since webhook status reads every caller's traffic and is admin-only.

For the tool definitions of one request, that gives **~3080 gateway tokens**, **79% smaller** than loading all 100 definitions, or **$179 in modelled savings per 1,000 requests** at the stated input price. A whole task is modelled separately, by `honest_task_tokens` in the library.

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

[^lookup]: Finding a tool adds a search step. In a test on 2026-09-04 (`gpt-5.6-luna`, one short lookup among 50 to 500 tools, two stand-in tools with the gateway not running), searching first used more input tokens in all eight matched pairs, 1.2 to 16.1% on average by list length, and took one more turn. This test covered one short lookup and says nothing about context space. [Results](../benchmarks/results/mik-6977-live-agent-2026-09-04.json); repeat with `python3 benchmarks/live_agent_tool_selection.py --output-json /tmp/lookup.json`. Reading one server's tool list stops at 64 MiB, after 120 seconds, or when the server repeats a page marker; search then covers the part already read.