// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Example demonstrating the Agent-UX Validator
//!
//! This example shows how to validate MCP tool definitions against
//! agent-UX best practices.
//!
//! Run with: `cargo run --example validator_demo`
//!
//! It uses the crate's internal library, which has no supported or stable
//! API (every crate-root item is `#[doc(hidden)]`); paths may change in any
//! release.

use mcp_gateway::protocol::Tool;
use mcp_gateway::validator::{AgentUxValidator, Severity};
use serde_json::{Value, json};

/// A tool as it appears on the wire: a name, an optional title, a description,
/// an input schema and an optional output schema.
fn tool(
    name: &str,
    title: Option<&str>,
    description: &str,
    input_schema: &Value,
    output_schema: Option<&Value>,
) -> Tool {
    serde_json::from_value(json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
    }))
    .expect("a valid tool definition")
}

#[allow(clippy::too_many_lines)]
fn main() {
    println!("\n╔══════════════════════════════════════════════════════════════╗");
    println!("║     MCP Server Design Validator - Agent-UX Compliance       ║");
    println!("╚══════════════════════════════════════════════════════════════╝\n");

    // Create validator
    let validator = AgentUxValidator::new();

    // Example 1: Good tool design
    let good_tool = tool(
        "github_search_issues",
        Some("GitHub Issue Search"),
        "Search and analyze GitHub issues using semantic search with filters. \
         Use this when you need to find relevant issues, bugs, or feature requests. \
         Returns a curated list of issues with relevance scores and key metadata.",
        &json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query string"
                },
                "repository": {
                    "type": "string",
                    "description": "Repository in format owner/repo"
                },
                "state": {
                    "type": "string",
                    "enum": ["open", "closed", "all"],
                    "description": "Filter by issue state"
                },
                "limit": {
                    "type": "number",
                    "description": "Maximum number of results (default: 10)"
                }
            },
            "required": ["query", "repository"]
        }),
        Some(&json!({
            "type": "object",
            "properties": {
                "issues": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                },
                "total_count": {
                    "type": "number"
                },
                "has_more": {
                    "type": "boolean"
                }
            }
        })),
    );

    // Example 2: Bad tool design (CRUD operation)
    let bad_tool = tool(
        "get_user",
        None,
        "Calls the API endpoint to retrieve user data",
        &json!({
            "type": "object",
            "properties": {
                "filter": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"}
                    }
                }
            }
        }),
        None,
    );

    // Example 3: Short description
    let short_desc_tool = tool(
        "search",
        None,
        "Search",
        &json!({
            "type": "object",
            "properties": {
                "q": {"type": "string"}
            }
        }),
        None,
    );

    // Validate all tools
    let tools = vec![good_tool, bad_tool, short_desc_tool];
    match validator.validate_tools(&tools) {
        Ok(report) => {
            println!("{}", report.format_text());

            // Show JSON output example
            println!("\n╔══════════════════════════════════════════════════════════════╗");
            println!("║ JSON OUTPUT (for programmatic use)                          ║");
            println!("╚══════════════════════════════════════════════════════════════╝\n");

            match serde_json::to_string_pretty(&report) {
                Ok(json) => println!("{json}"),
                Err(e) => eprintln!("Failed to serialize report: {e}"),
            }

            // Show score breakdown
            println!("\n╔══════════════════════════════════════════════════════════════╗");
            println!("║ SCORE BREAKDOWN                                              ║");
            println!("╚══════════════════════════════════════════════════════════════╝\n");

            for result in &report.results {
                let status = match result.severity {
                    Severity::Pass => "✓ PASS",
                    Severity::Info => "ℹ INFO",
                    Severity::Warn => "⚠ WARN",
                    Severity::Fail => "✗ FAIL",
                };
                println!(
                    "{:10} [{:6}] {:30} - {:.0}%",
                    status,
                    result.rule_code,
                    format!("{} ({})", result.rule_name, result.tool_name),
                    result.score * 100.0
                );
            }
        }
        Err(e) => {
            eprintln!("Validation failed: {e}");
        }
    }
}
