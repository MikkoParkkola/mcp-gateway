// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7845: the shipped search and Sentry capabilities render the request the
//! upstream documents and accept the responses it really sends.

use serde_json::{Value, json};

use super::super::CapabilityExecutor;
use crate::capability::{
    CapabilityDefinition, definition::ProviderConfig, parse_capability, validate_arguments,
    validate_output,
};

fn shipped(relative: &str) -> CapabilityDefinition {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    let yaml = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{relative}: {e}"));
    parse_capability(&yaml).unwrap_or_else(|e| panic!("{relative}: {e}"))
}

fn provider(cap: &CapabilityDefinition) -> &ProviderConfig {
    cap.primary_provider().expect("a primary provider")
}

fn accepts(cap: &CapabilityDefinition, response: &Value) {
    let verdict = validate_output(response, &cap.schema.output);
    assert!(
        verdict.is_valid(),
        "{}: a real response warns: {}",
        cap.name,
        verdict.format_output_error(&cap.schema.output)
    );
    // And what the caller then receives still holds every field upstream sent.
    assert_eq!(
        &verdict.coerced, response,
        "{}: the validated output lost fields",
        cap.name
    );
}

#[test]
fn sentry_list_issues_sends_the_documented_page_size_parameter() {
    let cap = shipped("capabilities/observability/sentry_list_issues.yaml");
    let render = |args: Value| rendered(&cap, &args).1;
    let find = |pairs: &[(String, String)], name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };

    let named = render(json!({ "organization": "acme", "limit": 10 }));
    assert_eq!(find(&named, "limit").as_deref(), Some("10"), "{named:?}");
    assert_eq!(
        find(&named, "per_page"),
        None,
        "an undocumented parameter: {named:?}"
    );

    // Left out, the page size is the one the schema advertises, not Sentry's own.
    let omitted = render(json!({ "organization": "acme" }));
    assert_eq!(
        find(&omitted, "limit").as_deref(),
        Some("25"),
        "{omitted:?}"
    );
    assert_eq!(find(&omitted, "per_page"), None, "{omitted:?}");

    let args = json!({ "organization": "acme", "limit": 10 });
    assert!(validate_arguments(&args, &cap.schema.input).is_valid());
}

#[test]
fn sentry_list_issues_accepts_the_array_the_api_returns() {
    let cap = shipped("capabilities/observability/sentry_list_issues.yaml");
    // The API answers with a bare array, and the schema says so.
    assert_eq!(cap.schema.output["type"], "array");
    assert_eq!(cap.schema.output["items"]["additionalProperties"], true);
    accepts(
        &cap,
        &json!([{
            "id": "4815162342", "shortId": "WEB-1A", "title": "TypeError", "level": "error",
            "count": "12", "userCount": 3, "firstSeen": "2026-10-01T00:00:00Z",
            "project": { "id": "1", "slug": "web" }, "permalink": "https://sentry.io/x"
        }]),
    );
}

#[test]
fn sentry_get_issue_takes_the_id_as_a_string() {
    let cap = shipped("capabilities/observability/sentry_get_issue.yaml");
    for id in ["4815162342", "99999999999999999999999"] {
        let args = json!({ "organization": "acme", "issue_id": id });
        let verdict = validate_arguments(&args, &cap.schema.input);
        assert!(
            verdict.is_valid(),
            "{id}: {}",
            verdict.format_error(&cap.schema.input)
        );
        // The ID reaches the URL digit for digit, however long.
        let url = CapabilityExecutor::new()
            .build_url(&provider(&cap).config, &args)
            .unwrap();
        assert_eq!(
            url,
            format!("https://sentry.io/api/0/organizations/acme/issues/{id}/")
        );
    }
}

#[test]
fn sentry_setup_text_names_only_the_scope_the_calls_need() {
    for file in ["sentry_get_issue", "sentry_list_issues"] {
        let cap = shipped(&format!("capabilities/observability/{file}.yaml"));
        let text = cap.auth.description.clone();
        assert!(text.contains("event:read"), "{file}: {text}");
        assert!(
            !text.contains("org:read"),
            "{file} asks for an unneeded scope: {text}"
        );
    }
}

#[test]
fn tavily_search_accepts_extra_fields_and_a_null_answer() {
    let cap = shipped("capabilities/search/tavily_search.yaml");
    accepts(
        &cap,
        &json!({
            "query": "mcp", "answer": null, "images": [], "follow_up_questions": null,
            "results": [{ "title": "t", "url": "https://x", "content": "c", "score": 0.9 }],
            "response_time": 1.2, "request_id": "r-1"
        }),
    );
    accepts(&cap, &json!({ "answer": "text", "results": [] }));
}

#[test]
fn tavily_extract_accepts_the_usage_and_request_fields() {
    accepts(
        &shipped("capabilities/search/tavily_extract.yaml"),
        &json!({
            "results": [{ "url": "https://x", "raw_content": "c", "images": [] }],
            "failed_results": [], "response_time": 0.1, "usage": { "credits": 1 },
            "request_id": "r-2"
        }),
    );
}

#[test]
fn brave_web_search_accepts_the_extra_sections() {
    accepts(
        &shipped("capabilities/search/brave_web_search.yaml"),
        &json!({
            "type": "search", "query": { "original": "mcp" }, "mixed": { "type": "mixed" },
            "web": { "results": [] }, "videos": { "results": [] }
        }),
    );
}

#[test]
fn brave_news_search_accepts_the_type_and_query_fields() {
    accepts(
        &shipped("capabilities/search/brave_news_search.yaml"),
        &json!({ "type": "news", "query": { "original": "mcp" }, "results": [] }),
    );
}

/// MIK-7943 finding 5: Sentry issue IDs start at 1, so a zero or a leading
/// zero never goes upstream.
#[test]
fn sentry_get_issue_refuses_a_zero_id() {
    let cap = shipped("capabilities/observability/sentry_get_issue.yaml");
    for id in ["0", "007"] {
        let args = json!({ "organization": "acme", "issue_id": id });
        let verdict = validate_arguments(&args, &cap.schema.input);
        assert!(!verdict.is_valid(), "{id} accepted");
    }
}

/// What the executor sends for a REST capability: the URL, the query pairs
/// and the JSON body, built by the same steps `execute_rest` takes (static
/// params merged, URL defaults applied, then each part substituted).
fn rendered(cap: &CapabilityDefinition, args: &Value) -> (String, Vec<(String, String)>, Value) {
    let config = &provider(cap).config;
    let merged = config.merge_with_static_params(args);
    let params = super::with_url_defaults(config, &cap.schema.input, merged.as_ref());
    let executor = CapabilityExecutor::new();
    let url = executor
        .build_url_for(config, &cap.schema.input, &params)
        .unwrap();
    let mut query = executor.substitute_params(&config.params, &params).unwrap();
    query.sort();
    let body = config.body.as_ref().map_or(Value::Null, |template| {
        executor
            .substitute_value(template, &params, super::KeptNulls::None)
            .unwrap()
    });
    (url, query, body)
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut pairs: Vec<_> = expected
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    pairs.sort();
    pairs
}

/// MIK-7850.TESTS.1: each #2721 capability renders the request its upstream
/// documents, with every argument given and with only the required one.
#[test]
fn tavily_search_posts_the_documented_body() {
    let cap = shipped("capabilities/search/tavily_search.yaml");
    assert_eq!(provider(&cap).config.method, "POST");
    let args = json!({
        "query": "mcp", "max_results": 3, "search_depth": "advanced",
        "topic": "news", "include_answer": true
    });
    let (url, query, body) = rendered(&cap, &args);
    assert_eq!(url, "https://api.tavily.com/search");
    assert!(query.is_empty(), "{query:?}");
    assert_eq!(body, args, "every argument goes in the body, typed");

    let (_, _, body) = rendered(&cap, &json!({ "query": "mcp" }));
    assert_eq!(
        body,
        json!({ "query": "mcp", "max_results": 5 }),
        "only the static page size joins an omitted argument"
    );
}

#[test]
fn tavily_extract_posts_the_url_list() {
    let cap = shipped("capabilities/search/tavily_extract.yaml");
    assert_eq!(provider(&cap).config.method, "POST");
    let args =
        json!({ "urls": ["https://a.example", "https://b.example"], "extract_depth": "advanced" });
    let (url, query, body) = rendered(&cap, &args);
    assert_eq!(url, "https://api.tavily.com/extract");
    assert!(query.is_empty(), "{query:?}");
    assert_eq!(body, args, "the URL list stays an array");

    let (_, _, body) = rendered(&cap, &json!({ "urls": ["https://a.example"] }));
    assert_eq!(body, json!({ "urls": ["https://a.example"] }));
}

#[test]
fn firecrawl_search_posts_query_and_limit() {
    let cap = shipped("capabilities/search/firecrawl_search.yaml");
    assert_eq!(provider(&cap).config.method, "POST");
    let (url, query, body) = rendered(&cap, &json!({ "query": "mcp", "limit": 2 }));
    assert_eq!(url, "https://api.firecrawl.dev/v2/search");
    assert!(query.is_empty(), "{query:?}");
    assert_eq!(body, json!({ "query": "mcp", "limit": 2 }));

    let (_, _, body) = rendered(&cap, &json!({ "query": "mcp" }));
    assert_eq!(body, json!({ "query": "mcp", "limit": 5 }));
}

#[test]
fn firecrawl_scrape_posts_markdown_format_and_main_content_flag() {
    let cap = shipped("capabilities/search/firecrawl_scrape.yaml");
    assert_eq!(provider(&cap).config.method, "POST");
    let (url, query, body) = rendered(
        &cap,
        &json!({ "url": "https://a.example", "only_main_content": false }),
    );
    assert_eq!(url, "https://api.firecrawl.dev/v2/scrape");
    assert!(query.is_empty(), "{query:?}");
    assert_eq!(
        body,
        json!({ "url": "https://a.example", "formats": ["markdown"], "onlyMainContent": false }),
        "the snake_case argument goes out under Firecrawl's camelCase name"
    );

    let (_, _, body) = rendered(&cap, &json!({ "url": "https://a.example" }));
    assert_eq!(
        body,
        json!({ "url": "https://a.example", "formats": ["markdown"] })
    );
}

#[test]
fn brave_web_search_sends_the_documented_query_parameters() {
    let cap = shipped("capabilities/search/brave_web_search.yaml");
    assert_eq!(provider(&cap).config.method, "GET");
    let (url, query, body) = rendered(
        &cap,
        &json!({ "q": "mcp", "count": 3, "country": "fi", "freshness": "pw" }),
    );
    assert_eq!(url, "https://api.search.brave.com/res/v1/web/search");
    assert_eq!(
        query,
        pairs(&[
            ("q", "mcp"),
            ("count", "3"),
            ("country", "fi"),
            ("freshness", "pw")
        ])
    );
    assert_eq!(body, Value::Null, "a GET sends no body");

    let (_, query, _) = rendered(&cap, &json!({ "q": "mcp" }));
    assert_eq!(query, pairs(&[("q", "mcp"), ("count", "10")]));
}

#[test]
fn brave_news_search_sends_the_documented_query_parameters() {
    let cap = shipped("capabilities/search/brave_news_search.yaml");
    assert_eq!(provider(&cap).config.method, "GET");
    let (url, query, body) = rendered(&cap, &json!({ "q": "mcp", "count": 4, "freshness": "pd" }));
    assert_eq!(url, "https://api.search.brave.com/res/v1/news/search");
    assert_eq!(
        query,
        pairs(&[("q", "mcp"), ("count", "4"), ("freshness", "pd")])
    );
    assert_eq!(body, Value::Null, "a GET sends no body");

    let (_, query, _) = rendered(&cap, &json!({ "q": "mcp" }));
    assert_eq!(query, pairs(&[("q", "mcp"), ("count", "10")]));
}

#[test]
fn slack_post_message_sends_the_thread_and_the_rich_parts() {
    let cap = shipped("capabilities/communication/slack_post_message.yaml");
    let args = json!({
        "channel": "C1", "text": "t", "thread_ts": "1629839400.000200", "unfurl_links": false,
        "unfurl_media": false, "blocks": [{ "type": "divider" }], "attachments": [{ "text": "a" }]
    });
    assert_eq!(rendered(&cap, &args).2, args, "every argument, typed");
    let few = json!({ "channel": "C1", "text": "t" });
    assert_eq!(rendered(&cap, &few).2, few);
}

/// The parent's kind is a key, and icon and cover are objects around one
/// input: each is sent whole, or not at all.
#[test]
fn notion_create_page_sends_the_parent_the_text_and_the_looks() {
    let cap = shipped("capabilities/productivity/notion_create_page.yaml");
    let title = json!({
        "title": { "title": [{ "text": { "content": "T" } }] }, "Status": { "select": { "name": "New" } }
    });
    let all = json!({
        "parent_id": "p1", "parent_type": "database_id", "properties": title, "content": "# Hi\n\nyou",
        "icon_emoji": "🚀", "cover_url": "https://a.example/c.png"
    });
    assert_eq!(
        rendered(&cap, &all).2,
        json!({
            "parent": { "database_id": "p1" }, "properties": title, "markdown": "# Hi\n\nyou",
            "icon": { "type": "emoji", "emoji": "🚀" },
            "cover": { "type": "external", "external": { "url": "https://a.example/c.png" } }
        })
    );
    assert_eq!(
        rendered(&cap, &json!({ "parent_id": "p1", "properties": title })).2,
        json!({ "parent": { "page_id": "p1" }, "properties": title })
    );
}

#[test]
fn notion_search_sends_the_filter_the_order_and_the_page() {
    let cap = shipped("capabilities/productivity/notion_search.yaml");
    let args = json!({
        "query": "q", "filter": { "property": "object", "value": "page" }, "page_size": 5,
        "sort": { "direction": "ascending", "timestamp": "last_edited_time" }, "start_cursor": "c"
    });
    assert_eq!(rendered(&cap, &args).2, args);
}

#[test]
fn linear_search_issues_sends_the_page() {
    let cap = shipped("capabilities/linear/linear_search_issues.yaml");
    let args = json!({ "query": "q", "first": 5, "after": "c" });
    assert_eq!(
        rendered(&cap, &args).2["variables"],
        json!({ "term": "q", "first": 5, "after": "c" })
    );
    assert_eq!(
        rendered(&cap, &json!({ "query": "q" })).2["variables"],
        json!({ "term": "q" })
    );
    // The cursor `after` takes is declared in the answer.
    assert!(cap.schema.output["properties"]["pageInfo"].is_object());
}

/// A tool that returns Google's `nextPageToken` also takes it.
#[test]
fn google_tools_take_the_page_token_they_return() {
    for (tool, mut args) in [
        ("calendar_list_events", json!({})),
        ("gmail_search", json!({ "query": "q" })),
        ("youtube_search", json!({ "query": "q" })),
    ] {
        let cap = shipped(&format!("capabilities/google/{tool}.yaml"));
        let token = |query: &[(String, String)]| {
            let found = query.iter().find(|(name, _)| name == "pageToken");
            found.map(|(_, value)| value.clone())
        };
        assert_eq!(token(&rendered(&cap, &args).1), None, "{tool}");
        args["page_token"] = json!("t");
        assert!(
            validate_arguments(&args, &cap.schema.input).is_valid(),
            "{tool}"
        );
        assert_eq!(
            token(&rendered(&cap, &args).1).as_deref(),
            Some("t"),
            "{tool}"
        );
    }
}

#[test]
fn stripe_list_charges_sends_the_creation_range() {
    let cap = shipped("capabilities/finance/stripe_list_charges.yaml");
    let (_, query, _) = rendered(&cap, &json!({ "created_gte": 1, "created_lte": 2 }));
    assert_eq!(
        query,
        pairs(&[
            ("created[gte]", "1"),
            ("created[lte]", "2"),
            ("limit", "10")
        ])
    );
}

#[test]
fn jira_search_sends_the_fields_and_the_page() {
    let cap = shipped("capabilities/productivity/jira_search.yaml");
    let args = json!({
        "jql": "project = A", "maxResults": 5, "nextPageToken": "n", "fields": ["summary"]
    });
    let (url, _, body) = rendered(&cap, &args);
    assert!(url.ends_with("/rest/api/3/search/jql"), "{url}");
    assert_eq!(body, args);
    assert_eq!(
        rendered(&cap, &json!({ "jql": "project = A" })).2,
        json!({
            "jql": "project = A", "maxResults": 20,
            "fields": ["summary", "status", "assignee", "priority", "created"]
        })
    );
}

#[test]
fn ecb_exchange_rates_asks_for_the_currency_and_the_day() {
    let cap = shipped("capabilities/finance/ecb_exchange_rates.yaml");
    let base = "https://data-api.ecb.europa.eu/service/data/EXR";
    let (url, query, _) = rendered(
        &cap,
        &json!({ "currency": "USD+GBP", "date": "2024-01-15" }),
    );
    assert_eq!(url, format!("{base}/D.USD%2BGBP.EUR.SP00.A"));
    assert!(query.contains(&("endPeriod".to_owned(), "2024-01-15".to_owned())));
    let (url, query, _) = rendered(&cap, &json!({}));
    assert_eq!(url, format!("{base}/D..EUR.SP00.A"), "every currency");
    assert!(!query.iter().any(|(k, _)| k == "endPeriod"), "{query:?}");
}

/// Google reads `dateTime` and `timeZone`; the shipped file offered names it
/// does not know, so no timed event could be created.
#[test]
fn calendar_create_event_offers_the_names_google_reads() {
    let cap = shipped("capabilities/google/calendar_create_event.yaml");
    for end in ["start", "end"] {
        let time = &cap.schema.input["properties"][end]["properties"];
        assert!(time.get("dateTime").is_some(), "{end}: {time}");
        assert!(time.get("timeZone").is_some(), "{end}: {time}");
    }
    let args = json!({
        "calendar_id": "primary", "summary": "a",
        "start": { "dateTime": "2026-01-01T10:00:00Z" }, "end": { "dateTime": "2026-01-01T11:00:00Z" },
        "conference_data": { "createRequest": { "requestId": "r" } }
    });
    let (_, query, body) = rendered(&cap, &args);
    assert_eq!(body["start"], args["start"]);
    assert_eq!(body["conferenceData"], args["conference_data"]);
    assert_eq!(query, pairs(&[("conferenceDataVersion", "1")]));
}

#[test]
fn calendar_free_slots_names_each_calendar_as_an_object() {
    let cap = shipped("capabilities/google/calendar_free_slots.yaml");
    let property = &cap.schema.input["properties"]["calendar_ids"];
    assert_eq!(property["items"]["type"], "object");
    assert_eq!(property["default"], json!([{ "id": "primary" }]));
    let args = json!({ "time_min": "a", "time_max": "b", "calendar_ids": [{ "id": "x" }] });
    assert_eq!(rendered(&cap, &args).2["items"], json!([{ "id": "x" }]));
}

/// `HeyGen` ended its v1 and v2 addresses; v3 reads the key from `x-api-key`.
#[test]
fn heygen_tools_use_the_v3_addresses_and_the_key_header() {
    let base = "https://api.heygen.com/v3";
    let clip = json!({ "avatar_id": "a", "script": "hi" });
    for (name, args, address) in [
        ("avatar_list", json!({}), "avatars/looks"),
        ("voice_list", json!({}), "models/audio/voices"),
        (
            "video_agent_create",
            json!({ "prompt": "p" }),
            "video-agents",
        ),
        ("video_create", clip.clone(), "videos"),
        ("video_get", json!({ "video_id": "v" }), "videos/v"),
    ] {
        let cap = shipped(&format!("capabilities/media/{name}.yaml"));
        assert_eq!(cap.auth.header.as_deref(), Some("x-api-key"), "{name}");
        assert_eq!(rendered(&cap, &args).0, format!("{base}/{address}"));
    }
    let cap = shipped("capabilities/media/video_create.yaml");
    assert_eq!(
        rendered(&cap, &clip).2,
        json!({ "type": "avatar", "avatar_id": "a", "script": "hi" })
    );
}

#[test]
fn box_extract_sends_the_file_and_the_fields() {
    let cap = shipped("capabilities/productivity/box_extract.yaml");
    let args = json!({
        "items": [{ "id": "1", "type": "file" }], "fields": [{ "key": "total", "type": "float" }]
    });
    let (url, _, body) = rendered(&cap, &args);
    assert_eq!(url, "https://api.box.com/2.0/ai/extract_structured");
    assert_eq!(body, args);
}

/// Cloudflare deprecated `/workers/scripts`; its successor sends 10 by default.
#[test]
fn cloudflare_list_workers_asks_the_current_address_for_a_full_page() {
    let cap = shipped("capabilities/infrastructure/cloudflare_list_workers.yaml");
    let (url, query, _) = rendered(&cap, &json!({ "account_id": "a" }));
    assert_eq!(
        url,
        "https://api.cloudflare.com/client/v4/accounts/a/workers/workers"
    );
    assert_eq!(query, pairs(&[("per_page", "100")]));
    let args = json!({ "account_id": "a", "page": 2, "per_page": 5 });
    let (_, query, _) = rendered(&cap, &args);
    assert_eq!(query, pairs(&[("page", "2"), ("per_page", "5")]));
}

/// MIK-7850.TESTS.1: the response shapes not covered above.
#[test]
fn firecrawl_search_accepts_the_v2_response() {
    accepts(
        &shipped("capabilities/search/firecrawl_search.yaml"),
        &json!({
            "success": true,
            "data": { "web": [{ "url": "https://a.example", "title": "t", "description": "d", "position": 1 }] },
            "creditsUsed": 2, "id": "s-1"
        }),
    );
}

#[test]
fn firecrawl_scrape_accepts_the_v2_response() {
    accepts(
        &shipped("capabilities/search/firecrawl_scrape.yaml"),
        &json!({
            "success": true,
            "data": {
                "markdown": "# A", "metadata": { "title": "A", "sourceURL": "https://a.example", "statusCode": 200 }
            }
        }),
    );
}

#[test]
fn sentry_get_issue_accepts_the_issue_object() {
    accepts(
        &shipped("capabilities/observability/sentry_get_issue.yaml"),
        &json!({
            "id": "4815162342", "shortId": "WEB-1A", "title": "TypeError", "culprit": "app.js",
            "level": "error", "status": "unresolved", "count": "12", "userCount": 3,
            "firstSeen": "2026-10-01T00:00:00Z", "lastSeen": "2026-10-02T00:00:00Z",
            "project": { "id": "1", "slug": "web" }, "permalink": "https://sentry.io/x"
        }),
    );
}
