// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::dashboard::{compute_error_rate, esc, format_uptime};
use super::*;

// ── DashboardState helpers ──────────────────────────────────────────

fn healthy_backend(name: &str, tool_count: usize, latency_ms: Option<u64>) -> BackendHealth {
    BackendHealth {
        name: name.to_string(),
        status: HealthStatus::Healthy,
        latency_ms,
        error_rate: 0.0,
        tool_count,
    }
}

fn degraded_backend(name: &str) -> BackendHealth {
    BackendHealth {
        name: name.to_string(),
        status: HealthStatus::Degraded,
        latency_ms: Some(500),
        error_rate: 0.3,
        tool_count: 2,
    }
}

fn down_backend(name: &str) -> BackendHealth {
    BackendHealth {
        name: name.to_string(),
        status: HealthStatus::Down,
        latency_ms: None,
        error_rate: 1.0,
        tool_count: 0,
    }
}

fn default_state<'a>(backends: Vec<BackendHealth>) -> DashboardState<'a> {
    DashboardState {
        backends,
        session_summary: SessionSummary {
            active_sessions: 3,
            total_calls: 42,
            avg_latency_ms: Some(80),
        },
        tool_counts: vec![],
        cache_stats: CacheStats {
            hit_rate: 0.75,
            total_hits: 300,
            total_misses: 100,
        },
        uptime_secs: 3661,
        version: env!("CARGO_PKG_VERSION"),
    }
}

// ── HealthStatus ────────────────────────────────────────────────

#[test]
fn health_status_css_class() {
    assert_eq!(HealthStatus::Healthy.css_class(), "healthy");
    assert_eq!(HealthStatus::Degraded.css_class(), "degraded");
    assert_eq!(HealthStatus::Down.css_class(), "down");
}

#[test]
fn health_status_label() {
    assert_eq!(HealthStatus::Healthy.label(), "Healthy");
    assert_eq!(HealthStatus::Degraded.label(), "Degraded");
    assert_eq!(HealthStatus::Down.label(), "Down");
}

// ── compute_error_rate ──────────────────────────────────────────

#[test]
fn error_rate_zero_when_no_calls() {
    let rate = compute_error_rate(0, 0);
    assert!(rate.abs() < f64::EPSILON);
}

#[test]
fn error_rate_zero_when_all_success() {
    let rate = compute_error_rate(100, 0);
    assert!(rate.abs() < f64::EPSILON);
}

#[test]
fn error_rate_one_when_all_failure() {
    let rate = compute_error_rate(0, 50);
    assert!((rate - 1.0).abs() < f64::EPSILON);
}

#[test]
fn error_rate_partial() {
    let rate = compute_error_rate(75, 25);
    assert!((rate - 0.25).abs() < 1e-9);
}

// ── format_uptime ───────────────────────────────────────────────

#[test]
fn format_uptime_seconds() {
    assert_eq!(format_uptime(45), "0m 45s");
}

#[test]
fn format_uptime_minutes() {
    assert_eq!(format_uptime(130), "2m 10s");
}

#[test]
fn format_uptime_hours() {
    assert_eq!(format_uptime(3661), "1h 1m");
}

#[test]
fn format_uptime_days() {
    assert_eq!(format_uptime(90_000), "1d 1h");
}

// ── esc ─────────────────────────────────────────────────────────

#[test]
fn esc_replaces_html_specials() {
    assert_eq!(esc("<script>"), "&lt;script&gt;");
    assert_eq!(esc("a & b"), "a &amp; b");
    assert_eq!(esc(r#"say "hi""#), "say &quot;hi&quot;");
    assert_eq!(esc("it's"), "it&#x27;s");
}

#[test]
fn esc_passthrough_plain_text() {
    let plain = "hello world 123";
    assert_eq!(esc(plain), plain);
}

// ── DashboardRenderer ───────────────────────────────────────────

#[test]
fn render_contains_doctype_and_meta_refresh() {
    let ds = default_state(vec![healthy_backend("alpha", 5, Some(20))]);
    let html = DashboardRenderer::render(&ds);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains(r#"http-equiv="refresh" content="5;url=/dashboard?poll=1""#));
}

#[test]
fn render_links_to_the_overview_once() {
    let html = DashboardRenderer::render(&default_state(vec![]));
    assert_eq!(html.matches(r#"href="/ui/overview/status""#).count(), 1);
}

#[test]
fn render_contains_version_and_uptime() {
    let ds = default_state(vec![]);
    let html = DashboardRenderer::render(&ds);
    let expected_version = format!("v{}", env!("CARGO_PKG_VERSION"));
    assert!(html.contains(&expected_version));
    assert!(html.contains("1h 1m")); // 3661 s
}

#[test]
fn render_backend_rows_healthy() {
    let backends = vec![healthy_backend("my-backend", 10, Some(42))];
    let rows = DashboardRenderer::render_backend_rows(&backends);
    assert!(rows.contains("my-backend"));
    assert!(rows.contains("badge healthy"));
    assert!(rows.contains("42 ms"));
    assert!(rows.contains("0.0%")); // error rate
}

#[test]
fn render_backend_rows_degraded_and_down() {
    let backends = vec![degraded_backend("svc-a"), down_backend("svc-b")];
    let rows = DashboardRenderer::render_backend_rows(&backends);
    assert!(rows.contains("badge degraded"));
    assert!(rows.contains("badge down"));
}

#[test]
fn render_backend_rows_empty_shows_fallback() {
    let rows = DashboardRenderer::render_backend_rows(&[]);
    assert!(rows.contains("No backends registered"));
}

#[test]
fn render_tool_rows_empty_shows_fallback() {
    let rows = DashboardRenderer::render_tool_rows(&[]);
    assert!(rows.contains("No tool calls recorded yet"));
}

#[test]
fn render_tool_rows_with_counts() {
    let counts = vec![
        TopTool {
            tool: "search".to_string(),
            server: "brave".to_string(),
            count: 7,
        },
        TopTool {
            tool: "query".to_string(),
            server: "db".to_string(),
            count: 2,
        },
    ];
    let rows = DashboardRenderer::render_tool_rows(&counts);
    assert!(rows.contains("<td>search</td><td>brave</td><td>7</td>"));
    assert!(rows.contains("<td>query</td><td>db</td><td>2</td>"));
    // Counts only: the stats carry no outcome to badge (MIK-8370).
    assert!(!rows.contains("badge"));
}

#[test]
fn render_cache_hit_rate_displayed() {
    let ds = default_state(vec![]);
    let html = DashboardRenderer::render(&ds);
    assert!(html.contains("75.0%"));
}

#[test]
fn render_session_summary_in_cards() {
    let ds = default_state(vec![]);
    let html = DashboardRenderer::render(&ds);
    // active_sessions = 3, total_calls = 42
    assert!(html.contains(">3<") || html.contains(">3 <") || html.contains("val\">3"));
    assert!(html.contains(">42<") || html.contains("val\">42"));
}

#[test]
fn render_xss_escaped_in_backend_name() {
    let backends = vec![BackendHealth {
        name: "<evil>".to_string(),
        status: HealthStatus::Healthy,
        latency_ms: None,
        error_rate: 0.0,
        tool_count: 0,
    }];
    let rows = DashboardRenderer::render_backend_rows(&backends);
    assert!(!rows.contains("<evil>"));
    assert!(rows.contains("&lt;evil&gt;"));
}

#[test]
fn render_xss_escaped_in_tool_name() {
    let counts = vec![TopTool {
        tool: "<script>alert(1)</script>".to_string(),
        server: "s".to_string(),
        count: 1,
    }];
    let rows = DashboardRenderer::render_tool_rows(&counts);
    assert!(!rows.contains("<script>"));
    assert!(rows.contains("&lt;script&gt;"));
}

// ── avg_latency_from_backends (pure helper, no backend) ─────────
// Tested indirectly via format_uptime + compute_error_rate above.

#[test]
fn dashboard_state_serializes_to_json() {
    let ds = default_state(vec![healthy_backend("x", 1, Some(10))]);
    let json = serde_json::to_string(&ds).expect("serialization failed");
    assert!(json.contains("\"backends\""));
    assert!(json.contains("\"session_summary\""));
    assert!(json.contains("\"cache_stats\""));
}

/// E5-T12d (MIK-7570.SESSION.1): the `/ui` page's 5-second refresh marks its
/// requests as polls, and only that refresh does, so an unattended tab ends at
/// the idle limit while a click still counts as activity.
///
/// A source pin: the suite has no JS runtime. It follows the flag from the
/// interval through both refresh functions to the one place the header is set.
#[test]
fn ui_interval_refresh_is_marked_as_a_poll() {
    let html = INDEX_HTML;
    assert!(html.contains("setInterval(() => refreshAll(true), 5000)"));
    assert!(!html.contains("setInterval(refreshAll, 5000)"));
    assert!(html.contains("function refreshAll(poll = false)"));
    assert!(html.contains("refreshDashboard(poll);"));
    assert!(html.contains("refreshControlPlane(poll);"));
    assert!(html.contains("async function refreshDashboard(poll = false)"));
    // MIK-8786: the status read is `readStatus(poll)`, which keeps the marker.
    assert!(html.contains("readStatus(poll)"));
    assert!(html.contains("async function refreshControlPlane(poll = false)"));
    assert!(html.contains("apiFetch('/ui/api/control-plane', {}, poll)"));
    assert!(html.contains("async function apiFetch(url, opts = {}, poll = false)"));
    assert!(html.contains("...(poll ? { 'X-Mcp-Gateway-Poll': '1' } : {})"));
    assert_eq!(
        html.matches("X-Mcp-Gateway-Poll").count(),
        1,
        "the marker is set in one place, behind the flag"
    );
}

/// MIK-7816.FIX.1: the add form treats notes as a failure only when the server
/// says the backend was added disabled; an enabled add with notes (an OAuth
/// login note) closes the form and shows them in an info line outside it. A
/// source check: the page's script does not run in these tests.
#[test]
fn the_add_form_keeps_open_only_for_a_disabled_add() {
    let start = INDEX_HTML
        .find("async function submitAddServer")
        .expect("the add handler");
    let end = start + INDEX_HTML[start..].find("\n}\n").expect("its end");
    let handler = &INDEX_HTML[start..end];
    assert!(
        handler.contains("res.enabled === false"),
        "keeping the form open must depend on the server's enabled flag"
    );
    assert!(
        handler.contains("add-server-note"),
        "an enabled add shows its notes outside the form"
    );
    // The info line sits after the form panel closes, so closing the form
    // leaves it visible: two `</div>` (form actions, form panel) lie between.
    let msg = INDEX_HTML
        .find(r#"id="add-server-msg""#)
        .expect("the form message");
    let note = INDEX_HTML
        .find(r#"id="add-server-note""#)
        .expect("the info line");
    assert!(note > msg, "the info line follows the form");
    assert!(
        INDEX_HTML[msg..note].matches("</div>").count() >= 2,
        "the info line is outside the form panel"
    );
}

/// The off-origin shapes in one file's text: a `src`, `srcset`, `url(...)`,
/// `@import`, dynamic `import(...)`, meta-refresh target or `<link href>` that
/// names another host. Case, quotes and whitespace do not hide a shape.
fn off_origin_loads(text: &str) -> Vec<String> {
    let text = text
        .to_ascii_lowercase()
        .replace(['\'', '"'], "")
        .replace(char::is_whitespace, "");
    let mut found = Vec::new();
    for shape in [
        "src=http",
        "src=//",
        "srcset=http",
        "srcset=//",
        "url(http",
        "url(//",
        "@importhttp",
        "@import//",
        "@importurl(http",
        "@importurl(//",
        "import(http",
        "import(//",
        ";url=http",
        ";url=//",
    ] {
        if text.contains(shape) {
            found.push(shape.to_string());
        }
    }
    // A <link> tag (stylesheet, preload, font) pointing off-origin.
    for tag in text.split("<link").skip(1) {
        let tag = tag.split('>').next().unwrap_or_default();
        if tag.contains("href=http") || tag.contains("href=//") {
            found.push(format!("<link{tag}>"));
        }
    }
    found
}

/// Each off-origin form the guard claims to refuse is refused, and the page's
/// own same-origin forms are not.
#[test]
fn the_off_origin_guard_names_every_form_it_claims_to_refuse() {
    for bad in [
        r#"<script src="https://cdn.other.test/x.js"></script>"#,
        r#"<img srcset="//cdn.other.test/a.png 2x">"#,
        r#"<meta http-equiv="refresh" content="0; url=https://other.test/">"#,
        "const m = await import('https://cdn.other.test/m.js');",
        "@import url(https://fonts.other.test/f.css);",
        r#"<link rel="stylesheet" href="//cdn.other.test/s.css">"#,
        "a { background: URL( 'http://other.test/y.png' ) }",
    ] {
        assert!(!off_origin_loads(bad).is_empty(), "not refused: {bad}");
    }
    for ok in [
        r#"<script src="/ui/app.js"></script>"#,
        r#"<img srcset="/a.png 2x">"#,
        r#"<a href="https://other.test/docs">docs</a>"#,
        "// licence: https://other.test/licence",
    ] {
        assert!(off_origin_loads(ok).is_empty(), "wrongly refused: {ok}");
    }
}

/// Every page, stylesheet and script under src/gateway/ui loads from this
/// origin only: no `src`, stylesheet `href`, `url(...)` or `@import` names
/// another host, so opening the UI makes the browser contact nobody else.
/// Plain links, placeholders and licence comments that name a web address
/// load nothing and are not matched.
#[test]
fn no_ui_file_loads_a_script_style_or_font_from_another_host() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("readable ui dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                files(&path, out);
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "html" | "css" | "js" | "mjs"))
            {
                out.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/gateway/ui");
    let mut found = Vec::new();
    files(&root, &mut found);
    assert!(
        found.iter().any(|p| p.ends_with("ui/index.html")),
        "the walk reaches the classic page"
    );
    let mut offenders = Vec::new();
    for path in found {
        let text = std::fs::read_to_string(&path).expect("ui text file");
        for shape in off_origin_loads(&text) {
            offenders.push(format!("{}: {shape}", path.display()));
        }
    }
    assert!(offenders.is_empty(), "off-origin loads: {offenders:#?}");
}
