// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::guard::Guard;
use super::{
    AppState, Arc, BackendHealth, CacheStats, DashboardRenderer, DashboardState, HealthStatus,
    IntoResponse, SessionSummary, State, StatusCode, TopTool,
};
use crate::stats::StatsSnapshot;

/// Served in place of the dashboard when the caller holds no admin credential.
const DASHBOARD_ADMIN_REQUIRED_HTML: &str = "<!doctype html><meta charset=utf-8>\
<title>Admin required</title>\
<body style=\"font:16px/1.5 system-ui;margin:4rem auto;max-width:34rem\">\
<h1>Admin required</h1>\
<p>This dashboard shows backend names, tool names and call counts, so it needs \
an admin credential.</p>\
<p>On a config <code>mcp-gateway init</code> wrote, the credential already \
exists and <code>serve</code> prints a single-use link that signs this \
browser in. Look for DASHBOARD in its startup output. The link opens the \
Overview; this page is behind Live statistics at its foot.</p>\
<p>That link is printed only when the gateway binds loopback. A gateway on a \
network address prints none, so there is nothing to redeem and a port-forward \
does not produce one: manage it through <a href=\"/ui\">/ui</a>, which can \
present the bearer token, or through the meta-tools with that same \
credential.</p>\
<p>On a config without authentication, set <code>auth.enabled = true</code> \
with a bearer token, keeping <code>/health</code> and <code>/mcp</code> in \
<code>auth.public_paths</code> so tool calls keep working.</p>";

/// `GET /dashboard` — operator dashboard: self-contained HTML, auto-refreshes every 5 s.
///
/// Admin only. The page renders backend names, tool names and call counts,
/// which is the same inventory `/ui/api/status` redacts for a non-admin caller,
/// so it follows the same rule rather than serving as a way around it.
pub(super) async fn dashboard_handler(
    State(state): State<Arc<AppState>>,
    guard: Guard,
) -> impl IntoResponse {
    if guard.admit().is_err() {
        // HTML, not JSON. A browser navigating here cannot attach an
        // Authorization header, so a bare 403 would leave an operator staring at
        // a JSON-RPC error with no way forward. The page says what is missing
        // and points at `/ui`, which is a script that can send the header.
        return (
            StatusCode::FORBIDDEN,
            [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
            DASHBOARD_ADMIN_REQUIRED_HTML,
        )
            .into_response();
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Admin: the operator dashboard behind admin auth; not a tenant read"
    )]
    let backends = state.backends.all();

    // Collect per-backend health data.
    let mut backend_healths: Vec<BackendHealth> = Vec::with_capacity(backends.len());
    let mut total_tools: usize = 0;
    let mut total_calls: u64 = 0;

    for backend in &backends {
        let bs = backend.status();
        let hm = backend.health_metrics();

        total_tools += bs.tools_cached;
        total_calls += bs.request_count;

        let status = if !bs.running {
            HealthStatus::Down
        } else if hm.healthy {
            HealthStatus::Healthy
        } else {
            HealthStatus::Degraded
        };

        backend_healths.push(BackendHealth {
            name: bs.name.clone(),
            status,
            latency_ms: hm.latency_p50_ms,
            error_rate: compute_error_rate(hm.success_count, hm.failure_count),
            tool_count: bs.tools_cached,
        });
    }

    // Aggregate session / call summary from UsageStats snapshot.
    // We pass total_tools as the available count (same convention as
    // the existing snapshot() caller in meta_mcp).
    let snap: StatsSnapshot = state.meta_mcp.stats_snapshot(total_tools);

    let session_summary = SessionSummary {
        active_sessions: state.multiplexer.session_count(),
        total_calls,
        avg_latency_ms: avg_latency_from_backends(&backends),
    };

    let cache_stats = CacheStats {
        hit_rate: snap.cache_hit_rate,
        total_hits: snap.cache_hits,
        total_misses: snap.invocations.saturating_sub(snap.cache_hits),
    };

    // Cumulative counts per tool. The stats count attempts and carry no
    // outcome, so the table shows none (MIK-8370).
    let tool_counts = snap
        .top_tools
        .iter()
        .take(crate::stats::TOP_TOOLS)
        .cloned()
        .collect();

    let ds = DashboardState {
        backends: backend_healths,
        session_summary,
        tool_counts,
        cache_stats,
        uptime_secs: state.process.uptime_secs(),
        version: env!("CARGO_PKG_VERSION"),
    };

    let html = DashboardRenderer::render(&ds);
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

impl DashboardRenderer {
    /// Render the full HTML page for the operator dashboard.
    #[must_use]
    pub fn render(ds: &DashboardState<'_>) -> String {
        let backend_rows = Self::render_backend_rows(&ds.backends);
        let tool_rows = Self::render_tool_rows(&ds.tool_counts);
        let hit_pct = format!("{:.1}", ds.cache_stats.hit_rate * 100.0);
        let uptime = format_uptime(ds.uptime_secs);

        format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="5;url=/dashboard?poll=1">
<title>MCP Gateway — Operator Dashboard</title>
<style>
:root{{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--fg:#e6edf3;--fg2:#8b949e;
  --accent:#58a6ff;--green:#3fb950;--red:#f85149;--yellow:#d29922;
  --border:#30363d;--r:6px;
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;}}
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{background:var(--bg);color:var(--fg);min-height:100vh;padding:1.5rem 2rem;}}
h1{{font-size:1.4rem;font-weight:700;margin-bottom:0.25rem;}}
.sub{{font-size:0.8rem;color:var(--fg2);margin-bottom:1.5rem;}}
h2{{font-size:1rem;font-weight:600;color:var(--fg2);margin:1.5rem 0 0.75rem;}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem;margin-bottom:1rem;}}
.card{{background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);padding:1rem 1.25rem;}}
.card .lbl{{font-size:0.75rem;color:var(--fg2);text-transform:uppercase;letter-spacing:.05em;}}
.card .val{{font-size:1.6rem;font-weight:700;margin-top:.2rem;}}
table{{width:100%;border-collapse:collapse;background:var(--bg2);border:1px solid var(--border);border-radius:var(--r);overflow:hidden;}}
th{{text-align:left;padding:.55rem .75rem;background:var(--bg3);font-size:.75rem;color:var(--fg2);text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--border);}}
td{{padding:.55rem .75rem;border-bottom:1px solid var(--border);font-size:.85rem;}}
tr:last-child td{{border-bottom:none;}}
tr:hover td{{background:var(--bg3);}}
.badge{{display:inline-block;padding:.15rem .5rem;border-radius:10px;font-size:.7rem;font-weight:600;text-transform:uppercase;}}
.healthy{{background:rgba(63,185,80,.15);color:var(--green);}}
.degraded{{background:rgba(210,153,34,.15);color:var(--yellow);}}
.down{{background:rgba(248,81,73,.15);color:var(--red);}}
.hit-bar{{background:var(--bg3);border-radius:var(--r);height:8px;overflow:hidden;margin-top:.5rem;}}
.hit-fill{{height:100%;background:var(--green);border-radius:var(--r);}}
.meta{{font-size:.75rem;color:var(--fg2);margin-top:1.5rem;}}
</style>
</head>
<body>
<h1>MCP Gateway — Operator Dashboard</h1>
<div class="sub">v{version} &nbsp;|&nbsp; uptime: {uptime} &nbsp;|&nbsp; auto-refresh every 5 s &nbsp;|&nbsp; <a href="/ui/overview/status">Overview</a> &nbsp;|&nbsp; <form method="post" action="/dashboard/logout" style="display:inline"><button type="submit">Log out</button></form></div>

<div class="cards">
  <div class="card"><div class="lbl">Backends</div><div class="val">{backend_count}</div></div>
  <div class="card"><div class="lbl">Active Sessions</div><div class="val">{active_sessions}</div></div>
  <div class="card"><div class="lbl">Total Calls</div><div class="val">{total_calls}</div></div>
  <div class="card"><div class="lbl">Avg Latency</div><div class="val">{avg_latency}</div></div>
  <div class="card"><div class="lbl">Cache Hits</div><div class="val">{cache_hits}</div></div>
  <div class="card"><div class="lbl">Cache Misses</div><div class="val">{cache_misses}</div></div>
</div>

<h2>Cache Hit Rate</h2>
<div class="card" style="max-width:320px">
  <div class="lbl">Hit Rate</div>
  <div class="val">{hit_pct}%</div>
  <div class="hit-bar"><div class="hit-fill" style="width:{hit_pct}%"></div></div>
</div>

<h2>Backend Health</h2>
<table>
  <thead><tr><th>Name</th><th>Status</th><th>P50 Latency</th><th>Error Rate</th><th>Tools</th></tr></thead>
  <tbody>{backend_rows}</tbody>
</table>

<h2>Calls per tool (cumulative since start, top 10)</h2>
<table>
  <thead><tr><th>Tool</th><th>Server</th><th>Calls</th></tr></thead>
  <tbody>{tool_rows}</tbody>
</table>

<div class="meta">Page generated server-side &mdash; refreshes automatically every 5 seconds.</div>
</body>
</html>"#,
            version = esc(ds.version),
            uptime = uptime,
            backend_count = ds.backends.len(),
            active_sessions = ds.session_summary.active_sessions,
            total_calls = ds.session_summary.total_calls,
            avg_latency = ds
                .session_summary
                .avg_latency_ms
                .map_or_else(|| "-".to_string(), |ms| format!("{ms} ms")),
            cache_hits = ds.cache_stats.total_hits,
            cache_misses = ds.cache_stats.total_misses,
            hit_pct = hit_pct,
            backend_rows = backend_rows,
            tool_rows = tool_rows,
        )
    }

    #[allow(clippy::format_collect)] // format! inside collect is intentional for HTML row building
    pub(super) fn render_backend_rows(backends: &[BackendHealth]) -> String {
        if backends.is_empty() {
            return r#"<tr><td colspan="5" style="color:var(--fg2)">No backends registered</td></tr>"#
                .to_string();
        }
        backends
            .iter()
            .map(|b| {
                let latency = b
                    .latency_ms
                    .map_or_else(|| "-".to_string(), |ms| format!("{ms} ms"));
                let error_pct = format!("{:.1}%", b.error_rate * 100.0);
                format!(
                    "<tr><td><strong>{name}</strong></td>\
                     <td><span class=\"badge {css}\">{label}</span></td>\
                     <td>{latency}</td><td>{error_pct}</td><td>{tools}</td></tr>",
                    name = esc(&b.name),
                    css = b.status.css_class(),
                    label = b.status.label(),
                    latency = latency,
                    error_pct = error_pct,
                    tools = b.tool_count,
                )
            })
            .collect::<String>()
    }

    #[allow(clippy::format_collect)] // format! inside collect is intentional for HTML row building
    pub(super) fn render_tool_rows(counts: &[TopTool]) -> String {
        if counts.is_empty() {
            return r#"<tr><td colspan="3" style="color:var(--fg2)">No tool calls recorded yet</td></tr>"#
                .to_string();
        }
        counts
            .iter()
            .map(|c| {
                format!(
                    "<tr><td>{tool}</td><td>{server}</td><td>{count}</td></tr>",
                    tool = esc(&c.tool),
                    server = esc(&c.server),
                    count = c.count,
                )
            })
            .collect::<String>()
    }
}

/// HTML-escape a string to prevent XSS in server-rendered output.
pub(super) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Compute error rate as a fraction (0.0–1.0).
pub(super) fn compute_error_rate(success: u64, failure: u64) -> f64 {
    let total = success + failure;
    if total == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let rate = failure as f64 / total as f64;
    rate
}

/// Compute average P50 latency across all backends that have data.
fn avg_latency_from_backends(backends: &[Arc<crate::backend::Backend>]) -> Option<u64> {
    let latencies: Vec<u64> = backends
        .iter()
        .filter_map(|b| b.health_metrics().latency_p50_ms)
        .collect();
    if latencies.is_empty() {
        return None;
    }
    let sum: u64 = latencies.iter().sum();
    #[allow(clippy::cast_possible_truncation)]
    Some(sum / latencies.len() as u64)
}

/// Format uptime seconds into a human-readable string.
pub(super) fn format_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m {s}s")
    }
}
