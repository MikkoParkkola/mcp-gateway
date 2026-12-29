// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK 7570 PAGING.1: the metadata-cache fill follows `nextCursor`
//! (F3 design §5 cells #1, #4-#11; the meta-route cells live in
//! `meta_mcp/list_paging_e2e.rs`).

use super::{Backend, ListBounds};
use crate::config::{BackendConfig, FailsafeConfig};
use crate::protocol::{JsonRpcResponse, RequestId};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn item(key: &str, name: &str, extra: &Value) -> Value {
    let mut v = match key {
        "resourceTemplates" => json!({ "uriTemplate": format!("x://{name}/{{id}}"), "name": name }),
        "resources" => json!({ "uri": format!("x://{name}"), "name": name }),
        _ => json!({ "name": name, "inputSchema": { "type": "object" } }),
    };
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        m.extend(e.clone());
    }
    v
}

/// What the upstream answers. Pages are chosen by the cursor received (none
/// is page 0, `cK` is page K), so a second fill after TTL expiry restarts at
/// page 0 exactly as a real backend would.
struct Script {
    /// `(item names, nextCursor)` per page.
    pages: Vec<(Vec<&'static str>, Option<&'static str>)>,
    /// Page K serves `tK` and points at `c{K+1}` forever.
    endless: bool,
    /// Global request index from which every answer is a JSON-RPC error.
    error_from: Option<usize>,
    /// Global request index from which every answer has neither `result`
    /// nor `error`.
    bare_from: Option<usize>,
    /// Page index whose answer omits the list key (keeps `nextCursor`).
    keyless_page: Option<usize>,
    /// Page index whose `nextCursor` is a number, not a string.
    numeric_cursor_page: Option<usize>,
    sleep_per_page: Duration,
    /// Bytes of filler beside the list on every page.
    pad: usize,
}

/// A paging `*/list` upstream that counts requests and records every
/// request's params verbatim.
struct Pager {
    method: &'static str,
    key: &'static str,
    extra: Value,
    script: Mutex<Script>,
    requests: AtomicUsize,
    params_seen: Mutex<Vec<Option<Value>>>,
}

impl Pager {
    fn with(method: &'static str, key: &'static str, script: Script) -> Arc<Self> {
        Arc::new(Self {
            method,
            key,
            extra: json!({}),
            script: Mutex::new(script),
            requests: AtomicUsize::new(0),
            params_seen: Mutex::new(Vec::new()),
        })
    }

    fn tools(pages: Vec<(Vec<&'static str>, Option<&'static str>)>) -> Arc<Self> {
        Self::with("tools/list", "tools", finite(pages))
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn cursors(&self) -> Vec<String> {
        self.params_seen
            .lock()
            .iter()
            .filter_map(|p| p.as_ref()?.get("cursor")?.as_str().map(str::to_owned))
            .collect()
    }
}

fn finite(pages: Vec<(Vec<&'static str>, Option<&'static str>)>) -> Script {
    Script {
        pages,
        endless: false,
        error_from: None,
        bare_from: None,
        keyless_page: None,
        numeric_cursor_page: None,
        sleep_per_page: Duration::ZERO,
        pad: 0,
    }
}

#[cfg(feature = "metrics")]
fn endless(error_from: Option<usize>, sleep_per_page: Duration) -> Script {
    Script {
        pages: Vec::new(),
        endless: true,
        error_from,
        bare_from: None,
        keyless_page: None,
        numeric_cursor_page: None,
        sleep_per_page,
        pad: 0,
    }
}

#[async_trait]
impl crate::transport::Transport for Pager {
    async fn request(&self, method: &str, params: Option<Value>) -> crate::Result<JsonRpcResponse> {
        let id = RequestId::Number(1);
        assert_eq!(method, self.method, "fixture serves one list method");
        let n = self.requests.fetch_add(1, Ordering::SeqCst);
        self.params_seen.lock().push(params.clone());
        let page: usize = params
            .as_ref()
            .and_then(|p| p.get("cursor")?.as_str()?.strip_prefix('c')?.parse().ok())
            .unwrap_or(0);
        let sleep = self.script.lock().sleep_per_page;
        if !sleep.is_zero() {
            tokio::time::sleep(sleep).await;
        }
        let script = self.script.lock();
        if script.error_from.is_some_and(|from| n >= from) {
            return Ok(JsonRpcResponse::error(Some(id), -32603, "upstream failed"));
        }
        if script.bare_from.is_some_and(|from| n >= from) {
            let mut bare = JsonRpcResponse::success(id, json!(null));
            bare.result = None;
            return Ok(bare);
        }
        let (names, next) = if script.endless {
            (vec![format!("t{page}")], Some(format!("c{}", page + 1)))
        } else {
            let (names, next) = &script.pages[page];
            (
                names.iter().map(|s| (*s).to_owned()).collect(),
                next.map(str::to_owned),
            )
        };
        let items: Vec<Value> = names
            .iter()
            .map(|n| item(self.key, n, &self.extra))
            .collect();
        let mut result = json!({});
        if script.keyless_page != Some(page) {
            result[self.key] = json!(items);
        }
        if let Some(next) = next {
            result["nextCursor"] = json!(next);
        }
        if script.numeric_cursor_page == Some(page) {
            result["nextCursor"] = json!(1);
        }
        if script.pad > 0 {
            result["x-pad"] = json!("x".repeat(script.pad));
        }
        Ok(JsonRpcResponse::success(id, result))
    }

    async fn notify(&self, _method: &str, _params: Option<Value>) -> crate::Result<()> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        true
    }

    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

fn backend_with(transport: Arc<Pager>, ttl: Duration) -> Arc<Backend> {
    let backend = Arc::new(Backend::new(
        "pager",
        BackendConfig::default(),
        &FailsafeConfig::default(),
        ttl,
    ));
    backend.set_transport_for_test(transport as Arc<dyn crate::transport::Transport>);
    backend
}

fn truncated(backend: &Backend) -> bool {
    backend.cached_tools_snapshot_and_truncated(None).1
}

const LONG_TTL: Duration = Duration::from_secs(300);

fn names(backend: &Backend) -> Vec<String> {
    let mut v: Vec<String> = backend
        .get_cached_tools_snapshot()
        .iter()
        .map(|t| t.name.clone())
        .collect();
    v.sort_unstable();
    v
}

fn three_pages() -> Vec<(Vec<&'static str>, Option<&'static str>)> {
    vec![
        (vec!["t0"], Some("c1")),
        (vec!["t1"], Some("c2")),
        (vec!["t2"], None),
    ]
}

/// Runs `fut` under a local Prometheus recorder; returns the rendered text.
#[cfg(feature = "metrics")]
fn counted<T>(paused: bool, fut: impl std::future::Future<Output = T>) -> (T, String) {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let out = telemetry_metrics::with_local_recorder(&recorder, || {
        let mut rt = tokio::runtime::Builder::new_current_thread();
        rt.enable_all().start_paused(paused);
        rt.build().expect("runtime").block_on(fut)
    });
    (out, handle.render())
}

#[cfg(feature = "metrics")]
fn truncated_count(rendered: &str, reason: &str) -> Option<String> {
    rendered
        .lines()
        .find(|l| {
            l.starts_with("mcp_backend_list_truncated_total{")
                && l.contains(&format!("reason=\"{reason}\""))
        })
        .map(|l| l.rsplit(' ').next().unwrap_or_default().to_owned())
}

/// #1
#[tokio::test]
async fn cache_fill_follows_next_cursor_across_three_pages() {
    let pager = Pager::tools(three_pages());
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    assert_eq!(names(&backend), ["t0", "t1", "t2"]);
    assert_eq!(pager.request_count(), 3);
    assert_eq!(pager.cursors(), ["c1", "c2"]);
    assert!(!truncated(&backend));
}

/// #4: merge then parse once, so the retry set spans every page.
#[tokio::test]
async fn resend_permission_spans_all_pages() {
    let pager = Arc::new(Pager {
        method: "tools/list",
        key: "tools",
        extra: json!({ "annotations": { "idempotentHint": true } }),
        script: Mutex::new(finite(vec![(vec!["a"], Some("c1")), (vec!["b"], None)])),
        requests: AtomicUsize::new(0),
        params_seen: Mutex::new(Vec::new()),
    });
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    let permitted = backend.resend_permitted_snapshot();
    assert!(
        permitted.contains("a") && permitted.contains("b"),
        "{permitted:?}"
    );
}

/// #5: pages of a little over 4 MiB cross the 64 MiB listing cap on the 16th.
/// The filler sits beside the list, so the whole page is what counts.
#[test]
#[cfg(feature = "metrics")]
fn size_cap_overflow_keeps_the_pages_read_and_marks_truncated() {
    let pager = Pager::with("tools/list", "tools", endless(Some(40), Duration::ZERO));
    pager.script.lock().pad = 4 << 20;
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    let (fill, rendered) = counted(false, backend.get_tools_shared());
    assert_eq!(fill.expect("fill stores what it drained").len(), 16);
    assert_eq!(pager.request_count(), 16);
    assert!(truncated(&backend), "cap overflow must mark truncated");
    assert_eq!(
        truncated_count(&rendered, "size_cap").as_deref(),
        Some("1"),
        "{rendered}"
    );
}

/// Empty pages with fresh cursors hold almost no JSON, so each page is charged
/// 16 KiB as well: at 33 bytes a page, 4,088 of them pass 64 MiB. Without the
/// charge nothing here stops them.
#[tokio::test]
async fn empty_pages_with_fresh_cursors_reach_the_size_cap() {
    let mut bounds = ListBounds::start();
    let stopped = (1..=5_000).find_map(|n| {
        let cursor = json!(format!("c{n:04}"));
        let page = json!({ "tools": [], "nextCursor": cursor });
        bounds.stop_after(&page, &cursor).map(|reason| (n, reason))
    });
    assert_eq!(stopped, Some((4_088, "size_cap")));
}

/// The cap stops the next request, never a list that has already ended: two
/// pages of 40 MiB, the second one the last, are a complete list.
#[tokio::test]
async fn a_last_page_over_the_size_cap_still_completes_the_list() {
    let pager = Pager::tools(vec![(vec!["t0"], Some("c1")), (vec!["t1"], None)]);
    pager.script.lock().pad = 40 << 20;
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    assert_eq!(names(&backend), ["t0", "t1"]);
    assert!(!truncated(&backend));
}

/// #6
#[test]
#[cfg(feature = "metrics")]
fn repeated_cursor_stops_drain_at_first_repeat() {
    let pager = Pager::tools(vec![(vec!["t0"], Some("c1")), (vec!["t1"], Some("c1"))]);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    let (fill, rendered) = counted(false, backend.get_tools_shared());
    fill.expect("fill");
    assert_eq!(names(&backend), ["t0", "t1"]);
    assert_eq!(pager.request_count(), 2, "must stop at the repeat");
    assert!(truncated(&backend));
    assert_eq!(
        truncated_count(&rendered, "cursor_repeat").as_deref(),
        Some("1"),
        "{rendered}"
    );
}

/// #7: a transient page error keeps the last complete catalogue.
#[tokio::test]
async fn mid_drain_failure_keeps_previous_catalogue() {
    let pager = Pager::tools(three_pages());
    let backend = backend_with(Arc::clone(&pager), Duration::ZERO);

    backend.get_tools_shared().await.expect("first fill");
    assert_eq!(names(&backend), ["t0", "t1", "t2"], "precondition");
    pager.script.lock().error_from = Some(pager.request_count() + 2);

    assert!(backend.get_tools_shared().await.is_err(), "page 3 errors");
    assert_eq!(names(&backend), ["t0", "t1", "t2"]);
    assert!(!truncated(&backend));
}

/// A page answering with neither `result` nor `error` mid-drain is a
/// transient page failure too: the last complete catalogue stays (design E).
#[tokio::test]
async fn mid_drain_empty_answer_keeps_previous_catalogue() {
    let pager = Pager::tools(three_pages());
    let backend = backend_with(Arc::clone(&pager), Duration::ZERO);

    backend.get_tools_shared().await.expect("first fill");
    assert_eq!(names(&backend), ["t0", "t1", "t2"], "precondition");
    pager.script.lock().bare_from = Some(pager.request_count() + 2);

    assert!(
        backend.get_tools_shared().await.is_err(),
        "page 3 has no result"
    );
    assert_eq!(names(&backend), ["t0", "t1", "t2"]);
    assert!(!truncated(&backend));
}

/// Page 1 omits the `tools` key but carries `nextCursor`: later pages'
/// tools must still land in the cache.
#[tokio::test]
async fn keyless_first_page_keeps_later_pages() {
    let pager = Pager::tools(vec![(vec![], Some("c1")), (vec!["t1"], None)]);
    pager.script.lock().keyless_page = Some(0);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    assert_eq!(pager.request_count(), 2);
    assert_eq!(names(&backend), ["t1"]);
}

/// A continuation page that omits the `tools` key but carries a cursor is
/// readable (the drain goes on), yet says nothing about entries an earlier
/// page served: the fill must not commit as a complete listing, or a withheld
/// name on a page the drain never saw reads as removed (#1441, mirrors
/// `direct_list.rs`'s `unreadable` handling for the direct route).
#[tokio::test]
async fn keyless_continuation_page_marks_truncated() {
    let pager = Pager::tools(vec![
        (vec!["t0"], Some("c1")),
        (vec![], Some("c2")),
        (vec!["t2"], None),
    ]);
    pager.script.lock().keyless_page = Some(1);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    assert_eq!(pager.request_count(), 3);
    assert_eq!(names(&backend), ["t0", "t2"]);
    assert!(
        truncated(&backend),
        "an unreadable continuation page was folded in as a complete listing"
    );
}

/// A truncated fill read only some pages, so a hint it did not see may sit on
/// one it never reached: no name it stores reads undeclared.
#[tokio::test]
async fn a_truncated_fill_records_no_undeclared_effect() {
    let pager = Pager::tools(vec![
        (vec!["t0"], Some("c1")),
        (vec![], Some("c2")),
        (vec!["t2"], None),
    ]);
    pager.script.lock().keyless_page = Some(1);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    assert!(truncated(&backend));
    assert_eq!(backend.declared_effect_for(None, "t0"), None);
    assert_eq!(backend.declared_effect_for(None, "t2"), None);
}

/// A fill marked truncated: page 1 has a cursor but no list key, so the fill
/// reads all three pages yet cannot judge the listing complete. Every tool
/// carries `hints`.
fn truncated_by_a_keyless_page(hints: &Value) -> Arc<Backend> {
    backend_with(truncating_pager(hints), LONG_TTL)
}

fn truncating_pager(hints: &Value) -> Arc<Pager> {
    let pager = Arc::new(Pager {
        method: "tools/list",
        key: "tools",
        extra: json!({ "annotations": hints }),
        script: Mutex::new(finite(vec![
            (vec!["t0"], Some("c1")),
            (vec![], Some("c2")),
            (vec!["t2"], None),
        ])),
        requests: AtomicUsize::new(0),
        params_seen: Mutex::new(Vec::new()),
    });
    pager.script.lock().keyless_page = Some(1);
    pager
}

/// A page the fill never reached may list the same name again without the
/// hint, so a truncated fill cannot admit a name to the response cache that
/// the slot did not already admit, nor label it read-only.
#[tokio::test]
async fn a_truncated_fill_grants_no_cache_admission() {
    let backend = truncated_by_a_keyless_page(&json!({ "readOnlyHint": true }));
    backend.get_tools_shared().await.expect("fill");
    assert!(truncated(&backend));
    assert!(
        !backend.is_read_only_for(None, "t0"),
        "a partial list admitted `t0` to the response cache"
    );
    assert_eq!(backend.declared_effect_for(None, "t0"), None);
}

/// The same for resending: a partial list cannot make a name safe to resend.
#[tokio::test]
async fn a_truncated_fill_grants_no_resend() {
    let backend = truncated_by_a_keyless_page(&json!({ "idempotentHint": true }));
    backend.get_tools_shared().await.expect("fill");
    assert!(truncated(&backend));
    assert!(
        !backend.resend_permitted_snapshot().contains("t0"),
        "a partial list made `t0` safe to resend"
    );
}

/// A truncated fill withholds admission only until a complete fill: the
/// next complete list grants it again.
#[tokio::test]
async fn a_complete_fill_after_a_truncated_one_restores_admission() {
    let pager = truncating_pager(&json!({
        "readOnlyHint": true,
        "idempotentHint": true,
    }));
    let backend = backend_with(Arc::clone(&pager), Duration::ZERO);
    backend.get_tools_shared().await.expect("truncated fill");
    assert!(truncated(&backend), "precondition");
    pager.script.lock().keyless_page = None;

    backend.get_tools_shared().await.expect("complete fill");
    assert!(!truncated(&backend));
    assert!(backend.is_read_only_for(None, "t0"));
    assert!(backend.resend_permitted_snapshot().contains("t0"));
}

/// A truncated fill narrows: a name the slot held stays while the pages read
/// still declare it, and one they do not declare leaves.
#[tokio::test]
async fn a_truncated_fill_keeps_only_what_it_still_declares() {
    let backend = truncated_by_a_keyless_page(&json!({
        "readOnlyHint": true,
        "idempotentHint": true,
    }));
    backend.set_read_only_declared_for_test(&["t0", "t9"]);
    *backend.shared_entry_for_test().resend_permitted.write() =
        ["t0", "t9"].map(str::to_owned).into();
    backend.get_tools_shared().await.expect("fill");
    assert!(truncated(&backend));
    assert!(backend.is_read_only_for(None, "t0"));
    assert!(!backend.is_read_only_for(None, "t9"));
    // `t2`, read and declared but never held, gains neither grant.
    assert!(!backend.is_read_only_for(None, "t2"));
    let resend = backend.resend_permitted_snapshot();
    assert!(
        resend.contains("t0") && !resend.contains("t9") && !resend.contains("t2"),
        "{resend:?}"
    );
}

/// Review fold: a later page with no `tools` key and no cursor is malformed,
/// not an empty last page: the fill fails and keeps no partial list, so the
/// check never judges a present tool absent. Mutant M40 (accept any result
/// object) reddens it.
#[tokio::test]
async fn keyless_last_page_is_unreadable() {
    let pager = Pager::tools(vec![(vec!["t0"], Some("c1")), (vec![], None)]);
    pager.script.lock().keyless_page = Some(1);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    assert!(
        backend.get_tools_shared().await.is_err(),
        "page 2 is malformed"
    );
    assert_eq!(pager.request_count(), 2);
    assert!(names(&backend).is_empty(), "a partial list was cached");
}

/// Review fold: a page whose `nextCursor` is not a string is malformed, not
/// the last page: the fill fails and keeps no list that a later page would
/// have extended. Mutant M45 (accept any cursor type) reddens it.
#[tokio::test]
async fn a_numeric_cursor_is_unreadable() {
    let pager = Pager::tools(vec![(vec!["t0"], None)]);
    pager.script.lock().numeric_cursor_page = Some(0);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    assert!(
        backend.get_tools_shared().await.is_err(),
        "the cursor is malformed"
    );
    assert!(names(&backend).is_empty(), "a partial list was cached");
}

/// #8
#[tokio::test]
async fn single_page_backend_request_is_unchanged() {
    let pager = Pager::tools(vec![(vec!["t0"], None)]);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    backend.get_tools_shared().await.expect("fill");
    assert_eq!(
        pager.request_count(),
        1,
        "byte-identical: still one request"
    );
    assert_eq!(*pager.params_seen.lock(), [None], "page 1 sends no params");
}

/// #9
#[tokio::test]
async fn complete_fill_clears_truncated_flag() {
    let pager = Pager::tools(vec![(vec!["t0"], Some("c1")), (vec!["t1"], Some("c1"))]);
    let backend = backend_with(Arc::clone(&pager), Duration::ZERO);

    backend.get_tools_shared().await.expect("cut fill");
    assert!(truncated(&backend), "precondition");
    *pager.script.lock() = finite(vec![(vec!["t0"], Some("c1")), (vec!["t1"], None)]);

    backend.get_tools_shared().await.expect("complete fill");
    assert!(!truncated(&backend));
    assert_eq!(names(&backend), ["t0", "t1"]);
}

/// #10: the one family whose array key differs from its `kind`.
#[tokio::test]
async fn resource_templates_cache_follows_next_cursor() {
    let script = finite(vec![(vec!["a"], Some("c1")), (vec!["b"], None)]);
    let pager = Pager::with("resources/templates/list", "resourceTemplates", script);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    let templates = backend.get_resource_templates_shared().await.expect("fill");
    assert_eq!(templates.len(), 2, "{templates:?}");
}

/// A two-page `method` list whose last page omits `key`, served to a fresh
/// backend; `fill` reads it. The fill must fail: a keyless last page is
/// malformed, not an empty end of the list.
async fn keyless_last_page_fails<T, F>(method: &'static str, key: &'static str, fill: F)
where
    F: AsyncFnOnce(&Backend) -> crate::Result<T>,
{
    let script = finite(vec![(vec!["a"], Some("c1")), (vec![], None)]);
    let pager = Pager::with(method, key, script);
    pager.script.lock().keyless_page = Some(1);
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);
    assert!(
        fill(&backend).await.is_err(),
        "{method}: page 2 is malformed"
    );
    assert_eq!(pager.request_count(), 2, "{method}");
}

/// Review fold, per list family: mutants M46-M48 (accept any page for that
/// family) redden the matching cell.
#[tokio::test]
async fn resources_keyless_last_page_is_unreadable() {
    keyless_last_page_fails("resources/list", "resources", async |b| {
        b.get_resources_shared().await
    })
    .await;
}

#[tokio::test]
async fn prompts_keyless_last_page_is_unreadable() {
    keyless_last_page_fails("prompts/list", "prompts", async |b| {
        b.get_prompts_shared().await
    })
    .await;
}

#[tokio::test]
async fn resource_templates_keyless_last_page_is_unreadable() {
    let method = "resources/templates/list";
    keyless_last_page_fails(method, "resourceTemplates", async |b| {
        b.get_resource_templates_shared().await
    })
    .await;
}

/// #11 (F3-T11): a slow backend stops at the 120 s drain budget.
#[test]
#[cfg(feature = "metrics")]
fn fill_budget_expiry_keeps_pages_and_marks_truncated() {
    let pager = Pager::with(
        "tools/list",
        "tools",
        endless(None, Duration::from_secs(10)),
    );
    let backend = backend_with(Arc::clone(&pager), LONG_TTL);

    let (fill, rendered) = counted(true, backend.get_tools_shared());
    fill.expect("fill stores what it drained");
    // Pages end at 10 s, 20 s, ... 120 s; the check before page 13 stops it.
    assert_eq!(pager.request_count(), 12, "the 120 s budget");
    assert!(truncated(&backend));
    assert_eq!(
        truncated_count(&rendered, "fill_budget").as_deref(),
        Some("1"),
        "{rendered}"
    );
}

#[path = "list_drain_origin_tests.rs"]
mod list_drain_origin;
