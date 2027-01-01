// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Auto-Capability Discovery from URL (RFC-0074)
//!
//! Implements the `cap import-url` pipeline:
//!
//! ```text
//! URL -> DiscoveryChain (parallel probing) -> SpecDetector (format sniff)
//!     -> OpenApiConverter -> QualityScorer -> DeduplicateFilter
//!     -> Vec<GeneratedCapability>
//! ```
//!
//! All URL fetches are SSRF-validated before execution. The probe fan-out is
//! parallel via `futures::future::join_all` for single-RTT discovery latency.

pub mod chain;
pub mod dedup;
pub mod detector;
pub mod html_scanner;
pub mod quality;

pub use chain::DiscoveryChain;
pub use dedup::deduplicate;
pub use detector::SpecDetector;
pub use quality::{EndpointQuality, rank_capabilities, score_capability};

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::security::ssrf::validate_url_not_ssrf;

// ============================================================================
// Public types
// ============================================================================

/// Result of discovering an API specification from a URL.
#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    /// The URL where the spec was found, after any redirect.
    pub spec_url: String,
    /// Detected specification format.
    pub format: SpecFormat,
    /// Raw spec content (JSON or YAML string).
    pub spec_content: String,
    /// How the spec was discovered (for logging/UX).
    pub discovery_method: DiscoveryMethod,
}

/// Detected API specification format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecFormat {
    /// `OpenAPI` 3.x
    OpenApi3,
    /// Swagger 2.0
    Swagger2,
    /// GraphQL introspection schema (Phase 2 — deferred)
    GraphQL,
}

impl std::fmt::Display for SpecFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OpenApi3 => write!(f, "OpenAPI 3.x"),
            Self::Swagger2 => write!(f, "Swagger 2.0"),
            Self::GraphQL => write!(f, "GraphQL"),
        }
    }
}

/// How the spec was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryMethod {
    /// Found at a well-known path (e.g., /openapi.json).
    WellKnownPath(String),
    /// Found via an HTML page link or meta tag.
    HtmlLink(String),
    /// GraphQL introspection query succeeded.
    GraphQLIntrospection,
    /// Found in robots.txt API path hints.
    RobotsTxt,
}

/// Options controlling the discovery process.
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    /// Name prefix for generated capabilities (e.g., "stripe").
    pub prefix: Option<String>,
    /// Output directory for generated YAML files.
    pub output_dir: PathBuf,
    /// Authorization header value (e.g., "Bearer `sk_test_xxx`").
    pub auth: Option<String>,
    /// Maximum number of endpoints to generate (default: no limit).
    pub max_endpoints: usize,
    /// If true, print what would be generated without writing files.
    pub dry_run: bool,
    /// If true, prompt user to confirm each endpoint (not for v1).
    pub interactive: bool,
    /// Existing capability names to skip (dedup).
    pub existing_names: Vec<String>,
    /// Request timeout for spec fetching.
    pub timeout: std::time::Duration,
    /// Default cost per call for generated capabilities (RFC-0075).
    pub cost_per_call: Option<f64>,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            prefix: None,
            output_dir: PathBuf::from("capabilities"),
            auth: None,
            max_endpoints: usize::MAX,
            dry_run: false,
            interactive: false,
            existing_names: Vec::new(),
            timeout: std::time::Duration::from_secs(30),
            cost_per_call: None,
        }
    }
}

/// The main discovery engine.
///
/// Orchestrates: SSRF check -> parallel probe -> format detection ->
/// `OpenAPI` conversion -> quality scoring -> deduplication -> truncation.
pub struct DiscoveryEngine {
    client: reqwest::Client,
    options: DiscoveryOptions,
}

/// Discovery HTTP client: timeout, redirect policy and user agent. (MIK-8660 seam)
fn discovery_client(
    builder: reqwest::ClientBuilder,
    timeout: std::time::Duration,
) -> reqwest::Client {
    builder
        .timeout(timeout)
        .redirect(crate::security::ssrf::ssrf_redirect_policy())
        .user_agent("mcp-gateway/2.5 capability-discovery")
        .build()
        // invariant: the builder carries no proxy, certificate or identity input, so only TLS backend initialisation can fail this build
        .expect("Failed to create HTTP client")
}

impl DiscoveryEngine {
    /// Create a new `DiscoveryEngine` with a configured reqwest client.
    ///
    /// The client enforces:
    /// - every name resolved once and pinned: a name resolving to a private,
    ///   loopback or reserved address is refused at connect (#2027)
    /// - no proxy from `HTTP(S)_PROXY` in the environment (#1881)
    /// - SSRF validation on every redirect hop
    /// - at most `MAX_REDIRECT_HOPS` redirects followed; a blocked hop is an SSRF error
    /// - Configurable timeout from `options.timeout`
    ///
    /// # Panics
    ///
    /// Panics if reqwest fails to build the client (invalid TLS config). A
    /// default client is no fallback: it would follow environment proxies.
    #[must_use]
    pub fn new(options: DiscoveryOptions) -> Self {
        // The pinned builder never uses an environment proxy (#1881) and pins
        // every name this client connects to, probes and redirect targets
        // alike; the base-URL check sees IP literals only (#2027).
        let client = discovery_client(
            // invariant: no certificate or identity input, so only TLS backend initialisation can fail this
            crate::security::ssrf::pinned_client_builder().expect("Failed to set up TLS"),
            options.timeout,
        );
        Self { client, options }
    }

    /// Discover API specifications from a base URL.
    ///
    /// Pipeline:
    /// 1. SSRF check on `base_url`
    /// 2. `DiscoveryChain` parallel probe — find spec URL
    /// 3. `SpecDetector` — confirm format
    /// 4. `OpenApiConverter` — generate `GeneratedCapability` objects
    /// 5. Quality score, dedup, truncate to `max_endpoints`
    ///
    /// # Errors
    ///
    /// Returns an error if SSRF check fails or no spec could be found.
    pub async fn discover(
        &self,
        base_url: &str,
    ) -> crate::Result<Vec<crate::capability::GeneratedCapability>> {
        Ok(self.discover_report(base_url).await?.tools)
    }

    /// [`Self::discover`], with what the user should be told.
    pub(crate) async fn discover_report(
        &self,
        base_url: &str,
    ) -> crate::Result<crate::capability::Converted> {
        // The URL as given can carry a credential (userinfo, a token query): the messages below name its origin
        // only, and the logs name none of it. The address check quotes a URL it cannot parse, or one with no host,
        // whole.
        let shown = crate::security::sanitize::redact_url_for_diagnostics(base_url);
        // 1. SSRF gate on base URL
        validate_url_not_ssrf(base_url).map_err(|e| {
            let why = if url::Url::parse(base_url).is_ok_and(|u| u.host_str().is_some()) {
                e.to_string()
            } else {
                format!("{shown} is not an absolute URL with a host")
            };
            crate::Error::Protocol(format!("SSRF check failed for base URL: {why}"))
        })?;

        info!("Starting capability discovery");

        // 2. Parallel probe chain
        let chain = DiscoveryChain::new(&self.client, self.options.auth.as_deref());
        let Some(result) = chain.probe(base_url).await else {
            // The pin refused the name at connect: say so, not "no spec" (#2027).
            if let Some(refusal) = chain.ssrf_refusal() {
                return Err(crate::Error::Protocol(format!(
                    "SSRF check failed for base URL: {refusal}"
                )));
            }
            if let Some(refusal) = chain.size_refusal() {
                return Err(crate::Error::Config(refusal.to_string()));
            }
            return Err(crate::Error::Config(format!(
                "No API spec found at {shown} — tried well-known paths, HTML scanning"
            )));
        };

        info!(format = %result.format, "Discovered API spec");

        // 3. Verify format with SpecDetector (double-check chain's quick sniff)
        let confirmed_format = SpecDetector::detect(&result.spec_content)?.unwrap_or(result.format);

        if confirmed_format == SpecFormat::GraphQL {
            warn!("GraphQL spec detected — support is Phase 2, skipping");
            return Err(crate::Error::Config(
                "GraphQL discovery is deferred to Phase 2. Use `cap import` with a local OpenAPI spec.".into(),
            ));
        }

        debug!(format = ?confirmed_format, "Format confirmed");

        // 4. Convert via OpenApiConverter
        let mut converter = crate::capability::OpenApiConverter::new();
        if let Some(ref prefix) = self.options.prefix {
            converter = converter.with_prefix(prefix);
        }

        let source = crate::capability::Source::fetched(base_url, &result.spec_url);
        let mut converted = converter
            .report_from(&result.spec_content, &source)
            .map_err(|e| crate::Error::Config(format!("Failed to convert spec: {e}")))?;

        info!(
            count = converted.tools.len(),
            "Converted spec to capabilities"
        );

        // 5. Dedup against existing names
        let names = converted.tools.iter().map(|cap| &cap.name);
        let mut existing: Vec<_> = names
            .filter(|name| self.options.existing_names.contains(name))
            .cloned()
            .collect();
        existing.sort();
        let deduped = deduplicate(converted.tools, &self.options.existing_names);

        // 6. Score and sort by quality
        let ranked = rank_capabilities(deduped);

        // 7. Truncate to max_endpoints
        let over_limit = ranked.len().saturating_sub(self.options.max_endpoints);
        converted.left_out = crate::capability::openapi::left_out(&existing, over_limit);
        converted.tools = ranked
            .into_iter()
            .take(self.options.max_endpoints)
            .map(|(cap, quality)| {
                debug!(name = %cap.name, score = quality.score, "Ranked capability");
                cap
            })
            .collect();

        info!(count = converted.tools.len(), "Discovery complete");
        Ok(converted)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(tp1)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_format_display() {
        assert_eq!(SpecFormat::OpenApi3.to_string(), "OpenAPI 3.x");
        assert_eq!(SpecFormat::Swagger2.to_string(), "Swagger 2.0");
        assert_eq!(SpecFormat::GraphQL.to_string(), "GraphQL");
    }

    #[test]
    fn discovery_options_defaults() {
        let opts = DiscoveryOptions::default();
        // A limit nobody asked for would drop most of a large API.
        assert_eq!(opts.max_endpoints, usize::MAX);
        assert!(!opts.dry_run);
        assert!(opts.prefix.is_none());
        assert_eq!(opts.timeout, std::time::Duration::from_secs(30));
    }

    // -- #2027: names are pinned, not just IP literals --

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A loopback listener that only counts the connections it accepts, on
    /// `127.0.0.1` and (where the host has IPv6) on `::1` at the same port, since
    /// `localhost` may resolve to either.
    async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.ok();
        let accepted = Arc::new(AtomicUsize::new(0));
        for listener in std::iter::once(v4).chain(v6) {
            let count = Arc::clone(&accepted);
            tokio::spawn(async move {
                while listener.accept().await.is_ok() {
                    count.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        (port, accepted)
    }

    fn engine() -> DiscoveryEngine {
        DiscoveryEngine::new(DiscoveryOptions {
            timeout: std::time::Duration::from_secs(2),
            ..DiscoveryOptions::default()
        })
    }

    /// The error and every source in its chain, joined.
    fn error_chain(error: &dyn std::error::Error) -> String {
        let mut text = error.to_string();
        let mut source = error.source();
        while let Some(inner) = source {
            text.push_str(" | ");
            text.push_str(&inner.to_string());
            source = inner.source();
        }
        text
    }

    /// What `discover` says of a host whose `/openapi.json` is `lead` padded
    /// with spaces to `len` bytes, sent with no length.
    async fn discover_from(lead: String, len: usize) -> crate::Error {
        let app = axum::Router::new().route(
            "/openapi.json",
            axum::routing::get(move || {
                let answer = crate::test_big_answer::body(&lead, len);
                async move { answer }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let engine = DiscoveryEngine {
            client: discovery_client(
                crate::security::ssrf::pinned_client_builder()
                    .unwrap()
                    .resolve("spec.discovery-fixture.test", address),
                crate::test_wait::HANG_BOUND,
            ),
            options: DiscoveryOptions::default(),
        };
        engine
            .discover(&format!(
                "http://spec.discovery-fixture.test:{}",
                address.port()
            ))
            .await
            .map(|found| found.len())
            .expect_err("refused")
    }

    #[tokio::test]
    async fn a_description_over_64_mib_is_named_as_too_large() {
        let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{}}"#;
        let refused = discover_from(spec.to_string(), 64 * 1024 * 1024 + 1).await;
        assert!(matches!(refused, crate::Error::Config(_)), "{refused:?}");
        let text = refused.to_string();
        // The host alone: no scheme, port or path around it.
        let says = "from spec.discovery-fixture.test is over the 64 MiB limit";
        assert!(text.ends_with(says), "{text}");
        assert!(!text.contains("://"), "{text}");
    }

    /// Refused by the format check, the first parse, not by the converter.
    #[tokio::test]
    async fn a_description_made_of_tiny_items_is_refused_by_the_format_check() {
        let items = vec![r#"{"":0}"#; 800_000].join(",");
        let bomb = format!(
            r#"{{"openapi":"3.0.0","info":{{"title":"t","version":"1"}},"paths":{{}},"x-items":[{items}]}}"#
        );
        let text = discover_from(bomb, 0).await.to_string();
        assert!(text.contains("640 MiB"), "{text}");
        assert!(!text.contains("Failed to convert"), "{text}");
    }

    #[tokio::test]
    async fn discover_refuses_a_base_name_resolving_to_loopback() {
        let (port, accepted) = counting_listener().await;
        let error = engine()
            .discover(&format!("http://localhost:{port}"))
            .await
            .expect_err("a name resolving to loopback must be refused");
        let text = error.to_string();
        assert!(
            text.contains("SSRF") && text.contains("'localhost'"),
            "{text}"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "the listener was reached"
        );
    }

    /// The client also follows redirects, whose targets the base-URL check
    /// never sees: it must pin every name itself.
    #[tokio::test]
    async fn discovery_client_pins_names_on_every_request() {
        let (port, accepted) = counting_listener().await;
        let error = engine()
            .client
            .get(format!("http://localhost:{port}/openapi.json"))
            .send()
            .await
            .expect_err("a name resolving to loopback must not connect");
        assert!(error_chain(&error).contains("SSRF blocked"), "{error:?}");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "the listener was reached"
        );
    }

    /// A document whose server is `/v1`, found through a redirect to `host`.
    async fn discover_through(host: &str) -> (crate::Result<Vec<String>>, String) {
        async fn serve(app: axum::Router) -> std::net::SocketAddr {
            // port-check: the listener serves on in the spawned task
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });
            address
        }
        let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"/v1"}],"paths":{"/x":{"get":{"operationId":"x"}}}}"#;
        let answer = axum::routing::get(move || async move { spec });
        let last = serve(axum::Router::new().route("/spec.json", answer)).await;
        let last_host = format!("{host}:{}", last.port());
        let target = format!("http://me:word@{last_host}/spec.json");
        let away = axum::routing::get(move || async move {
            let to = [(axum::http::header::LOCATION, target)];
            (axum::http::StatusCode::FOUND, to)
        });
        let typed = serve(axum::Router::new().route("/openapi.json", away)).await;
        let engine = DiscoveryEngine {
            client: discovery_client(
                crate::security::ssrf::pinned_client_builder()
                    .unwrap()
                    .resolve("typed.discovery-fixture.test", typed)
                    .resolve("other.discovery-fixture.test", last),
                crate::test_wait::HANG_BOUND,
            ),
            options: DiscoveryOptions::default(),
        };
        let url = format!(
            "http://me:word@typed.discovery-fixture.test:{}",
            typed.port()
        );
        let found = engine.discover(&url).await;
        let files = found.map(|made| made.into_iter().map(|cap| cap.yaml).collect());
        (files, last_host)
    }

    /// What a host with 51 operations gives, `op_000` to `op_050`.
    async fn discover_51(
        change: impl FnOnce(&mut DiscoveryOptions),
    ) -> crate::capability::Converted {
        let mut document = serde_json::json!({
            "openapi": "3.0.0", "servers": [{ "url": "https://own.test" }], "paths": {},
        });
        for n in 0..51 {
            let operation = serde_json::json!({ "operationId": format!("op_{n:03}") });
            document["paths"][format!("/{n}")] = serde_json::json!({ "get": operation });
        }
        let answer = axum::routing::get(move || async move { axum::Json(document) });
        let app = axum::Router::new().route("/openapi.json", answer);
        // port-check: the listener serves on in the spawned task
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let mut options = DiscoveryOptions::default();
        change(&mut options);
        let engine = DiscoveryEngine {
            client: discovery_client(
                crate::security::ssrf::pinned_client_builder()
                    .unwrap()
                    .resolve("spec.discovery-fixture.test", address),
                crate::test_wait::HANG_BOUND,
            ),
            options,
        };
        let url = format!("http://spec.discovery-fixture.test:{}", address.port());
        engine.discover_report(&url).await.expect("a document")
    }

    /// Nothing is left out unless the user asks for it, and what is left out is
    /// told.
    #[tokio::test]
    async fn an_import_by_web_address_takes_every_operation_and_says_what_it_leaves_out() {
        let named = |count: usize| (0..count).map(|n| format!("op_{n:03}")).collect::<Vec<_>>();
        let mut wrong = Vec::new();
        for (row, limit, existing, tools, says) in [
            ("no limit", None, named(0), 51, ""),
            (
                "a limit",
                Some(50),
                named(0),
                50,
                "1 more operation was left out by --max-endpoints\n",
            ),
            ("a limit that is not reached", Some(51), named(0), 51, ""),
            (
                "one tool exists",
                None,
                named(1),
                50,
                "1 operation already had a tool and was left as it is: op_000\n",
            ),
            (
                "many tools exist, and a limit",
                Some(10),
                named(7),
                10,
                "7 operations already had a tool and were left as they are: op_000, op_001, \
                 op_002, op_003, op_004 and 2 more\n34 more operations were left out by \
                 --max-endpoints\n",
            ),
            (
                "every tool exists",
                None,
                named(51),
                0,
                "51 operations already had a tool and were left as they are: op_000, op_001, \
                 op_002, op_003, op_004 and 46 more\n",
            ),
        ] {
            let got = discover_51(|options| {
                if let Some(limit) = limit {
                    options.max_endpoints = limit;
                }
                options.existing_names = existing;
            })
            .await;
            if got.tools.len() != tools || got.left_out != says {
                wrong.push(format!("{row}: {} {:?}", got.tools.len(), got.left_out));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_path_as_server_is_joined_after_a_redirect_on_the_same_host() {
        let (files, last) = discover_through("typed.discovery-fixture.test").await;
        let files = files.expect("found through the redirect");
        assert_eq!(files.len(), 1);
        assert!(files[0].contains(&format!("http://{last}/v1")), "{files:?}");
        assert!(!files[0].contains("me:word"), "{files:?}");
        // The file every other route writes for this server.
        let same = format!(
            r#"{{"openapi":"3.0.0","info":{{"title":"t","version":"1"}},"servers":[{{"url":"http://{last}/v1"}}],"paths":{{"/x":{{"get":{{"operationId":"x"}}}}}}}}"#
        );
        let converter = crate::capability::OpenApiConverter::new();
        let tools = converter.convert_string(&same).expect("converts");
        assert_eq!(files[0], tools[0].yaml);
    }

    /// The tools call no host the user never saw; the refusal names it, so the
    /// user can import from there.
    #[tokio::test]
    async fn a_path_as_server_is_refused_after_a_redirect_to_another_host() {
        let (files, last) = discover_through("other.discovery-fixture.test").await;
        let refusal = files.expect_err("refused").to_string();
        assert!(
            refusal.contains(&format!("http://{last}/spec.json")),
            "{refusal}"
        );
        assert!(!refusal.contains("me:word"), "{refusal}");
    }
}
