// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The new web UI's shell (MIK-8870): every `/ui/*` deep link answers one
//! static document, and `/ui/assets/*` serves its content-hashed files with
//! an immutable cache. Both are compile-time constants, unauthenticated like
//! `/ui` and holding no gateway data: the shell's script reads `/ui/api`
//! after load. A page not yet built shows a "Not built yet" state linking
//! `/ui/classic`; `/ui` stays the classic page until the cutover.
//! `scripts/dev/rehash_ui_assets.py` renames edited assets and rewrites this
//! table and the references to them.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

/// The shell document.
const DOCUMENT: &str = include_str!("shell/index.html");

/// Every asset by its content-hashed name: the name's hash is the first 12
/// hex digits of the SHA-256 of its bytes (a test holds this), so an edited
/// asset gets a new name and a cached copy can never go stale.
pub(super) const ASSETS: &[(&str, &[u8])] = &[
    (
        "activity-list.3e4eec96100d.js",
        include_bytes!("shell/activity-list.3e4eec96100d.js"),
    ),
    (
        "activity.237d685089d2.css",
        include_bytes!("shell/activity.237d685089d2.css"),
    ),
    (
        "activity.26ab06c13b36.js",
        include_bytes!("shell/activity.26ab06c13b36.js"),
    ),
    (
        "chart.812bfa2e8150.css",
        include_bytes!("shell/chart.812bfa2e8150.css"),
    ),
    (
        "chart.a1a6fa79811b.js",
        include_bytes!("shell/chart.a1a6fa79811b.js"),
    ),
    (
        "BigShoulders-700.5faff1f81ec2.woff2",
        include_bytes!("shell/fonts/BigShoulders-700.5faff1f81ec2.woff2"),
    ),
    (
        "BigShoulders-800.dee5cd68621c.woff2",
        include_bytes!("shell/fonts/BigShoulders-800.dee5cd68621c.woff2"),
    ),
    (
        "Overpass-400.3d4945e84023.woff2",
        include_bytes!("shell/fonts/Overpass-400.3d4945e84023.woff2"),
    ),
    (
        "OverpassMono-400.9b51e031ff0d.woff2",
        include_bytes!("shell/fonts/OverpassMono-400.9b51e031ff0d.woff2"),
    ),
    (
        "gateway.0f946406c5f4.js",
        include_bytes!("shell/gateway.0f946406c5f4.js"),
    ),
    (
        "gateway.896c5131000b.css",
        include_bytes!("shell/gateway.896c5131000b.css"),
    ),
    (
        "overview.03592d53b5f3.js",
        include_bytes!("shell/overview.03592d53b5f3.js"),
    ),
    (
        "overview.29422e52622e.css",
        include_bytes!("shell/overview.29422e52622e.css"),
    ),
    (
        "server-page.ef547f8f43d2.js",
        include_bytes!("shell/server-page.ef547f8f43d2.js"),
    ),
    (
        "server-paths.15a075bb0cb1.js",
        include_bytes!("shell/server-paths.15a075bb0cb1.js"),
    ),
    (
        "servers.6a5b5d4dc8df.css",
        include_bytes!("shell/servers.6a5b5d4dc8df.css"),
    ),
    (
        "servers.856ec41a03a7.js",
        include_bytes!("shell/servers.856ec41a03a7.js"),
    ),
    (
        "shell.41809b035384.css",
        include_bytes!("shell/shell.41809b035384.css"),
    ),
    (
        "shell.509e3442f83e.js",
        include_bytes!("shell/shell.509e3442f83e.js"),
    ),
    (
        "shell.nojs.4e34f233c1ba.css",
        include_bytes!("shell/shell.nojs.4e34f233c1ba.css"),
    ),
    (
        "tips.beb206330845.json",
        include_bytes!("shell/tips.beb206330845.json"),
    ),
    (
        "tools.49b4ad43fcf0.css",
        include_bytes!("shell/tools.49b4ad43fcf0.css"),
    ),
    (
        "tools.65fcdfd479e3.js",
        include_bytes!("shell/tools.65fcdfd479e3.js"),
    ),
    (
        "tooltip.5251c22696fd.css",
        include_bytes!("shell/tooltip.5251c22696fd.css"),
    ),
    (
        "tooltip.fb009a93019b.js",
        include_bytes!("shell/tooltip.fb009a93019b.js"),
    ),
];

/// The frame stylesheet the document inlines (`<style id="frame">`).
#[cfg(test)]
const FRAME_CSS: &str = include_str!("shell-src/frame.css");

/// The shell's policy with `{frame}` for the inlined frame's hash source:
/// everything from this origin, nothing else inline, no framing. Fonts come
/// from `font-src 'self'`, so they are self-hosted. The fixture server
/// (ui-tests/server.mjs) builds its policy from the same file.
const CSP_BASE: &str = include_str!("csp-base.txt");

/// The policy the document is served with: the base, allowing exactly the
/// document's inlined frame by its SHA-256, and no `'unsafe-inline'`.
pub(super) fn csp() -> &'static str {
    static CSP: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let source = format!(
            "'sha256-{}'",
            crate::hashing::sha256_base64(inlined_frame().as_bytes())
        );
        CSP_BASE.trim_end().replace("{frame}", &source)
    });
    &CSP
}

/// The text between the document's `<style id="frame">` and its `</style>`,
/// exactly as served; empty when there is none (a shell test refuses that).
fn inlined_frame() -> &'static str {
    let open = r#"<style id="frame">"#;
    DOCUMENT
        .find(open)
        .map(|i| &DOCUMENT[i + open.len()..])
        .and_then(|rest| rest.find("</style>").map(|end| &rest[..end]))
        .unwrap_or_default()
}

/// `GET /ui/{*path}`: the shell document, except under `api` and `assets`,
/// which answer 404 so an unrouted API or asset path never gets HTML.
pub(super) async fn document(Path(path): Path<String>) -> Response {
    let first = path.trim_start_matches('/').split('/').next().unwrap_or("");
    if matches!(first, "api" | "assets") {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        [
            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
            (header::CONTENT_SECURITY_POLICY, csp()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            // A no-referrer document posts Origin null, which the origin gate refuses.
            // same-origin still sends no Referer off this origin.
            (header::REFERRER_POLICY, "same-origin"),
        ],
        Html(DOCUMENT),
    )
        .into_response()
}

/// `GET /ui/assets/{file}`: one asset by exact name, or 404. The lookup is
/// a table match, never a filesystem path, so nothing outside it is reachable.
pub(super) async fn asset(Path(file): Path<String>) -> Response {
    let Some((_, bytes)) = ASSETS.iter().find(|(name, _)| *name == file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            (header::CONTENT_TYPE, content_type(&file)),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        *bytes,
    )
        .into_response()
}

/// The asset's type from its extension.
fn content_type(file: &str) -> &'static str {
    match file.rsplit_once('.').map(|(_, ext)| ext) {
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// Any other method on a shell path: 404, as before the shell existed.
pub(super) async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// How the built document's screens element is filled. `AsWritten` exists only for C2's
/// byte-for-byte proof against today's hashed tree, and goes at C3 with the normaliser.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum Manifest {
    /// The screens the tree holds (D1's rule), sorted by stem.
    Derive,
    /// The given screens text, its references rewritten to served names.
    AsWritten(String),
}

/// One served asset: its plain (file) name, its served name and its served bytes.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServedAsset {
    plain: String,
    served: String,
    bytes: Vec<u8>,
}

/// The built set: the served assets, the served document, and its screens as (stem, js served, css served).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ServedSet {
    assets: Vec<ServedAsset>,
    document: String,
    manifest: Vec<(String, String, String)>,
}

/// Why a tree cannot be built. `kind` is one of the eight literal kinds the node module gives too (T3 compares
/// them); `message` names the cause (the chain, the name, the two paths).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildError {
    kind: &'static str,
    message: String,
}

/// C1 stub: it builds nothing yet, so every row that needs a built set fails at its assertion. C2
/// implements it. Each source is (file name, path under shell/, bytes); the path only names a name collision.
#[cfg(test)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "red-first stub: C2 returns the build's failures"
)]
fn build_set(
    sources: &[(&str, &str, &[u8])],
    document: &str,
    frame_css: &str,
    manifest: Manifest,
) -> Result<ServedSet, BuildError> {
    let _ = (sources, document, frame_css, manifest);
    Ok(ServedSet::default())
}

/// What the normaliser hands back: the sources as (file name, path, bytes), the document, frame.css and the
/// written screens text.
#[cfg(test)]
type Normalised = (Vec<(String, String, Vec<u8>)>, String, String, String);

/// C1 stub of the C2-only normaliser: it hands its inputs back unchanged, so T2 fails. It goes at C3.
#[cfg(test)]
fn normalise(assets: &[(&str, &[u8])], document: &str, frame_css: &str) -> Normalised {
    let sources = assets
        .iter()
        .map(|(name, bytes)| ((*name).to_owned(), (*name).to_owned(), bytes.to_vec()))
        .collect();
    (
        sources,
        document.to_owned(),
        frame_css.to_owned(),
        String::new(),
    )
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "shell_tests.rs"]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "shell_build_tests.rs"]
mod build_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "shell_budget_tests.rs"]
mod budget_tests;
