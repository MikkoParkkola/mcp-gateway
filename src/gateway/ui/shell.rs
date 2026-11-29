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
        "activity.e465b73a98df.js",
        include_bytes!("shell/activity.e465b73a98df.js"),
    ),
    (
        "chart.7f698a8be224.js",
        include_bytes!("shell/chart.7f698a8be224.js"),
    ),
    (
        "chart.812bfa2e8150.css",
        include_bytes!("shell/chart.812bfa2e8150.css"),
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
        "gateway.896c5131000b.css",
        include_bytes!("shell/gateway.896c5131000b.css"),
    ),
    (
        "gateway.b651538c0d6b.js",
        include_bytes!("shell/gateway.b651538c0d6b.js"),
    ),
    (
        "overview.29422e52622e.css",
        include_bytes!("shell/overview.29422e52622e.css"),
    ),
    (
        "overview.46dfb18d7d13.js",
        include_bytes!("shell/overview.46dfb18d7d13.js"),
    ),
    (
        "server-page.61cb2bb1a232.js",
        include_bytes!("shell/server-page.61cb2bb1a232.js"),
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
        "servers.a4f442a460c3.js",
        include_bytes!("shell/servers.a4f442a460c3.js"),
    ),
    (
        "shell.41809b035384.css",
        include_bytes!("shell/shell.41809b035384.css"),
    ),
    (
        "shell.52a3a7584ac3.js",
        include_bytes!("shell/shell.52a3a7584ac3.js"),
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
        "tools.e863c2c9c953.js",
        include_bytes!("shell/tools.e863c2c9c953.js"),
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

#[cfg(test)]
impl BuildError {
    fn new(kind: &'static str, message: String) -> Self {
        Self { kind, message }
    }
}

/// Where every reference starts.
#[cfg(test)]
const ASSET_PREFIX: &str = "/ui/assets/";

/// The frame element's exact open tag and its close.
#[cfg(test)]
const FRAME_TAGS: (&str, &str) = (r#"<style id="frame">"#, "</style>");

/// The screens element's exact open tag and its close.
#[cfg(test)]
const SCREENS_TAGS: (&str, &str) = (
    r#"<script type="application/json" id="screens">"#,
    "</script>",
);

/// Each reference in `text` as the byte range of its name: the longest run of name-class characters (letter,
/// digit, '_', '.', '-') after "/ui/assets/", so a name ends at the end of the text or at the first character
/// outside the class (the boundary of `rehash_ui_assets.py:50`). A bare prefix is a reference to the empty name,
/// which no asset has, so it fails at "unknown-reference": a broken src or href is never let through.
#[cfg(test)]
fn references(text: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(ASSET_PREFIX) {
        let start = from + at + ASSET_PREFIX.len();
        let end = text[start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
            .map_or(text.len(), |len| start + len);
        found.push((start, end));
        from = end;
    }
    found
}

/// `text` with each referenced name replaced by `to(name)`; a name `to` gives `None` stays as written.
#[cfg(test)]
fn map_references(text: &str, to: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (start, end) in references(text) {
        out.push_str(&text[last..start]);
        match to(&text[start..end]) {
            Some(name) => out.push_str(&name),
            None => out.push_str(&text[start..end]),
        }
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

/// Refuses unless the document holds exactly one element with these tags, and it is empty (zero bytes between).
#[cfg(test)]
fn empty_element(
    document: &str,
    (open, close): (&str, &str),
    kinds: (&'static str, &'static str),
) -> Result<(), BuildError> {
    let count = document.matches(open).count();
    let start = document.find(open).map(|at| at + open.len());
    let Some(start) = start.filter(|_| count == 1) else {
        return Err(BuildError::new(kinds.0, format!("{count} elements {open}")));
    };
    match document[start..].find(close) {
        Some(0) => Ok(()),
        Some(_) => Err(BuildError::new(kinds.1, format!("{open} is not empty"))),
        None => Err(BuildError::new(kinds.0, format!("{open} is never closed"))),
    }
}

/// `document` with `content` put into its (empty) element opened by `open`.
#[cfg(test)]
fn fill(document: &str, open: &str, content: &str) -> String {
    let at = document
        .find(open)
        .map_or(document.len(), |at| at + open.len());
    format!("{}{content}{}", &document[..at], &document[at..])
}

/// Whether a module's HEADER imports `register` from the shell (delta D1): the header is the leading run of
/// blank lines, `//` lines, `/* */` comments and import statements, ending at the first other line, so text in a
/// string, template literal or code is never read. `register as r` counts; `el as register` does not.
#[cfg(test)]
fn imports_register(text: &str) -> bool {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line.starts_with("/*") {
            let mut rest = line;
            while !rest.contains("*/") {
                match lines.next() {
                    Some(next) => rest = next,
                    None => return false,
                }
            }
            continue;
        }
        if !line.starts_with("import") {
            return false;
        }
        let mut statement = line.to_owned();
        if line.starts_with("import {") {
            while !statement.contains('}') {
                match lines.next() {
                    Some(next) => statement.push_str(next),
                    None => return false,
                }
            }
            if register_from_shell(&statement) {
                return true;
            }
        }
    }
    false
}

/// Whether one `import { ... } from '<spec>'` statement names `register` (before any `as`) from the shell.
#[cfg(test)]
fn register_from_shell(statement: &str) -> bool {
    let (Some(open), Some(close)) = (statement.find('{'), statement.find('}')) else {
        return false;
    };
    let named = statement[open + 1..close]
        .split(',')
        .any(|name| name.split_whitespace().next() == Some("register"));
    let spec = statement[close + 1..]
        .trim()
        .strip_prefix("from")
        .map(|rest| {
            rest.trim()
                .trim_end_matches(';')
                .trim_matches(|c| c == '\'' || c == '"')
        });
    named && spec == Some("/ui/assets/shell.js")
}

/// A served name: the plain name's stem, the first 12 hex digits of the SHA-256 of `bytes`, its extension.
#[cfg(test)]
fn served_name(plain: &str, bytes: &[u8]) -> String {
    let hex = crate::hashing::sha256_hex(bytes);
    match plain.rsplit_once('.') {
        Some((stem, ext)) => format!("{stem}.{}.{ext}", &hex[..12]),
        None => format!("{plain}.{}", &hex[..12]),
    }
}

/// Whether an asset's text is scanned for references (and rewritten): css and js, as the rehash script does.
#[cfg(test)]
fn is_text(name: &str) -> bool {
    matches!(name.rsplit_once('.'), Some((_, "css" | "js")))
}

/// Puts `name` into `order` after everything it names (depth first); a name met again on `stack` is a cycle,
/// refused with its chain.
#[cfg(test)]
fn visit<'a>(
    name: &'a str,
    deps: &'a std::collections::BTreeMap<&'a str, Vec<String>>,
    order: &mut Vec<&'a str>,
    stack: &mut Vec<&'a str>,
) -> Result<(), BuildError> {
    if order.contains(&name) {
        return Ok(());
    }
    if let Some(at) = stack.iter().position(|n| *n == name) {
        let mut chain = stack[at..].to_vec();
        chain.push(name);
        return Err(BuildError::new("cycle", chain.join(" -> ")));
    }
    stack.push(name);
    for dep in &deps[name] {
        let (&dep, _) = deps
            .get_key_value(dep.as_str())
            .expect("every name was checked against the tree");
        visit(dep, deps, order, stack)?;
    }
    stack.pop();
    order.push(name);
    Ok(())
}

/// Builds the served set from source-form assets (design item 3-5, delta D1 and D8). Each source is (file name,
/// path under shell/, bytes); the path only names a name collision. Checks run in a fixed order, so Rust and the
/// node module (ui-tests/asset-names.mjs) fail a tree with the same kind: name-collision, frame-elements /
/// frame-not-empty, screens-elements / screens-not-empty, unknown-reference, cycle, screen-without-css.
#[cfg(test)]
#[allow(
    clippy::too_many_lines,
    reason = "one pass in the check order node mirrors step for step"
)]
fn build_set(
    sources: &[(&str, &str, &[u8])],
    document: &str,
    frame_css: &str,
    manifest: Manifest,
) -> Result<ServedSet, BuildError> {
    use std::collections::BTreeMap;
    let mut paths: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, path, _) in sources {
        if let Some(first) = paths.insert(*name, *path) {
            return Err(BuildError::new(
                "name-collision",
                format!("{name}: {first} and {path}"),
            ));
        }
    }
    empty_element(document, FRAME_TAGS, ("frame-elements", "frame-not-empty"))?;
    empty_element(
        document,
        SCREENS_TAGS,
        ("screens-elements", "screens-not-empty"),
    )?;

    // Each text asset's referenced names; any name outside the tree fails.
    let bytes: BTreeMap<&str, &[u8]> = sources.iter().map(|(n, _, b)| (*n, *b)).collect();
    let text_of = |name: &str| {
        is_text(name)
            .then(|| std::str::from_utf8(bytes[name]).ok())
            .flatten()
    };
    let names_in = |text: &str| -> Vec<String> {
        references(text)
            .into_iter()
            .map(|(start, end)| text[start..end].to_owned())
            .collect()
    };
    let mut deps: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for &name in bytes.keys() {
        deps.insert(name, text_of(name).map(names_in).unwrap_or_default());
    }
    let written = match &manifest {
        Manifest::AsWritten(text) => text.as_str(),
        Manifest::Derive => "",
    };
    let owners = deps
        .iter()
        .map(|(owner, names)| ((*owner).to_owned(), names.clone()))
        .chain([
            ("index.html".to_owned(), names_in(document)),
            ("frame.css".to_owned(), names_in(frame_css)),
            ("the written screens".to_owned(), names_in(written)),
        ]);
    for (owner, names) in owners {
        if let Some(name) = names.iter().find(|n| !bytes.contains_key(n.as_str())) {
            return Err(BuildError::new(
                "unknown-reference",
                format!("{owner}: /ui/assets/{name} names no asset"),
            ));
        }
    }

    // Dependency order (each asset after everything it names), refusing a cycle with its chain.
    let mut order: Vec<&str> = Vec::new();
    let mut stack: Vec<&str> = Vec::new();
    for &name in deps.keys() {
        visit(name, &deps, &mut order, &mut stack)?;
    }

    // Served names in that order, over the rewritten bytes.
    let mut served: BTreeMap<&str, String> = BTreeMap::new();
    let mut assets = Vec::new();
    for name in order {
        let out = match text_of(name) {
            Some(text) => map_references(text, |n| served.get(n).cloned()).into_bytes(),
            None => bytes[name].to_vec(),
        };
        let served_as = served_name(name, &out);
        served.insert(name, served_as.clone());
        assets.push(ServedAsset {
            plain: name.to_owned(),
            served: served_as,
            bytes: out,
        });
    }
    assets.sort_by(|a, b| a.plain.cmp(&b.plain));
    let rewrite = |text: &str| map_references(text, |n| served.get(n).cloned());

    // The screens (D1): a .js whose header imports register from the shell, with a .css of its stem.
    let mut screens = Vec::new();
    for &name in bytes.keys() {
        let Some(stem) = name.strip_suffix(".js") else {
            continue;
        };
        if !text_of(name).is_some_and(imports_register) {
            continue;
        }
        let Some(css) = served.get(format!("{stem}.css").as_str()) else {
            return Err(BuildError::new(
                "screen-without-css",
                format!("{stem}: {name} imports register but {stem}.css is missing"),
            ));
        };
        screens.push((stem.to_owned(), served[name].clone(), css.clone()));
    }
    screens.sort();

    let content = match manifest {
        Manifest::AsWritten(text) => rewrite(&text),
        Manifest::Derive => {
            let entries: Vec<String> = screens
                .iter()
                .map(|(stem, js, css)| {
                    format!(
                        r#""{stem}": {{"js": "{ASSET_PREFIX}{js}", "css": "{ASSET_PREFIX}{css}"}}"#
                    )
                })
                .collect();
            format!("{{{}}}", entries.join(", "))
        }
    };
    let built = fill(&rewrite(document), FRAME_TAGS.0, &rewrite(frame_css));
    let built = fill(&built, SCREENS_TAGS.0, &content);
    Ok(ServedSet {
        assets,
        document: built,
        manifest: screens,
    })
}

/// What the normaliser hands back: the sources as (file name, path, bytes), the document, frame.css and the
/// written screens text.
#[cfg(test)]
type Normalised = (Vec<(String, String, Vec<u8>)>, String, String, String);

/// C2 only (goes at C3): today's hashed tree in source form (delta D8). Each known served name becomes its plain
/// name (its `.<12 hex>` label removed), and so does each reference to it, only at the builder's boundary; a
/// hashed reference naming no known asset stays as written. The frame and screens elements are emptied, and the
/// screens text comes back, in plain form, as the written manifest. The path of a source is its name (C2's table
/// does not record folders; the path only names a collision).
#[cfg(test)]
fn normalise(assets: &[(&str, &[u8])], document: &str, frame_css: &str) -> Normalised {
    let known: std::collections::BTreeMap<&str, String> = assets
        .iter()
        .map(|(served, _)| (*served, plain_name(served)))
        .collect();
    let plain = |text: &str| map_references(text, |n| known.get(n).cloned());
    let sources = assets
        .iter()
        .map(|(served, bytes)| {
            let name = known[served].clone();
            let bytes = match std::str::from_utf8(bytes) {
                Ok(text) if is_text(&name) => plain(text).into_bytes(),
                _ => bytes.to_vec(),
            };
            (name.clone(), name, bytes)
        })
        .collect();
    let (document, _) = take_element(&plain(document), FRAME_TAGS);
    let (document, written) = take_element(&document, SCREENS_TAGS);
    (sources, document, plain(frame_css), written)
}

/// A served name with its 12-hex label removed: `shell.509e3442f83e.js` is `shell.js`; any other name is kept.
#[cfg(test)]
fn plain_name(served: &str) -> String {
    let mut parts = served.rsplitn(3, '.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(ext), Some(label), Some(stem))
            if label.len() == 12 && label.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            format!("{stem}.{ext}")
        }
        _ => served.to_owned(),
    }
}

/// `document` with the content of its first element with these tags removed, and that content; a document
/// without the element is returned whole, with no content.
#[cfg(test)]
fn take_element(document: &str, (open, close): (&str, &str)) -> (String, String) {
    let Some(start) = document.find(open).map(|at| at + open.len()) else {
        return (document.to_owned(), String::new());
    };
    let Some(len) = document[start..].find(close) else {
        return (document.to_owned(), String::new());
    };
    let content = document[start..start + len].to_owned();
    let rest = format!("{}{}", &document[..start], &document[start + len..]);
    (rest, content)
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
