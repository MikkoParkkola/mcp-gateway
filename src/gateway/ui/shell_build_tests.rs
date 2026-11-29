// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The served set is computed from the asset files, never written by hand: T1 its names are honest hashes and
//! every reference resolves, T2 (C2 only) it equals today's committed table, document and policy byte for byte,
//! T3 the node module computes the same, T4 small trees build or fail by kind, T5 the screens manifest follows
//! the rule. The normaliser rows (C2 only) pin its exact inverse.

use super::*;

/// The extensions the set serves; any other file in the folder (index.html, licence texts) is not an asset.
const SERVED_EXTENSIONS: &[&str] = &["css", "js", "json", "woff2", "svg", "png"];

/// The 12-hex label of a hashed file name `stem.<12 hex>.ext`, if it has one.
fn hash_label(name: &str) -> Option<&str> {
    let mut parts = name.rsplit('.');
    let _ext = parts.next()?;
    let label = parts.next()?;
    (label.len() == 12 && label.bytes().all(|b| b.is_ascii_hexdigit())).then_some(label)
}

/// A file name with its hash label removed: `shell.509e3442f83e.js` is `shell.js`; a plain name is unchanged.
fn plain_of(name: &str) -> String {
    match hash_label(name) {
        Some(label) => name.replacen(&format!(".{label}."), ".", 1),
        None => name.to_owned(),
    }
}

/// The plain file names of every served file under the asset folder, read from disk (the oracle for T1: what
/// must arrive, so an empty set cannot pass).
fn plain_names_on_disk() -> Vec<String> {
    fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("the asset folder is readable") {
            let path = entry.expect("a folder entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let ext = name.rsplit('.').next().unwrap_or_default();
                if SERVED_EXTENSIONS.contains(&ext) {
                    out.push(plain_of(name));
                }
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/gateway/ui/shell");
    let mut out = Vec::new();
    walk(&root, &mut out);
    out.sort();
    out
}

/// The real tree, normalised (C2) and built with `manifest`.
fn real_built(manifest: Manifest) -> Result<ServedSet, BuildError> {
    let (sources, document, frame_css, written) = normalise(ASSETS, DOCUMENT, FRAME_CSS);
    let manifest = match manifest {
        Manifest::AsWritten(_) => Manifest::AsWritten(written),
        Manifest::Derive => Manifest::Derive,
    };
    let borrowed: Vec<(&str, &str, &[u8])> = sources
        .iter()
        .map(|(name, path, bytes)| (name.as_str(), path.as_str(), bytes.as_slice()))
        .collect();
    build_set(&borrowed, &document, &frame_css, manifest)
}

/// Every `/ui/assets/<name>` reference in `text`, the name ending at the builder's boundary.
fn asset_references(text: &str) -> Vec<String> {
    const PREFIX: &str = "/ui/assets/";
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(PREFIX) {
        let tail = &rest[at + PREFIX.len()..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
            .unwrap_or(tail.len());
        found.push(tail[..end].trim_end_matches('.').to_owned());
        rest = &tail[end..];
    }
    found
}

#[test]
fn t1_every_served_name_is_its_hash_and_every_reference_resolves() {
    let set = real_built(Manifest::Derive).expect("the real tree builds");
    let mut plains: Vec<String> = set.assets.iter().map(|a| a.plain.clone()).collect();
    plains.sort();
    assert_eq!(
        plains,
        plain_names_on_disk(),
        "the set serves exactly the folder's served files, by plain name"
    );
    for asset in &set.assets {
        let digest = crate::hashing::sha256_hex(&asset.bytes);
        let (stem, ext) = asset
            .plain
            .rsplit_once('.')
            .expect("a plain name has an extension");
        assert_eq!(
            asset.served,
            format!("{stem}.{}.{ext}", &digest[..12]),
            "{}: served name is its hash",
            asset.plain
        );
    }
    let served: Vec<&str> = set.assets.iter().map(|a| a.served.as_str()).collect();
    let texts = set
        .assets
        .iter()
        .filter(|a| a.plain.ends_with(".css") || a.plain.ends_with(".js"))
        .map(|a| {
            (
                a.plain.clone(),
                String::from_utf8_lossy(&a.bytes).into_owned(),
            )
        })
        .chain(std::iter::once((
            "index.html".to_owned(),
            set.document.clone(),
        )));
    for (owner, text) in texts {
        for name in asset_references(&text) {
            assert!(
                served.contains(&name.as_str()),
                "{owner}: /ui/assets/{name} is no served name"
            );
        }
    }
}

/// The text between a document's `<style id="frame">` and the next `</style>`.
fn frame_of(document: &str) -> &str {
    let open = r#"<style id="frame">"#;
    let start = document.find(open).expect("a frame element") + open.len();
    let end = document[start..]
        .find("</style>")
        .expect("a closed frame element");
    &document[start..start + end]
}

/// C2 only (goes at C3 with the normaliser): over the normalised tree, the written manifest reproduces today's
/// committed table, document and policy exactly.
#[test]
fn t2_the_built_set_equals_todays_table_document_and_policy() {
    let set = real_built(Manifest::AsWritten(String::new())).expect("the real tree builds");
    let mut built: Vec<&str> = set.assets.iter().map(|a| a.served.as_str()).collect();
    built.sort_unstable();
    let mut committed: Vec<&str> = ASSETS.iter().map(|(name, _)| *name).collect();
    committed.sort_unstable();
    assert_eq!(
        built, committed,
        "every served name equals today's ASSETS name"
    );
    assert!(
        set.document == DOCUMENT,
        "the built document equals index.html byte for byte"
    );
    let policy = CSP_BASE.trim_end().replace(
        "{frame}",
        &format!(
            "'sha256-{}'",
            crate::hashing::sha256_base64(frame_of(&set.document).as_bytes())
        ),
    );
    assert_eq!(
        policy,
        include_str!("csp.golden").trim_end(),
        "the built document's policy equals csp.golden"
    );
}

/// C2 only: the normaliser rewrites a KNOWN hashed reference back to its plain name, and leaves a hashed
/// reference that names no known asset exactly as written (its build then fails at "unknown-reference").
#[test]
fn n1_the_normaliser_leaves_an_unknown_hashed_reference_as_written() {
    let assets: &[(&str, &[u8])] = &[("shell.0123456789ab.js", b"export const x = 1;\n")];
    let document = "<p>/ui/assets/shell.0123456789ab.js /ui/assets/ghost.0123456789ab.js</p>";
    let (sources, out, _, _) = normalise(assets, document, "");
    assert_eq!(
        sources[0].0, "shell.js",
        "the known asset's file name is plain"
    );
    assert_eq!(
        out,
        "<p>/ui/assets/shell.js /ui/assets/ghost.0123456789ab.js</p>"
    );
}

/// C2 only: a known served name followed by a name-class character is a different name, so it is not rewritten.
#[test]
fn n2_the_normaliser_keeps_the_reference_boundary() {
    let assets: &[(&str, &[u8])] = &[("shell.0123456789ab.js", b"export const x = 1;\n")];
    let document = "<p>/ui/assets/shell.0123456789ab.js\" /ui/assets/shell.0123456789ab.js.map</p>";
    let (_, out, _, _) = normalise(assets, document, "");
    assert_eq!(
        out,
        "<p>/ui/assets/shell.js\" /ui/assets/shell.0123456789ab.js.map</p>"
    );
}

/// A document with exactly one empty frame element and one empty screens element.
const DOC: &str =
    r#"<style id="frame"></style><script type="application/json" id="screens"></script>"#;

/// A small tree in source form: (path under shell/, text). The file name is the path's last segment.
fn build_tree(
    files: &[(&str, &str)],
    document: &str,
    manifest: Manifest,
) -> Result<ServedSet, BuildError> {
    let sources: Vec<(&str, &str, &[u8])> = files
        .iter()
        .map(|(path, text)| {
            (
                path.rsplit('/').next().unwrap_or(path),
                *path,
                text.as_bytes(),
            )
        })
        .collect();
    build_set(&sources, document, "", manifest)
}

/// The failure kind of a build that must fail, with its message.
fn failure(result: Result<ServedSet, BuildError>, what: &str) -> BuildError {
    match result {
        Ok(set) => panic!(
            "{what}: the build must fail, but it built {} assets",
            set.assets.len()
        ),
        Err(err) => err,
    }
}

#[test]
fn t4_a_reference_cycle_fails_naming_the_chain() {
    let files = [
        ("a.js", "import '/ui/assets/b.js';\n"),
        ("b.js", "import '/ui/assets/a.js';\n"),
    ];
    let err = failure(build_tree(&files, DOC, Manifest::Derive), "cycle");
    assert_eq!(err.kind, "cycle");
    assert!(
        err.message.contains("a.js") && err.message.contains("b.js"),
        "{}",
        err.message
    );
}

#[test]
fn t4_a_reference_to_a_name_not_in_the_tree_fails() {
    let files = [("a.js", "import '/ui/assets/none.js';\n")];
    let err = failure(
        build_tree(&files, DOC, Manifest::Derive),
        "unknown reference",
    );
    assert_eq!(err.kind, "unknown-reference");
    assert!(err.message.contains("none.js"), "{}", err.message);
}

#[test]
fn t4_two_sources_with_one_file_name_fail_naming_both_paths() {
    let files = [("x.woff2", "a"), ("fonts/x.woff2", "b")];
    let err = failure(build_tree(&files, DOC, Manifest::Derive), "name collision");
    assert_eq!(err.kind, "name-collision");
    assert!(
        err.message.contains("fonts/x.woff2") && err.message.contains("x.woff2"),
        "{}",
        err.message
    );
}

#[test]
fn t4_the_document_needs_exactly_one_empty_frame_and_screens_element_in_both_variants() {
    let frame = r#"<style id="frame"></style>"#;
    let screens = r#"<script type="application/json" id="screens"></script>"#;
    let cases = [
        (screens.to_owned(), "frame-elements"),
        (format!("{frame}{frame}{screens}"), "frame-elements"),
        (
            format!("<style id=\"frame\">\n</style>{screens}"),
            "frame-not-empty",
        ),
        (frame.to_owned(), "screens-elements"),
        (format!("{frame}{screens}{screens}"), "screens-elements"),
        (
            format!("{frame}<script type=\"application/json\" id=\"screens\">{{}}</script>"),
            "screens-not-empty",
        ),
    ];
    for (document, kind) in &cases {
        for manifest in [Manifest::Derive, Manifest::AsWritten("{}".to_owned())] {
            let what = format!("{kind} with {manifest:?}");
            let err = failure(build_tree(&[("a.css", "p{}")], document, manifest), &what);
            assert_eq!(err.kind, *kind, "{what}: {}", err.message);
        }
    }
}

#[test]
fn t4_a_screen_without_its_stylesheet_fails() {
    let files = [
        ("shell.js", "export function register() {}\n"),
        (
            "page.js",
            "import { register } from '/ui/assets/shell.js';\n",
        ),
    ];
    let err = failure(
        build_tree(&files, DOC, Manifest::Derive),
        "screen without css",
    );
    assert_eq!(err.kind, "screen-without-css");
    assert!(err.message.contains("page"), "{}", err.message);
}

#[test]
fn t4_a_shorter_name_that_prefixes_a_longer_one_resolves_to_its_own_asset() {
    let json = "{\"k\": 1}\n";
    let files = [("a.js", "export const a = 1;\n"), ("a.json", json)];
    let document = r#"<style id="frame"></style><script type="application/json" id="screens"></script><link href="/ui/assets/a.json">"#;
    let set = build_tree(&files, document, Manifest::Derive).expect("the tree builds");
    let served = format!(
        "a.{}.json",
        &crate::hashing::sha256_hex(json.as_bytes())[..12]
    );
    assert!(
        set.document.contains(&format!("/ui/assets/{served}\"")),
        "{}",
        set.document
    );
}

/// The shell, a control screen (`ctl`, so a manifest that lists nothing fails) and the modules the trees import.
const BASE: &[(&str, &str)] = &[
    (
        "shell.js",
        "export function register() {}\nexport function el() {}\n",
    ),
    ("tooltip.js", "export const tip = 1;\n"),
    ("x.js", "export const x = 1;\n"),
    (
        "ctl.js",
        "import { register } from '/ui/assets/shell.js';\nregister('ctl');\n",
    ),
    ("ctl.css", "p{}"),
];

/// The manifest's stems for BASE plus one module `m.js` (text given) and its `m.css`.
fn screens_with(module: &str) -> Vec<String> {
    let mut files: Vec<(&str, &str)> = BASE.to_vec();
    files.push(("m.js", module));
    files.push(("m.css", "p{}"));
    let set = build_tree(&files, DOC, Manifest::Derive).expect("the tree builds");
    set.manifest
        .iter()
        .map(|(stem, _, _)| stem.clone())
        .collect()
}

#[test]
fn t4_a_module_is_a_screen_only_when_its_header_imports_register_from_the_shell() {
    let screen = vec!["ctl".to_owned(), "m".to_owned()];
    let not_screen = vec!["ctl".to_owned()];
    let cases: &[(&str, &str, &Vec<String>)] = &[
        (
            "register as r",
            "import { register as r } from '/ui/assets/shell.js';\n",
            &screen,
        ),
        (
            "a multi-line import",
            "import {\n  el,\n  register,\n} from '/ui/assets/shell.js';\n",
            &screen,
        ),
        (
            "namespace and side-effect imports first",
            "import * as s from '/ui/assets/tooltip.js';\nimport '/ui/assets/x.js';\nimport { register } from '/ui/assets/shell.js';\n",
            &screen,
        ),
        (
            "only el",
            "import { el } from '/ui/assets/shell.js';\n",
            &not_screen,
        ),
        (
            "register from another module",
            "import { register } from '/ui/assets/x.js';\n",
            &not_screen,
        ),
        (
            "el as register",
            "import { el as register } from '/ui/assets/shell.js';\n",
            &not_screen,
        ),
        (
            "a // comment",
            "// import { register } from '/ui/assets/shell.js'\nexport const m = 1;\n",
            &not_screen,
        ),
        (
            "a /* */ comment over lines",
            "/* notes\nimport { register } from '/ui/assets/shell.js';\n*/\nexport const m = 1;\n",
            &not_screen,
        ),
        (
            "a string after the header",
            "export const m = \"import { register } from '/ui/assets/shell.js'\";\n",
            &not_screen,
        ),
        (
            "a template literal after the header",
            "export const m = `\nimport { register } from '/ui/assets/shell.js';\n`;\n",
            &not_screen,
        ),
    ];
    for (what, module, want) in cases {
        assert_eq!(&screens_with(module), *want, "{what}");
    }
}

#[test]
fn t5_the_real_manifest_is_exactly_the_five_screens() {
    let set = real_built(Manifest::Derive).expect("the real tree builds");
    let stems: Vec<&str> = set
        .manifest
        .iter()
        .map(|(stem, _, _)| stem.as_str())
        .collect();
    assert_eq!(
        stems,
        ["activity", "gateway", "overview", "servers", "tools"]
    );
    // Named not screens: chart and tooltip have js and css but import no register; the rest have no css.
    for stem in [
        "chart",
        "tooltip",
        "activity-list",
        "server-page",
        "server-paths",
        "shell",
    ] {
        assert!(!stems.contains(&stem), "{stem} is not a screen");
    }
    let served: Vec<&str> = set.assets.iter().map(|a| a.served.as_str()).collect();
    for (stem, js, css) in &set.manifest {
        assert!(
            served.contains(&js.as_str()) && served.contains(&css.as_str()),
            "{stem}: {js} {css}"
        );
    }
}

/// What a build gives, in the shape both sides print for T3: the served map, the document's SHA-256, the policy
/// and the manifest's stems; or the failure kind.
fn outcome(result: &Result<ServedSet, BuildError>) -> serde_json::Value {
    match result {
        Ok(set) => {
            let served: serde_json::Map<String, serde_json::Value> = set
                .assets
                .iter()
                .map(|a| (a.plain.clone(), serde_json::Value::from(a.served.clone())))
                .collect();
            let policy = CSP_BASE.trim_end().replace(
                "{frame}",
                &format!(
                    "'sha256-{}'",
                    crate::hashing::sha256_base64(frame_of(&set.document).as_bytes())
                ),
            );
            let stems: Vec<&str> = set
                .manifest
                .iter()
                .map(|(stem, _, _)| stem.as_str())
                .collect();
            serde_json::json!({
                "ok": true,
                "served": served,
                "documentSha256": crate::hashing::sha256_hex(set.document.as_bytes()),
                "csp": policy,
                "manifest": stems,
            })
        }
        Err(err) => serde_json::json!({ "ok": false, "kind": err.kind }),
    }
}

/// Run ui-tests/asset-names.mjs with `input` on stdin and parse what it prints. A missing node or module, or a
/// non-zero exit, fails the row at its assertion with node's stderr: never a skip.
fn node_outcome(input: &serde_json::Value) -> serde_json::Value {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui-tests/asset-names.mjs");
    let mut child = Command::new("node")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("node must be installed");
    child
        .stdin
        .take()
        .expect("node's stdin")
        .write_all(&serde_json::to_vec(input).expect("the input serializes"))
        .expect("node reads its input");
    let output = child.wait_with_output().expect("node exits");
    assert!(
        output.status.success(),
        "{} failed ({}): {}",
        script.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("node prints one JSON outcome")
}

/// The stdin form of a tree for the node module.
fn tree_input(files: &[(&str, &str)], document: &str, manifest: &Manifest) -> serde_json::Value {
    let files: Vec<serde_json::Value> = files
        .iter()
        .map(|(path, text)| {
            serde_json::json!({ "name": path.rsplit('/').next().unwrap_or(path), "path": path, "text": text })
        })
        .collect();
    let manifest = match manifest {
        Manifest::Derive => serde_json::json!("derive"),
        Manifest::AsWritten(text) => serde_json::json!({ "asWritten": text }),
    };
    serde_json::json!({ "files": files, "document": document, "frameCss": "", "manifest": manifest })
}

#[test]
fn t3_node_computes_the_same_set_for_the_real_tree() {
    // Node first: on a broken or missing module the row fails at node's exit-status assertion.
    let node = node_outcome(&serde_json::json!({ "real": true }));
    let rust = outcome(&real_built(Manifest::Derive));
    assert_eq!(
        node, rust,
        "Rust and node agree on the real (normalised) tree"
    );
    assert_eq!(rust["ok"], true, "the real tree builds");
}

#[test]
fn t3_node_builds_or_fails_each_small_tree_as_rust_does() {
    let mut with_module = BASE.to_vec();
    with_module.push((
        "m.js",
        "import { register as r } from '/ui/assets/shell.js';\n",
    ));
    with_module.push(("m.css", "p{}"));
    let mut with_string = BASE.to_vec();
    with_string.push((
        "m.js",
        "export const m = \"import { register } from '/ui/assets/shell.js'\";\n",
    ));
    with_string.push(("m.css", "p{}"));
    let screens = r#"<script type="application/json" id="screens"></script>"#;
    let trees: Vec<(Vec<(&str, &str)>, String, Manifest)> = vec![
        (
            vec![
                ("a.js", "import '/ui/assets/b.js';\n"),
                ("b.js", "import '/ui/assets/a.js';\n"),
            ],
            DOC.to_owned(),
            Manifest::Derive,
        ),
        (
            vec![("a.js", "import '/ui/assets/none.js';\n")],
            DOC.to_owned(),
            Manifest::Derive,
        ),
        (
            vec![("x.woff2", "a"), ("fonts/x.woff2", "b")],
            DOC.to_owned(),
            Manifest::Derive,
        ),
        (vec![("a.css", "p{}")], screens.to_owned(), Manifest::Derive),
        (
            vec![("a.css", "p{}")],
            screens.to_owned(),
            Manifest::AsWritten("{}".to_owned()),
        ),
        (
            vec![("a.css", "p{}")],
            format!("<style id=\"frame\">\n</style>{screens}"),
            Manifest::Derive,
        ),
        (
            vec![
                ("shell.js", "export function register() {}\n"),
                (
                    "page.js",
                    "import { register } from '/ui/assets/shell.js';\n",
                ),
            ],
            DOC.to_owned(),
            Manifest::Derive,
        ),
        (with_module, DOC.to_owned(), Manifest::Derive),
        (with_string, DOC.to_owned(), Manifest::Derive),
    ];
    for (files, document, manifest) in &trees {
        let node = node_outcome(&tree_input(files, document, manifest));
        let rust = outcome(&build_tree(files, document, manifest.clone()));
        assert_eq!(node, rust, "tree {files:?}");
    }
}
