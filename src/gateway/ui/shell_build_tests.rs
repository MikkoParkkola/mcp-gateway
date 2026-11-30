// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The served set is computed from the asset files, never written by hand: T1 its names are honest hashes and
//! every reference resolves, T2b (C3 only) the rename to plain names changed no served name, policy or document
//! byte outside the screens element, T3 the node module computes the same, T4 small trees build or fail by kind,
//! T5 the screens manifest follows the rule.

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

/// The real tree, built as the routes build it.
fn real_built() -> Result<ServedSet, BuildError> {
    build_set(SOURCES, SOURCE_DOCUMENT, FRAME_CSS)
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
    let set = real_built().expect("the real tree builds");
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
        .filter(|a| {
            let ext = std::path::Path::new(&a.plain).extension();
            ext.is_some_and(|e| e.eq_ignore_ascii_case("css") || e.eq_ignore_ascii_case("js"))
        })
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

/// The served names the hashed pipeline gives this exact content: `rehash_ui_assets.py` run on the release line at
/// f4ccc44455 plus C2's one comment edit to shell.js (built in a throwaway tree, never committed), so T2b proves the
/// rename to plain names changed nothing the old tool would have served. T2b goes at C4 with the rehash script: a
/// pin of hashes would make every later asset edit touch it.
const C2_SERVED: [&str; 25] = [
    "BigShoulders-700.5faff1f81ec2.woff2",
    "BigShoulders-800.dee5cd68621c.woff2",
    "Overpass-400.3d4945e84023.woff2",
    "OverpassMono-400.9b51e031ff0d.woff2",
    "activity-list.3e4eec96100d.js",
    "activity.237d685089d2.css",
    "activity.fa2d9c5ea6e9.js",
    "chart.812bfa2e8150.css",
    "chart.8550502f9f4c.js",
    "gateway.896c5131000b.css",
    "gateway.e58bd2b7e764.js",
    "overview.29422e52622e.css",
    "overview.87d0b7f0ebc0.js",
    "server-page.92dd802bf3c0.js",
    "server-paths.15a075bb0cb1.js",
    "servers.56513a8d29bd.js",
    "servers.6a5b5d4dc8df.css",
    "shell.41809b035384.css",
    "shell.e2937a34ba1f.js",
    "shell.nojs.4e34f233c1ba.css",
    "tips.58aab273385b.json",
    "tools.0af823ca0bc6.js",
    "tools.49b4ad43fcf0.css",
    "tooltip.5251c22696fd.css",
    "tooltip.f6afaacd800f.js",
];

/// SHA-256 of that pipeline's served document with its screens element emptied.
const C2_DOCUMENT_WITHOUT_SCREENS: &str =
    "c20bcf88b56a1550c47ac741bf68058b9b6c564afd0c0190d4426a1bc79902cb";

/// That pipeline's screens element, as it was written (its order is not the derived one).
const C2_SCREENS: &str = r#"{"overview": {"js": "/ui/assets/overview.87d0b7f0ebc0.js", "css": "/ui/assets/overview.29422e52622e.css"}, "tools": {"js": "/ui/assets/tools.0af823ca0bc6.js", "css": "/ui/assets/tools.49b4ad43fcf0.css"}, "gateway": {"js": "/ui/assets/gateway.e58bd2b7e764.js", "css": "/ui/assets/gateway.896c5131000b.css"}, "activity": {"js": "/ui/assets/activity.fa2d9c5ea6e9.js", "css": "/ui/assets/activity.237d685089d2.css"}, "servers": {"js": "/ui/assets/servers.56513a8d29bd.js", "css": "/ui/assets/servers.6a5b5d4dc8df.css"}}"#;

/// A document's screens element content, and the document with that content cut out.
fn split_screens(document: &str) -> (String, &str) {
    let open = r#"<script type="application/json" id="screens">"#;
    let start = document.find(open).expect("a screens element") + open.len();
    let end = start
        + document[start..]
            .find("</script>")
            .expect("a closed screens element");
    (
        format!("{}{}", &document[..start], &document[end..]),
        &document[start..end],
    )
}

/// C3 only (goes at C4): the rename to plain names changed no served name, no policy and no document byte
/// outside the screens element, whose derived manifest equals C2's written one as parsed JSON.
#[test]
fn t2b_the_rename_changed_no_served_name_policy_or_document_byte() {
    let set = real_built().expect("the real tree builds");
    let mut names: Vec<&str> = set.assets.iter().map(|a| a.served.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, C2_SERVED, "every served name equals C2's");
    let golden = include_str!("csp.golden").trim_end();
    let policy = CSP_BASE.trim_end().replace(
        "{frame}",
        &format!(
            "'sha256-{}'",
            crate::hashing::sha256_base64(frame_of(&set.document).as_bytes())
        ),
    );
    assert_eq!(
        policy, golden,
        "the built document's policy equals C2's (csp.golden)"
    );
    assert_eq!(csp(), golden, "the served policy equals C2's");
    let (bare, screens) = split_screens(&set.document);
    assert_eq!(
        crate::hashing::sha256_hex(bare.as_bytes()),
        C2_DOCUMENT_WITHOUT_SCREENS,
        "the document equals C2's outside the screens element"
    );
    let parse = |text: &str| serde_json::from_str::<serde_json::Value>(text).expect("screens JSON");
    assert_eq!(
        parse(screens),
        parse(C2_SCREENS),
        "the derived manifest equals C2's written one as JSON"
    );
}

/// A document with exactly one empty frame element and one empty screens element.
const DOC: &str =
    r#"<style id="frame"></style><script type="application/json" id="screens"></script>"#;

/// A small tree in source form: (path under shell/, text). The file name is the path's last segment.
fn build_tree(files: &[(&str, &str)], document: &str) -> Result<ServedSet, BuildError> {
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
    build_set(&sources, document, "")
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

/// What a small tree must give.
#[derive(Debug)]
enum Want {
    /// The build fails with this kind, and its message names each of these.
    Fails(&'static str, &'static [&'static str]),
    /// The build succeeds, and the manifest's stems are exactly these.
    Screens(&'static [&'static str]),
    /// The build succeeds, and the built document holds this text (the prefix case).
    DocumentHolds(String),
}

/// One small tree: T4 checks what it must give, T3 that node gives the same outcome. One list, so the two
/// rows can never cover different trees.
struct Tree {
    what: String,
    files: Vec<(&'static str, &'static str)>,
    document: String,
    want: Want,
}

/// Every small tree T4 and T3 run.
#[allow(clippy::too_many_lines)] // one table of trees, one entry per case
fn small_trees() -> Vec<Tree> {
    let tree =
        |what: &str, files: Vec<(&'static str, &'static str)>, document: String, want| Tree {
            what: what.to_owned(),
            files,
            document,
            want,
        };
    let mut trees = vec![
        tree(
            "a cycle",
            vec![
                ("a.js", "import '/ui/assets/b.js';\n"),
                ("b.js", "import '/ui/assets/a.js';\n"),
            ],
            DOC.to_owned(),
            Want::Fails("cycle", &["a.js", "b.js"]),
        ),
        tree(
            "a reference to a name not in the tree",
            vec![("a.js", "import '/ui/assets/none.js';\n")],
            DOC.to_owned(),
            Want::Fails("unknown-reference", &["none.js"]),
        ),
        tree(
            "two sources with one file name",
            vec![("x.woff2", "a"), ("fonts/x.woff2", "b")],
            DOC.to_owned(),
            Want::Fails("name-collision", &["fonts/x.woff2", "x.woff2"]),
        ),
        tree(
            "a screen without its stylesheet",
            vec![
                ("shell.js", "export function register() {}\n"),
                (
                    "page.js",
                    "import { register } from '/ui/assets/shell.js';\n",
                ),
            ],
            DOC.to_owned(),
            Want::Fails("screen-without-css", &["page"]),
        ),
    ];
    let frame = r#"<style id="frame"></style>"#;
    let screens = r#"<script type="application/json" id="screens"></script>"#;
    let elements = [
        ("no frame element", screens.to_owned(), "frame-elements"),
        (
            "two frame elements",
            format!("{frame}{frame}{screens}"),
            "frame-elements",
        ),
        (
            "a frame holding a newline",
            format!("<style id=\"frame\">\n</style>{screens}"),
            "frame-not-empty",
        ),
        ("no screens element", frame.to_owned(), "screens-elements"),
        (
            "two screens elements",
            format!("{frame}{screens}{screens}"),
            "screens-elements",
        ),
        (
            "a screens element holding text",
            format!("{frame}<script type=\"application/json\" id=\"screens\">{{}}</script>"),
            "screens-not-empty",
        ),
    ];
    for (what, document, kind) in elements {
        trees.push(tree(
            what,
            vec![("a.css", "p{}")],
            document,
            Want::Fails(kind, &[]),
        ));
    }
    let json = "{\"k\": 1}\n";
    let served = format!(
        "a.{}.json",
        &crate::hashing::sha256_hex(json.as_bytes())[..12]
    );
    trees.push(tree(
        "a shorter name that prefixes a longer one",
        vec![("a.js", "export const a = 1;\n"), ("a.json", json)],
        format!("{DOC}<link href=\"/ui/assets/a.json\">"),
        Want::DocumentHolds(format!("/ui/assets/{served}\"")),
    ));
    let recognition: [(&str, &'static str, bool); 10] = [
        (
            "register as r",
            "import { register as r } from '/ui/assets/shell.js';\n",
            true,
        ),
        (
            "a multi-line import",
            "import {\n  el,\n  register,\n} from '/ui/assets/shell.js';\n",
            true,
        ),
        (
            "namespace and side-effect imports first",
            "import * as s from '/ui/assets/tooltip.js';\nimport '/ui/assets/x.js';\nimport { register } from '/ui/assets/shell.js';\n",
            true,
        ),
        (
            "only el",
            "import { el } from '/ui/assets/shell.js';\n",
            false,
        ),
        (
            "register from another module",
            "import { register } from '/ui/assets/x.js';\n",
            false,
        ),
        (
            "el as register",
            "import { el as register } from '/ui/assets/shell.js';\n",
            false,
        ),
        (
            "a // comment",
            "// import { register } from '/ui/assets/shell.js'\nexport const m = 1;\n",
            false,
        ),
        (
            "a /* */ comment over lines",
            "/* notes\nimport { register } from '/ui/assets/shell.js';\n*/\nexport const m = 1;\n",
            false,
        ),
        (
            "a string after the header",
            "export const m = \"import { register } from '/ui/assets/shell.js'\";\n",
            false,
        ),
        (
            "a template literal after the header",
            "export const m = `\nimport { register } from '/ui/assets/shell.js';\n`;\n",
            false,
        ),
    ];
    for (what, module, screen) in recognition {
        let mut files = BASE.to_vec();
        files.push(("m.js", module));
        files.push(("m.css", "p{}"));
        let stems: &'static [&'static str] = if screen { &["ctl", "m"] } else { &["ctl"] };
        let want = Want::Screens(stems);
        trees.push(tree(what, files, DOC.to_owned(), want));
    }
    trees
}

#[test]
fn t4_each_small_tree_builds_or_fails_as_it_must() {
    for tree in small_trees() {
        let result = build_tree(&tree.files, &tree.document);
        match &tree.want {
            Want::Fails(kind, named) => {
                let err = failure(result, &tree.what);
                assert_eq!(err.kind, *kind, "{}: {}", tree.what, err.message);
                for name in *named {
                    assert!(
                        err.message.contains(name),
                        "{}: {name} not in {}",
                        tree.what,
                        err.message
                    );
                }
            }
            Want::Screens(stems) => {
                let set = result.unwrap_or_else(|err| panic!("{}: {err:?}", tree.what));
                let got: Vec<&str> = set
                    .manifest
                    .iter()
                    .map(|(stem, _, _)| stem.as_str())
                    .collect();
                assert_eq!(got, *stems, "{}", tree.what);
            }
            Want::DocumentHolds(text) => {
                let set = result.unwrap_or_else(|err| panic!("{}: {err:?}", tree.what));
                assert!(
                    set.document.contains(text.as_str()),
                    "{}: {}",
                    tree.what,
                    set.document
                );
            }
        }
    }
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

#[test]
fn t5_the_real_manifest_is_exactly_the_five_screens() {
    let set = real_built().expect("the real tree builds");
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
fn tree_input(files: &[(&str, &str)], document: &str) -> serde_json::Value {
    let files: Vec<serde_json::Value> = files
        .iter()
        .map(|(path, text)| {
            serde_json::json!({ "name": path.rsplit('/').next().unwrap_or(path), "path": path, "text": text })
        })
        .collect();
    serde_json::json!({ "files": files, "document": document, "frameCss": "" })
}

#[test]
fn t3_node_computes_the_same_set_for_the_real_tree() {
    // Node first: on a broken or missing module the row fails at node's exit-status assertion.
    let node = node_outcome(&serde_json::json!({ "real": true }));
    let rust = outcome(&real_built());
    assert_eq!(node, rust, "Rust and node agree on the real tree");
    assert_eq!(rust["ok"], true, "the real tree builds");
}

#[test]
fn t3_node_builds_or_fails_each_small_tree_as_rust_does() {
    // The same list T4 runs (small_trees), so parity covers every T4 tree.
    for tree in small_trees() {
        let node = node_outcome(&tree_input(&tree.files, &tree.document));
        let rust = outcome(&build_tree(&tree.files, &tree.document));
        assert_eq!(node, rust, "{}", tree.what);
    }
}
