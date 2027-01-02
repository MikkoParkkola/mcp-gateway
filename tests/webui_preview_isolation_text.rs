// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The classic page's preview panel states only the isolation the host
//! reported: the planned text from the describe answer's `sandbox_plan`
//! (conditional), the applied text from the listing's `preview.isolation`,
//! and nothing once a start fails. The page's own functions are cut out of
//! `index.html` and run under node against a small DOM stub.

use std::process::Command;

const INDEX: &str = include_str!("../src/gateway/ui/index.html");

/// `[async ]function <name>(...) { ... }` as the page defines it, closing
/// brace at column 0.
fn page_function(name: &str) -> &'static str {
    let head = format!("function {name}(");
    let Some(at) = INDEX.find(&head) else {
        panic!("index.html defines no function {name}");
    };
    let start = if INDEX[..at].ends_with("async ") {
        at - 6
    } else {
        at
    };
    let Some(end) = INDEX[at..].find("\n}\n") else {
        panic!("function {name} has no closing brace at column 0");
    };
    &INDEX[start..at + end + 2]
}

/// A DOM stub just big enough for the preview panel: elements with children,
/// a text field and a class, and the panel's own lookups.
const STUB: &str = r"
class El {
  constructor(tag) { this.tag = tag; this.className = ''; this.textContent = ''; this.children = []; this.style = {}; this.parent = null; this.handlers = []; }
  adopt(c) { c.parent = this; return c; }
  appendChild(c) { this.children.push(this.adopt(c)); return c; }
  append(...cs) { cs.forEach(c => this.appendChild(c)); }
  prepend(c) { this.children.unshift(this.adopt(c)); }
  replaceChildren(...cs) { this.children = []; cs.forEach(c => this.appendChild(c)); }
  addEventListener(type, handler) { this.handlers.push(handler); }
  click() { this.handlers.forEach(h => h()); }
  querySelector() { return null; }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this); }
  querySelectorAll(sel) {
    const found = [];
    const walk = n => n.children.forEach(c => { if ('.' + c.className === sel) found.push(c); walk(c); });
    walk(this);
    return found;
  }
}
const panel = new El('div');
const note = new El('div');
const previewButton_ = new El('button');
globalThis.document = {
  createElement: t => new El(t),
  getElementById: id => ({ 'add-server-msg': note, 'preview-tools-btn': previewButton_ })[id] || null,
};
globalThis.addPreviewPanel = () => panel;
globalThis.clearAddPreview = () => {};
globalThis.addServerBody = () => ({ body: {} });
let addPreviewGen = 0;
let addPreview = null;
const errors = [];
globalThis.addPreviewError = t => errors.push(t);
globalThis.setStartRunning = () => {};
let reply;
globalThis.postPreview = async () => { if (reply instanceof Error) throw reply; return reply; };
const texts = () => panel.querySelectorAll('.sandbox-text').map(n => n.textContent);
const visible = () => { const out = []; const walk = n => { if (n.textContent) out.push(n.textContent); n.children.forEach(walk); }; walk(panel); return out.join('\n'); };
const find = (n, label) => (n.textContent === label ? n : n.children.map(c => find(c, label)).find(x => x));
const describe = plan => renderDescribed({ transport: 'stdio', sandbox_plan: plan }, {}, 'tok', addPreviewGen);
";

const PAGE_FUNCTIONS: [&str; 12] = [
    "previewEl",
    "previewButton",
    "withheldText",
    "plannedSandboxText",
    "appliedSandboxText",
    "killedText",
    "clearSandboxText",
    "previewServerTools",
    "renderDescribed",
    "startServerPreview",
    "mergeTools",
    "renderPreviewTools",
];

/// Run `scenario` with the page's functions and the stub, and return the
/// JSON it prints.
fn run_page(scenario: &str) -> serde_json::Value {
    let source: String = PAGE_FUNCTIONS.iter().map(|n| page_function(n)).collect();
    let script = format!("{STUB}\n{source}\n(async () => {{\n{scenario}\n}})();");
    let output = Command::new("node")
        .args(["--input-type=module", "-e", &script])
        .output()
        .expect("node is required: this test runs the page's own JavaScript");
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the scenario prints JSON")
}

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|s| s.as_str().expect("a string").to_owned())
        .collect()
}

/// PAGE.1: a usable plan shows one conditional paragraph carrying the
/// host's value verbatim, as text; no usable plan shows none.
#[test]
fn the_describe_step_shows_the_planned_text_as_text() {
    let shown = run_page(
        r"
const markup = '<img src=x onerror=alert(1)>';
describe({ status: 'planned', network: { run: markup } });
const planned = texts();
const unlikely = (describe({ status: 'planned', network: { run: 'an-unlikely-value' } }), texts());
const none = [null, undefined, {}, { status: 'refused', network: { run: 'none' } },
  { status: 'planned' }, { status: 'planned', network: {} }, { status: 'planned', network: { run: '' } }]
  .map(p => (describe(p), texts().length));
console.log(JSON.stringify({ planned, unlikely, none, markup }));
",
    );
    let planned = strings(&shown["planned"]);
    assert_eq!(planned.len(), 1, "{planned:?}");
    let markup = shown["markup"].as_str().expect("markup");
    assert!(
        planned[0].contains(markup),
        "not shown verbatim as text: {planned:?}"
    );
    assert!(
        planned[0].to_lowercase().contains("if setup succeeds"),
        "{planned:?}"
    );
    let unlikely = strings(&shown["unlikely"]);
    assert!(
        unlikely.len() == 1 && unlikely[0].contains("an-unlikely-value"),
        "{unlikely:?}"
    );
    assert_eq!(shown["none"], serde_json::json!([0, 0, 0, 0, 0, 0, 0]));
}

/// PAGE.2: the applied text states the members the record carries, each
/// beside its own label, and nothing else.
#[test]
fn applied_text_states_only_the_members_reported() {
    let shown = run_page(
        r"
const cases = [
  { os: 'an-os', network: { run: 'a-run', fetch: 'a-fetch' } },
  { network: { fetch: 'a-fetch' } },
  { network: { run: 'a-run' } },
  { os: 'an-os' },
  null, undefined, {}, { network: {} },
];
console.log(JSON.stringify(cases.map(appliedSandboxText)));
",
    );
    assert_eq!(
        strings(&shown),
        [
            "Isolation applied: platform an-os; network (run): a-run; network (fetch): a-fetch.",
            "Isolation applied: network (fetch): a-fetch.",
            "Isolation applied: network (run): a-run.",
            "Isolation applied: platform an-os.",
            "",
            "",
            "",
            "",
        ]
    );
}

/// PAGE.2: a listing replaces the planned paragraph with the applied one,
/// from `preview.isolation` only; without a record nothing is shown.
#[test]
fn a_listing_shows_the_applied_text_in_place_of_the_planned_one() {
    let shown = run_page(
        r"
const start = new El('button');
const answer = isolation => ({ status: 200, body: { tools: [], preview: { isolation } } });
describe({ status: 'planned', network: { run: 'planned-run' } });
const before = texts();
reply = answer({ os: 'an-os', network: { run: 'applied-run' } });
await startServerPreview({}, 'tok', addPreviewGen, start);
const applied = texts();
describe({ status: 'planned', network: { run: 'planned-run' } });
reply = answer(undefined);
await startServerPreview({}, 'tok', addPreviewGen, start);
const missing = texts();
const missingAll = visible();
console.log(JSON.stringify({ before, applied, missing, missingAll }));
",
    );
    assert_eq!(strings(&shown["before"]).len(), 1);
    assert_eq!(
        strings(&shown["applied"]),
        ["Isolation applied: platform an-os; network (run): applied-run."]
    );
    assert_eq!(strings(&shown["missing"]), Vec::<String>::new());
    let everything = shown["missingAll"].as_str().expect("text").to_lowercase();
    assert!(
        !everything.contains("isolat") && !everything.contains("planned-run"),
        "a listing without a record still claims isolation: {everything:?}"
    );
}

/// The page names the folders whose entry names a preview may list, which
/// only a macOS report has; an empty list adds nothing.
#[test]
fn the_applied_text_names_the_folders_that_can_only_be_listed() {
    let shown = run_page(
        r"
const cases = [['/'], []].map(listed_only => ({ os: 'an-os', listed_only }));
console.log(JSON.stringify(cases.map(appliedSandboxText)));
",
    );
    assert_eq!(
        strings(&shown),
        [
            "Isolation applied: platform an-os; folders whose entry names can be listed, \
             which opens nothing in them: /.",
            "Isolation applied: platform an-os.",
        ]
    );
}

/// The page names the folders a preview may stat and not read, which only a
/// macOS report has; an empty list adds nothing.
#[test]
fn the_applied_text_names_the_folders_read_by_stat_only() {
    let shown = run_page(
        r"
const cases = [['/private', '/private/tmp'], []].map(stat_only => ({ os: 'an-os', stat_only }));
console.log(JSON.stringify(cases.map(appliedSandboxText)));
",
    );
    assert_eq!(
        strings(&shown),
        [
            "Isolation applied: platform an-os; folders whose metadata alone can be read, \
             not their contents: /private, /private/tmp.",
            "Isolation applied: platform an-os.",
        ]
    );
}

/// A macOS report also says on the page what its cleanup does and what it
/// cannot find; a Linux one reads as it did.
#[test]
fn the_applied_text_states_the_cleanup_on_macos_only() {
    let shown = run_page(
        r"
const cases = ['macos', 'linux'].map(os => ({ os, network: { run: 'none' }, cleanup: 'a-cleanup' }));
console.log(JSON.stringify(cases.map(appliedSandboxText)));
",
    );
    assert_eq!(
        strings(&shown),
        [
            "Isolation applied: platform macos; network (run): none; cleanup: a-cleanup.",
            "Isolation applied: platform linux; network (run): none.",
        ]
    );
}

/// No macOS text calls a process gone or stopped, or its end clean: neither
/// the page before and after a full macOS answer, nor any text in the source
/// of the macOS sandbox and of the preview's answers. "teardown stopped" there
/// is a log line about the teardown.
#[test]
fn no_macos_text_says_gone_stopped_or_clean() {
    let claim = regex::Regex::new(r"(?i)\b(gone|stops|stopped|clean)\b").expect("a pattern");
    let shown = run_page(
        r"
const planned = (describe({ status: 'planned', network: { run: 'none' } }), visible());
reply = { status: 200, body: { tools: [], preview: {
  isolation: { os: 'macos', network: { run: 'none' }, cleanup: 'a-cleanup' },
  teardown: { ms: 3, group: 122, killed: [123], cause: 'its processes together passed 4 GiB' } } } };
await startServerPreview({}, 'tok', addPreviewGen, new El('button'));
console.log(JSON.stringify([planned, visible()]));
",
    );
    let shown = strings(&shown);
    let before = "The preview starts stdio once, lists its tools, then ends. Nothing is saved.";
    assert!(shown[0].contains(before), "{}", shown[0]);
    for text in shown {
        assert!(!claim.is_match(&text), "{text}");
    }

    let literal =
        regex::Regex::new(r##"(?s)r#".*?"#|'\\?"'|"(?:[^"\\]|\\.)*""##).expect("a pattern");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let dir = src.join("preview_sandbox/macos");
    let answers = [
        "preview_sandbox/preview.rs",
        "gateway/ui/preview_command.rs",
    ];
    let mut texts = 0;
    for path in std::fs::read_dir(dir)
        .expect("the macOS sandbox's source")
        .map(|entry| entry.expect("an entry").path())
        .chain(answers.map(|file| src.join(file)))
    {
        let name = path.file_name().expect("a name").to_string_lossy();
        if !name.ends_with(".rs") || name.ends_with("tests.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("readable");
        let code: Vec<&str> = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        for text in literal.find_iter(&code.join("\n")) {
            texts += 1;
            let text = text.as_str().replace("teardown stopped", "");
            let logged = text.contains("its end was not clean");
            assert!(logged || !claim.is_match(&text), "{name}: {text}");
        }
    }
    assert!(texts > 100, "only {texts} texts read");
}

/// The page names the processes a preview's end killed, by pid, in one line
/// under the isolation text, its process group in another, and says in one
/// line why the preview itself was killed after its listing; with none of
/// them it adds no line. An end that did not finish shows the answer's own
/// words, with what was killed and what was not.
#[test]
fn a_listing_names_the_processes_its_end_killed_and_only_then() {
    let shown = run_page(
        r"
const shownFor = async teardown => {
  describe(null);
  reply = { status: 200, body: { tools: [], preview: { isolation: { os: 'an-os' }, teardown } } };
  await startServerPreview({}, 'tok', addPreviewGen, new El('button'));
  return visible().split('\n');
};
const none = await shownFor({ ms: 3 });
const killed = await shownFor({ ms: 3, killed: [123, 124] });
const memory = await shownFor({ ms: 3, cause: 'its processes together passed 4 GiB' });
const group = await shownFor({ ms: 3, group: 122, killed: [123] });
describe(null);
reply = { status: 500, body: {}, error: 'process group 122 killed; processes found, not killed: 124' };
await startServerPreview({}, 'tok', addPreviewGen, new El('button'));
console.log(JSON.stringify({ none, killed, memory, group, errors }));
",
    );
    assert_eq!(
        strings(&shown["group"])[1..3],
        [
            "Process group 122 killed.",
            "Killed outside the preview's process group: 123."
        ]
    );
    assert_eq!(
        strings(&shown["errors"]),
        ["Preview failed: process group 122 killed; processes found, not killed: 124"]
    );
    let (none, mut killed) = (strings(&shown["none"]), strings(&shown["killed"]));
    assert_eq!(killed.len(), none.len() + 1, "{killed:?}");
    assert_eq!(
        killed.remove(1),
        "Killed outside the preview's process group: 123, 124."
    );
    assert_eq!(killed, none, "nothing else changed");
    let mut memory = strings(&shown["memory"]);
    assert_eq!(memory.len(), none.len() + 1, "{memory:?}");
    assert_eq!(
        memory.remove(1),
        "The preview was killed after it listed its tools: its processes together passed 4 GiB."
    );
    assert_eq!(memory, none, "nothing else changed");
}

/// PAGE.2: a failed start, refused or thrown, leaves no isolation claim; a
/// stale answer changes nothing.
#[test]
fn a_failed_start_clears_the_planned_text_and_a_stale_answer_changes_nothing() {
    let shown = run_page(
        r"
const start = () => new El('button');
const planned = { status: 'planned', network: { run: 'planned-run' } };
describe(planned);
reply = { status: 409, body: {}, error: 'refused' };
await startServerPreview({}, 'tok', addPreviewGen, start());
const refused = texts();
const refusedAll = visible();
describe(planned);
reply = new Error('boom');
await startServerPreview({}, 'tok', addPreviewGen, start());
const thrown = texts();
const thrownAll = visible();
describe(planned);
const kept = texts();
reply = { status: 200, body: { tools: [], preview: { isolation: { os: 'x' } } } };
await startServerPreview({}, 'tok', addPreviewGen - 1, start());
const stale = texts();
console.log(JSON.stringify({ refused, refusedAll, thrown, thrownAll, kept, stale, errors }));
",
    );
    assert!(strings(&shown["refused"]).is_empty(), "{shown}");
    assert!(strings(&shown["thrown"]).is_empty(), "{shown}");
    for left in ["refusedAll", "thrownAll"] {
        let text = shown[left].as_str().expect("text").to_lowercase();
        assert!(
            !text.contains("isolat") && !text.contains("planned-run"),
            "{left}: a failed start still claims isolation: {text:?}"
        );
    }
    assert_eq!(
        shown["stale"], shown["kept"],
        "a stale answer changed the panel"
    );
    assert_eq!(strings(&shown["errors"]).len(), 2, "{shown}");
}

/// PAGE.1 and PAGE.2 end to end: the Preview step's 202 answer reaches the
/// describe renderer, and the Start button it draws starts the listing step.
#[test]
fn the_preview_and_start_steps_are_connected_to_the_isolation_text() {
    let shown = run_page(
        r"
reply = { status: 202, body: { confirm: 'tok', preview: { transport: 'stdio',
  sandbox_plan: { status: 'planned', network: { run: 'wired-run' } } } } };
await previewServerTools();
const planned = texts();
const start = find(panel, 'Start preview');
reply = { status: 200, body: { tools: [], preview: { isolation: { network: { run: 'wired-applied' } } } } };
start.click();
await new Promise(resolve => setTimeout(resolve, 0));
const applied = texts();
console.log(JSON.stringify({ planned, applied, found: !!start }));
",
    );
    let planned = strings(&shown["planned"]);
    assert!(
        planned.len() == 1 && planned[0].contains("wired-run"),
        "the Preview step does not show the planned text: {shown}"
    );
    assert_eq!(
        strings(&shown["applied"]),
        ["Isolation applied: network (run): wired-applied."],
        "the Start button does not show the applied text"
    );
}
