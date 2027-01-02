// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The capability commands against a served router: for the same admin key,
//! each `cap remote` command and the web UI's own request give the same
//! status, body, capability files and audit record.

use serde_json::{Value, json};

use super::{BEARER, CliExit, Gw, Ran, VIEWER, agree, cli, upstream};

/// The capability directory a gateway in `dir` serves, made.
pub(super) fn dirs(dir: &tempfile::TempDir) -> Vec<String> {
    let caps = dir.path().join("caps");
    std::fs::create_dir_all(&caps).expect("the capability directory is made");
    vec![caps.to_string_lossy().into_owned()]
}

/// The text a comparison of `gw`'s answer reads as a placeholder: the secret
/// references `body` names, the confirmation a preview mints (sealed per
/// gateway), and the gateway's own capability directory.
pub(super) fn refs(body: &Value, side: &str, gw: &Gw) -> Vec<String> {
    let mut found = super::references(body, side);
    found.extend(body["confirm"].as_str().map(str::to_owned));
    found.push(gw.caps_dir());
    found
}

impl Gw {
    /// The capability directory's path: it differs between two gateways, so
    /// a comparison reads it as a placeholder.
    pub(super) fn caps_dir(&self) -> String {
        self.dir.path().join("caps").to_string_lossy().into_owned()
    }

    /// Every file in the capability directory, by name, with its text.
    fn caps_files(&self) -> Vec<(String, String)> {
        let mut files: Vec<_> = std::fs::read_dir(self.dir.path().join("caps"))
            .expect("the capability directory reads")
            .map(|entry| {
                let path = entry.expect("an entry").path();
                let name = path.file_name().expect("a file name");
                (
                    name.to_string_lossy().into_owned(),
                    std::fs::read_to_string(&path).expect("a capability file reads"),
                )
            })
            .collect();
        files.sort();
        files
    }
}

/// `backends preview`'s describe step, the only request the command sends
/// without a confirmation: the same status, body (the sealed confirmation read
/// as a placeholder), `gateway.yaml` and audit record as the UI's request. The
/// describe starts nothing and changes no config; its audit record is the
/// outer mutation record every UI POST gets.
#[tokio::test]
async fn backends_preview_describe_matches_the_ui() {
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    step(
        (&ui_gw, &cli_gw),
        (202, CliExit::Ok),
        (
            reqwest::Method::POST,
            "/ui/api/previews",
            Some((
                "application/json",
                json!({"name": "probe", "url": "https://example.com/mcp"})
                    .to_string()
                    .into_bytes(),
            )),
            None,
        ),
        &[
            "backends",
            "preview",
            "probe",
            "--url",
            "https://example.com/mcp",
        ],
    )
    .await;
}

/// A confirmed preview's answer with the two measured durations zeroed
/// (`preview.elapsed_ms` and `preview.teardown.ms` differ between any two
/// runs, here 3 against 2): each must be present and a non-negative number
/// first, so a missing or malformed one still fails; every other byte must
/// still match. A body that is not JSON is returned unchanged.
fn without_timings(bytes: &[u8]) -> Vec<u8> {
    let Ok(mut body) = serde_json::from_slice::<Value>(bytes) else {
        return bytes.to_vec();
    };
    if let Some(preview) = body.get_mut("preview") {
        let zero = |name: &str, slot: &mut Value| {
            assert!(
                slot.as_u64().is_some(),
                "{name} is a non-negative number: {slot}"
            );
            *slot = json!(0);
        };
        zero("preview.elapsed_ms", &mut preview["elapsed_ms"]);
        zero("preview.teardown.ms", &mut preview["teardown"]["ms"]);
    }
    serde_json::to_vec(&body).expect("a JSON value serialises")
}

/// `backends preview`'s confirmed run, the second request: the UI describes
/// then confirms with the token it was given, on one gateway; the command does
/// the same on the other, with the question answered yes. The same status,
/// body, `gateway.yaml` and audit record. The server is the fixture's loopback
/// upstream: whatever the gateway's destination rule answers for it, both
/// sides must answer alike.
#[tokio::test]
async fn backends_preview_confirmed_run_matches_the_ui() {
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    let body = json!({"name": "probe", "url": url});
    let post = |gw: &Gw, body: Value| {
        let bytes = body.to_string().into_bytes();
        let base = gw.base.clone();
        async move {
            let response = reqwest::Client::new()
                .post(format!("{base}/ui/api/previews"))
                .bearer_auth(BEARER)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes)
                .send()
                .await
                .expect("the gateway answers");
            let status = response.status().as_u16();
            (
                status,
                response.bytes().await.expect("the body reads").to_vec(),
            )
        }
    };
    let (described_status, described) = post(&ui_gw, body.clone()).await;
    assert_eq!(described_status, 202, "premise: the describe is accepted");
    let token = serde_json::from_slice::<Value>(&described).expect("a JSON describe")["confirm"]
        .as_str()
        .expect("the describe carries a confirmation")
        .to_owned();
    let mut confirmed = body;
    confirmed["confirm"] = json!(token);
    let before = (ui_gw.caps_files(), cli_gw.caps_files());
    let answer = post(&ui_gw, confirmed).await;
    let answer = (answer.0, without_timings(&answer.1));
    let argv = ["backends", "preview", "probe", "--url", url.as_str()];
    let mut words = argv.to_vec();
    words.extend(["--gateway", cli_gw.base.as_str()]);
    let (out, raw) = crate::commands::remote_import::run_preview_for_tests(&words, BEARER).await;
    let raw = raw.expect("the gateway answered the confirmed run");
    // A preview starts a server and lists its tools: it writes no capability.
    assert_eq!(
        (ui_gw.caps_files(), cli_gw.caps_files()),
        before,
        "a confirmed preview writes no capability file"
    );
    // The command prints exactly what its own request got, timings included;
    // only the comparison between the two gateways zeroes them.
    assert_eq!(
        super::json_of(out.stdout(), "CLI stdout"),
        super::json_of(&raw.1, "CLI raw"),
        "stdout is the gateway's body"
    );
    let ran = Ran {
        exit: out.exit(),
        stdout: without_timings(out.stdout()),
        stderr: out.stderr().to_owned(),
        raw: (raw.0, without_timings(&raw.1)),
    };
    // The preview must really have run: a shared refusal proves nothing.
    assert_eq!(answer.0, 200, "the confirmed preview runs");
    let ran_body = super::json_of(&answer.1, "UI confirmed answer");
    assert_eq!(
        ran_body["preview"]["package"]["name"], "parity-upstream",
        "the fixture's upstream answered: {ran_body}"
    );
    eprintln!("parity step {argv:?}: UI {}, CLI {}", answer.0, ran.raw.0);
    agree((&ui_gw, &cli_gw), &argv, (&answer, CliExit::Ok), &ran);
}

/// An `OpenAPI` document with one operation.
const SPEC: &str = "openapi: 3.0.0\nservers:\n  - url: https://api.example.com\ninfo:\n  title: probe\n  version: \"1\"\npaths:\n  /ping:\n    get:\n      operationId: ping\n      responses:\n        \"200\":\n          description: ok\n";

/// `cap import --preview` and `cap import` with an inline spec: the same
/// answer, and the same capability files written, as the UI's two requests.
/// A spec that does not parse is refused alike.
#[tokio::test]
async fn cap_import_matches_the_ui() {
    use reqwest::Method;
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    let pair = (&ui_gw, &cli_gw);
    let file = |name: &str, text: &str| {
        let path = cli_gw.dir.path().join(name);
        std::fs::write(&path, text).expect("the spec file writes");
        path.to_string_lossy().into_owned()
    };
    let (good, bad) = (
        file("spec.yaml", SPEC),
        file("bad.yaml", "not: [an, openapi"),
    );
    let spec = |text: &str| {
        Some((
            "application/json",
            json!({ "spec": text }).to_string().into_bytes(),
        ))
    };
    let (preview, import) = ("/ui/api/import/openapi/preview", "/ui/api/imports");
    for (want, exit, path, text, argv) in [
        (
            200,
            CliExit::Ok,
            preview,
            SPEC,
            vec!["cap", "import", "--preview", "--file", &good],
        ),
        (
            422,
            CliExit::Gateway,
            preview,
            "not: [an, openapi",
            vec!["cap", "import", "--preview", "--file", &bad],
        ),
        (
            200,
            CliExit::Ok,
            import,
            SPEC,
            vec!["cap", "import", "--file", &good],
        ),
    ] {
        step(
            pair,
            (want, exit),
            (Method::POST, path, spec(text), None),
            &argv,
        )
        .await;
    }
    assert!(
        cli_gw
            .caps_files()
            .iter()
            .any(|(name, _)| name.contains(".yaml")),
        "premise: the import wrote capability files"
    );
}

/// A capability the loader accepts.
const YAML: &str = "fulcrum: \"1.0\"\nname: weather\ndescription: first\n\nschema:\n  input:\n    type: object\n    properties:\n      city:\n        type: string\n    required:\n      - city\n  output:\n    type: object\n\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://example.com\n      path: /api\n      method: GET\n";

/// The web UI's request with a raw body of `content_type`, and `if_match` as
/// the browser sends it. The status, the `ETag` and the body.
async fn ui_raw(
    gw: &Gw,
    (method, path): (reqwest::Method, &str),
    body: Option<(&str, Vec<u8>)>,
    if_match: Option<&str>,
) -> (u16, Option<String>, Vec<u8>) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{}{path}", gw.base))
        .bearer_auth(BEARER);
    if let Some((content_type, bytes)) = body {
        request = request
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes);
    }
    if let Some(tag) = if_match {
        request = request.header(reqwest::header::IF_MATCH, tag);
    }
    let response = request.send().await.expect("the gateway answers");
    let status = response.status().as_u16();
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .map(|value| value.to_str().expect("an ASCII ETag").to_owned());
    let bytes = response.bytes().await.expect("the body reads");
    (status, etag, bytes.to_vec())
}

/// A raw request body: its content type and bytes.
type RawBody<'a> = Option<(&'a str, Vec<u8>)>;

/// The UI's request of a step: method, path, body, and the `If-Match` sent.
type UiRequest<'a> = (reqwest::Method, &'a str, RawBody<'a>, Option<&'a str>);

/// Whether a request that succeeds changes the capability directory: a
/// create, a replace, a delete and an import, each of which must also add an
/// audit record. A read, a validate and a preview change no capability file,
/// and nor does any refusal; the describe POST of a preview and a validate DO
/// get the outer mutation audit record, which the comparison against the
/// other gateway covers, so this classifier makes no claim about them.
fn changes_capabilities(method: &reqwest::Method, path: &str) -> bool {
    matches!(*method, reqwest::Method::PUT | reqwest::Method::DELETE)
        || (*method == reqwest::Method::POST
            && matches!(path, "/ui/api/capabilities" | "/ui/api/imports"))
}

/// The UI's GET of `path` on `gw`, which must leave the capability directory
/// as it was.
async fn get_writes_nothing(gw: &Gw, path: &str) -> (u16, Option<String>, Vec<u8>) {
    let before = gw.caps_files();
    let got = ui_raw(gw, (reqwest::Method::GET, path), None, None).await;
    assert_eq!(gw.caps_files(), before, "a read writes nothing: {path}");
    got
}

/// One step: the UI's request on the first gateway, the command on the
/// second, `want` written out as the intended status and exit. A successful
/// change must change the directory and the audit log, and anything else must
/// leave the directory as it was, so two gateways that both did nothing fail.
async fn step(
    (ui_gw, cli_gw): (&Gw, &Gw),
    (want, exit): (u16, CliExit),
    request: UiRequest<'_>,
    argv: &[&str],
) {
    let (method, path, body, if_match) = request;
    let changes = changes_capabilities(&method, path) && (200..300).contains(&want);
    let (files, events) = (ui_gw.caps_files(), ui_gw.events().len());
    let answer = ui_raw(ui_gw, (method, path), body, if_match).await;
    let ran = cli(cli_gw, BEARER, argv).await;
    eprintln!("parity step {argv:?}: UI {}, CLI {}", answer.0, ran.raw.0);
    assert_eq!(answer.0, want, "{argv:?}: the step's intended status");
    agree((ui_gw, cli_gw), argv, (&(answer.0, answer.2), exit), &ran);
    assert_eq!(
        cli_gw.caps_files(),
        ui_gw.caps_files(),
        "{argv:?}: the same capability files"
    );
    assert_eq!(
        ui_gw.caps_files() != files,
        changes,
        "{argv:?}: the directory changes exactly when the step changes it"
    );
    if changes {
        assert!(ui_gw.events().len() > events, "{argv:?}: no audit record");
    }
}

/// `YAML` with its description changed.
fn changed() -> String {
    YAML.replace("description: first", "description: second")
}

/// An update and a remove against a revision that is not the file's: the same
/// refusal (409, exit 6) on both gateways, and nothing written. `next` is the
/// command's copy of the changed YAML.
async fn stale_revisions_are_refused_alike(pair: (&Gw, &Gw), next: &str) {
    use reqwest::Method;
    let cap = "/ui/api/capabilities/weather";
    let stale = "\"stale\"";
    let update = ["cap", "remote", "update", "weather", "--file", next];
    let remove = ["cap", "remote", "remove", "weather"];
    for (method, body, mut argv) in [
        (
            Method::PUT,
            Some(("text/yaml", changed().into_bytes())),
            update.to_vec(),
        ),
        (Method::DELETE, None, remove.to_vec()),
    ] {
        argv.extend(["--if-match", stale]);
        step(
            pair,
            (409, CliExit::Gateway),
            (method, cap, body, Some(stale)),
            &argv,
        )
        .await;
    }
}

/// Every `cap remote` command, in an order that changes the capability
/// directory, against a gateway driven by the UI's requests and one driven by
/// the commands. A stale revision is refused alike, and the exact one lands.
#[tokio::test]
async fn each_cap_remote_command_matches_the_ui() {
    use reqwest::Method;
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    let pair = (&ui_gw, &cli_gw);
    // The commands read their gateway's own copy of the same text.
    let file = |name: &str, text: &str| {
        let path = cli_gw.dir.path().join(name);
        std::fs::write(&path, text).expect("the capability file writes");
        path.to_string_lossy().into_owned()
    };
    let (first, next) = (file("first.yaml", YAML), file("next.yaml", &changed()));
    let json_body = |value: Value| Some(("application/json", value.to_string().into_bytes()));
    let yaml_body = |text: String| Some(("text/yaml", text.into_bytes()));
    let cap = "/ui/api/capabilities/weather";

    step(
        pair,
        (201, CliExit::Ok),
        (
            Method::POST,
            "/ui/api/capabilities",
            json_body(json!({"name": "weather", "yaml": YAML})),
            None,
        ),
        &["cap", "remote", "create", "weather", "--file", &first],
    )
    .await;
    step(
        pair,
        (200, CliExit::Ok),
        (Method::GET, "/ui/api/capabilities", None, None),
        &["cap", "remote", "list"],
    )
    .await;
    // Show prints the YAML as the gateway sent it, and its ETag is the base
    // the next writes name.
    let shown = get_writes_nothing(&ui_gw, cap).await;
    let cli_before = cli_gw.caps_files();
    let ran = cli(&cli_gw, BEARER, &["cap", "remote", "show", "weather"]).await;
    assert_eq!(cli_gw.caps_files(), cli_before, "show writes nothing");
    assert_eq!((shown.0, ran.raw.0), (200, 200), "show: the same status");
    assert_eq!(ran.raw.1, shown.2, "show: the same body");
    assert_eq!(ran.stdout, shown.2, "show: stdout is the gateway's body");
    assert_eq!(ran.exit, CliExit::Ok, "show: {}", ran.stderr);
    let tag = shown.1.expect("show answers with an ETag");
    stale_revisions_are_refused_alike(pair, &next).await;
    // The exact revision lands, then validate, then the new revision removes.
    step(
        pair,
        (200, CliExit::Ok),
        (Method::PUT, cap, yaml_body(changed()), Some(tag.as_str())),
        &[
            "cap",
            "remote",
            "update",
            "weather",
            "--file",
            &next,
            "--if-match",
            tag.as_str(),
        ],
    )
    .await;
    step(
        pair,
        (200, CliExit::Ok),
        (
            Method::POST,
            "/ui/api/capabilities/weather/validate",
            yaml_body(YAML.to_owned()),
            None,
        ),
        &["cap", "remote", "validate", "weather", "--file", &first],
    )
    .await;
    let updated = get_writes_nothing(&ui_gw, cap).await;
    let tag = updated.1.expect("show answers with an ETag");
    step(
        pair,
        (200, CliExit::Ok),
        (Method::DELETE, cap, None, Some(tag.as_str())),
        &[
            "cap",
            "remote",
            "remove",
            "weather",
            "--if-match",
            tag.as_str(),
        ],
    )
    .await;
}

/// The setting of an import is a change like any other: only an admin key can
/// make it, and its record names the import, the value and the tools.
#[tokio::test]
async fn a_change_of_an_imports_access_needs_an_admin_and_is_recorded() {
    let gw = Gw::new(&upstream().await).await;
    let spec = SPEC
        .replace("title: probe", "title: Pet Store")
        .replace("    get:", "    delete:");
    let json = |body: Value| Some(("application/json", body.to_string().into_bytes()));
    let post = reqwest::Method::POST;
    let body = json(json!({ "spec": spec }));
    let (status, ..) = ui_raw(&gw, (post.clone(), "/ui/api/imports"), body, None).await;
    assert_eq!(status, 200, "the import");
    let names = || {
        gw.caps_files()
            .into_iter()
            .map(|(name, _)| name)
            // An import leaves it, so that two changes wait for each other.
            .filter(|name| name != ".import.lock")
            .collect::<Vec<_>>()
    };
    assert_eq!(names(), ["ping.yaml.off"]);

    let path = "/ui/api/imports/pet_store/access";
    let wanted = json!({ "access": "read-write" });
    let refused = reqwest::Client::new()
        .post(format!("{}{path}", gw.base))
        .bearer_auth(VIEWER)
        .json(&wanted);
    let refused = refused.send().await.expect("the gateway answers");
    assert_eq!(refused.status().as_u16(), 403);
    assert_eq!(names(), ["ping.yaml.off"], "a refusal changes nothing");

    let before = gw.events().len();
    let (status, ..) = ui_raw(&gw, (post, path), json(wanted), None).await;
    assert_eq!(status, 200, "the switch");
    assert_eq!(names(), ["ping.yaml"]);
    // The web page lists the tool, and not the file that the import locks.
    assert!(gw.dir.path().join("caps/.import.lock").exists());
    let list = (reqwest::Method::GET, "/ui/api/capabilities");
    let (status, _, listed) = ui_raw(&gw, list, None, None).await;
    let listed = String::from_utf8(listed).expect("text");
    assert!(
        status == 200 && listed.contains("ping") && !listed.contains("import.lock"),
        "{status} {listed}"
    );
    // The whole record: `events` keeps only the fields two gateways share.
    let log = std::fs::read_to_string(gw.log.path()).expect("the audit log reads");
    let added: Vec<Value> = log
        .lines()
        .skip(before)
        .map(|line| serde_json::from_str(line).expect("a record"))
        .collect();
    let [record] = &added[..] else {
        panic!("one record for the switch: {added:?}");
    };
    assert_eq!(record["route"], "/ui/api/imports/{name}/access");
    let change = json!({ "name": "pet_store", "access": "read-write", "tools": ["ping"] });
    assert_eq!(record["import"], change, "{record}");
}
