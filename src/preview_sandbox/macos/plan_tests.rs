// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS helper's plan contract: every field required, none unknown,
//! none empty, and each refusal by its own reason (U2).

use std::ffi::OsString;

use serde_json::{Value, json};

use super::{STDIN_CAP, parse, parse_from};

fn good() -> Value {
    json!({
        "target": ["/bin/cat", "/etc/hosts"],
        "env": [["PATH", "/usr/bin:/bin"], ["HOME", "/private/tmp/h"]],
        "mark": "preview-1",
        "profile": {"home": "/private/tmp/h", "protected": ["/private/tmp/s"]},
        "cpu": 35,
        "processes": 40,
    })
}

fn parsed(plan: &Value) -> Result<super::Plan, String> {
    parse(Some(&OsString::from(plan.to_string())))
}

/// The good plan after `edit` is refused, its reason holding `why`.
fn no(edit: impl FnOnce(&mut Value), why: &str) {
    let mut plan = good();
    edit(&mut plan);
    match parsed(&plan) {
        Ok(plan) => panic!("accepted {plan:?}, expected a refusal naming {why:?}"),
        Err(e) => assert!(e.contains(why), "{e:?} does not name {why:?}"),
    }
}

/// Remove `field` from the object `at`.
fn remove(at: &mut Value, field: &str) {
    at.as_object_mut().unwrap().remove(field);
}

#[test]
fn u2_a_whole_plan_is_accepted() {
    let plan = parsed(&good()).unwrap();
    assert_eq!(plan.target, ["/bin/cat", "/etc/hosts"]);
    assert_eq!(plan.cpu, 35);
    assert!(parse(None).is_err());
}

#[test]
fn u2_unknown_and_missing_fields_are_refused() {
    // The decoder names the kind of fault, never the field it saw.
    let field = "a field missing, unknown or of the wrong type or value";
    no(|p| p["sandbox_exec"] = json!("/tmp/x"), field);
    no(|p| p["profile"]["reach"] = json!("any"), field);
    for name in ["target", "env", "mark", "profile", "cpu", "processes"] {
        no(|p| remove(p, name), field);
    }
    no(|p| remove(&mut p["profile"], "home"), field);
    no(|p| remove(&mut p["profile"], "protected"), field);
}

#[test]
fn u2_empty_fields_are_refused() {
    no(|p| p["target"] = json!([]), "an empty target");
    no(|p| p["env"] = json!([]), "an empty environment");
    no(|p| p["mark"] = json!(""), "an empty marker");
    let paths = "an empty profile path list";
    no(|p| p["profile"]["home"] = json!(""), paths);
    no(|p| p["profile"]["protected"] = json!([]), paths);
    no(
        |p| p["profile"]["protected"] = json!([""]),
        "an empty protected path",
    );
    no(|p| p["env"] = json!([["", "x"]]), "empty or holds =");
}

#[test]
fn u2_the_program_must_be_absolute() {
    no(|p| p["target"] = json!(["cat"]), "not an absolute path");
    no(|p| p["target"] = json!(["./cat"]), "not an absolute path");
}

#[test]
fn u2_the_marker_never_comes_from_the_plans_environment() {
    let env = json!([["PATH", "/bin"], [super::MARK, "forged"]]);
    no(|p| p["env"] = env, "already holds the marker");
    no(|p| p["env"] = json!([["A=B", "x"]]), "empty or holds =");
    no(
        |p| p["env"] = json!([["A", "1"], ["A", "2"]]),
        "given twice",
    );
}

#[test]
fn u2_a_nul_byte_is_refused_anywhere() {
    no(|p| p["target"][1] = json!("a\u{0}b"), "a NUL byte");
    no(|p| p["env"][0][1] = json!("a\u{0}b"), "a NUL byte");
    no(|p| p["mark"] = json!("a\u{0}b"), "a NUL byte");
    no(|p| p["profile"]["home"] = json!("/a\u{0}b"), "a NUL byte");
    no(
        |p| p["profile"]["protected"][0] = json!("/a\u{0}b"),
        "a NUL byte",
    );
}

#[test]
fn u2_limits_out_of_range_are_refused() {
    let cpu = "a CPU limit of zero or past an hour";
    no(|p| p["cpu"] = json!(0), cpu);
    no(|p| p["cpu"] = json!(3601), cpu);
    // RLIM_INFINITY on macOS, which would switch the limit off.
    no(|p| p["cpu"] = json!(i64::MAX), cpu);
    no(|p| p["cpu"] = json!(-1), "reading the plan");
    for edge in [1, 3600] {
        let mut plan = good();
        plan["cpu"] = json!(edge);
        assert_eq!(parsed(&plan).unwrap().cpu, edge);
    }
    let count = "a process count of zero or past a million";
    no(|p| p["processes"] = json!(0), count);
    no(|p| p["processes"] = json!(1_000_001), count);
    no(|p| p["processes"] = json!(u64::MAX), count);
    let mut most = good();
    most["processes"] = json!(1_000_000);
    assert_eq!(parsed(&most).unwrap().processes, 1_000_000);
}

/// The good plan as a fetch step's: the proxy's port and the trust folder,
/// and a secret in its environment.
fn fetching() -> Value {
    let mut plan = good();
    plan["profile"]["proxy"] = json!(8080);
    plan["profile"]["trust"] = json!("/private/tmp/h/trust");
    plan["env"] = json!([
        ["PATH", "/bin"],
        ["HTTPS_PROXY", "http://x:s3cret@127.0.0.1:8080"]
    ]);
    plan
}

/// The refusal of `text` read as a plan from standard input.
fn refused_from(text: &[u8]) -> String {
    parse_from(text).expect_err("refused")
}

/// Kills "a fetch's plan may come as an argument": its environment holds the
/// proxy credential, and any user of the Mac can list arguments. The run's
/// plan keeps coming as one, and never through standard input.
#[test]
fn a_fetchs_plan_comes_from_standard_input_only() {
    let plan = parse_from(fetching().to_string().as_bytes()).expect("a fetch's plan");
    assert_eq!(plan.profile.proxy, Some(8080));
    assert_eq!(plan.profile.trust.as_deref(), Some("/private/tmp/h/trust"));
    let shown = format!("{plan:?}");
    assert!(!shown.contains("s3cret"), "a debug print shows it: {shown}");
    let as_argument = parsed(&fetching()).expect_err("refused");
    assert_eq!(
        as_argument,
        "checking the plan (a fetch's plan given as an argument)"
    );
    assert_eq!(
        refused_from(good().to_string().as_bytes()),
        "checking the plan (a plan on standard input that fetches nothing)"
    );
}

/// Kills "a plan cut short, malformed or past the cap runs or is echoed":
/// each refuses at reading the plan, and no refusal shows what it held.
#[test]
fn a_bad_plan_on_standard_input_refuses_without_showing_it() {
    let whole = fetching().to_string();
    let long = format!("{whole}{}", " ".repeat(STDIN_CAP));
    let mut wrong = fetching();
    wrong["cpu"] = json!("s3cret");
    let wrong = wrong.to_string();
    let table: [(&[u8], &str); 6] = [
        (b"", "JSON that ends too early"),
        (&whole.as_bytes()[..whole.len() - 1], "ends too early"),
        (b"s3cret", "malformed JSON"),
        (wrong.as_bytes(), "wrong type or value"),
        (b"\"s3cret\xff\"", "not UTF-8"),
        (long.as_bytes(), "over 64 KiB"),
    ];
    for (text, why) in table {
        let said = refused_from(text);
        assert!(said.starts_with("reading the plan ("), "{said}");
        assert!(said.contains(why), "{said} lacks {why}");
        assert!(!said.contains("s3cret"), "{said}");
    }
}

/// Kills "a fetch without its trust folder" and "port 0".
#[test]
fn a_fetch_needs_its_port_and_its_trust_folder() {
    for (field, value) in [
        ("trust", json!(null)),
        ("trust", json!("")),
        ("proxy", json!(0)),
    ] {
        let mut plan = fetching();
        plan["profile"][field] = value;
        assert_eq!(
            refused_from(plan.to_string().as_bytes()),
            "checking the plan (a fetch without its port or its trust folder)",
            "{field}"
        );
    }
}

#[test]
fn u2_a_name_macos_strips_is_refused_by_name_alone() {
    for name in ["DYLD_INSERT_LIBRARIES", "__XPC_DYLD_LIBRARY_PATH"] {
        let mut plan = good();
        plan["env"] = json!([["PATH", "/bin"], [name, "secret-value"]]);
        let e = parsed(&plan).unwrap_err();
        assert!(
            e.contains(&format!("the environment name {name} is removed")),
            "{e}"
        );
        assert!(!e.contains("secret-value"), "{e}");
    }
    let mut kept = good();
    kept["env"] = json!([["PATH", "/bin"], ["XDYLD_X", "1"]]);
    assert!(parsed(&kept).is_ok());
}
