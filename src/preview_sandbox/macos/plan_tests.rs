// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS helper's plan contract: every field required, none unknown,
//! none empty, and each refusal by its own reason (U2).

use std::ffi::OsString;

use serde_json::{Value, json};

use super::parse;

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
    no(|p| p["sandbox_exec"] = json!("/tmp/x"), "unknown field");
    no(|p| p["profile"]["reach"] = json!("any"), "unknown field");
    for field in ["target", "env", "mark", "profile", "cpu", "processes"] {
        no(|p| remove(p, field), "missing field");
    }
    no(|p| remove(&mut p["profile"], "home"), "missing field");
    no(|p| remove(&mut p["profile"], "protected"), "missing field");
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
fn u2_limits_of_zero_or_an_overflowing_count_are_refused() {
    no(|p| p["cpu"] = json!(0), "a CPU limit of zero");
    no(|p| p["cpu"] = json!(-1), "reading the plan");
    let mut one = good();
    one["cpu"] = json!(1);
    assert_eq!(parsed(&one).unwrap().cpu, 1);
    no(|p| p["processes"] = json!(0), "a process count");
    no(|p| p["processes"] = json!(u64::MAX), "a process count");
}
