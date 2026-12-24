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

/// Kills "a relative or NUL-holding node path reaches the helper" and "the
/// node field is required of a system tool's plan".
#[test]
fn u2_a_node_is_two_absolute_paths_or_nothing() {
    assert_eq!(parsed(&good()).unwrap().profile.node, None);
    let node = |binary: &str, home: &str| {
        let mut plan = good();
        plan["profile"]["node"] = json!({"binary": binary, "user_home": home});
        plan
    };
    let ok = parsed(&node("/usr/local/bin/node", "/Users/u")).unwrap();
    let got = ok.profile.node.expect("node");
    assert_eq!(
        (got.binary.as_str(), got.user_home.as_str()),
        ("/usr/local/bin/node", "/Users/u")
    );
    let why = "a node path that is not absolute, or holds a NUL";
    for (binary, home) in [
        ("node", "/Users/u"),
        ("/usr/local/bin/node", "u"),
        ("/a\u{0}b", "/Users/u"),
    ] {
        let plan = node(binary, home);
        let e = parsed(&plan).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    let mut extra = node("/usr/local/bin/node", "/Users/u");
    extra["profile"]["node"]["layout"] = json!("any");
    assert!(parsed(&extra).is_err(), "an unknown node field");
}
