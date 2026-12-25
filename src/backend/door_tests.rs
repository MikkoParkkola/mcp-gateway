// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use gateway_access::permit::OtherMethod;
use serde_json::json;

use super::vouch;
use crate::gateway::permits::for_test;

fn method(outgoing: crate::Result<super::Method<'_>>) -> Option<&str> {
    outgoing.ok().map(super::Method::as_str)
}

#[test]
fn a_permit_is_good_for_the_call_it_was_given_for_and_no_other() {
    let params = json!({ "name": "read", "arguments": {} });
    let send = |server, tool, backend| {
        method(vouch(for_test(server, tool), backend, Some(&params))).is_some()
    };
    assert!(send("files", "read", "files"));
    assert!(!send("files", "read", "mail"), "another backend");
    assert!(!send("files", "write", "files"), "another tool");
    let unnamed = vouch(for_test("files", "read"), "files", None);
    assert!(method(unnamed).is_none(), "a call that names no tool");
}

#[test]
fn a_definitions_call_rests_on_its_capabilitys_permit() {
    let permit = for_test("capabilities", "calendar");
    let call = || permit.for_its_definition("child", "list_events").unwrap();
    let listed = json!({ "name": "list_events" });
    let other = json!({ "name": "delete_event" });
    assert_eq!(
        method(vouch(call(), "child", Some(&listed))),
        Some("tools/call")
    );
    assert!(method(vouch(call(), "child", Some(&other))).is_none());
    assert!(method(vouch(call(), "files", Some(&listed))).is_none());
}

#[test]
fn the_door_for_other_methods_carries_no_tool_call() {
    for name in ["tools/call", "TOOLS/CALL", "Tools/Call"] {
        assert!(
            method(vouch(OtherMethod::new(name), "files", None)).is_none(),
            "{name}"
        );
    }
    assert_eq!(
        method(vouch(OtherMethod::new("tools/list"), "files", None)),
        Some("tools/list")
    );
}
