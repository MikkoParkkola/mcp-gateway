// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;

fn spec() -> Value {
    json!({
        "components": {"schemas": {
            "User": {"type": "object", "properties": {"id": {"type": "integer"}, "login": {"type": "string"}}},
            "Label": {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}},
            "Issue": {"type": "object", "properties": {
                "number": {"type": "integer"}, "title": {"type": "string"}, "locked": {"type": "boolean"},
                "labels": {"type": "array", "items": {"$ref": "#/components/schemas/Label"}},
                "assignee": {"allOf": [{"$ref": "#/components/schemas/User"}]},
                "parent": {"$ref": "#/components/schemas/Issue"},
                "created_at": {"type": "string"}}},
            "Edit": {"type": "object", "required": ["title"], "properties": {
                "title": {"type": "string"}, "labels": {"type": "array", "items": {"type": "integer"}},
                "assignee": {"type": "string"}, "notify": {"type": "boolean"}}}}},
        "paths": {
            "/r/{r}/issues": {
                "get": {"parameters": [{"in": "query", "name": "page"}], "responses": {"200": {"content":
                    {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/Issue"}}}}}}},
                "post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Edit"}}}},
                    "responses": {"201": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Issue"}}}}}}},
            "/r/{r}/issues/{index}": {
                "get": {"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Issue"}}}}}},
                "patch": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Edit"}}}}},
                "delete": {}},
            "/r/{r}/issues/{index}/lock": {"put": {}, "delete": {}},
            "/r/{r}/issues/{index}/comments": {
                "get": {"responses": {"200": {"content": {"application/json": {"schema":
                    {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "integer"}}}}}}}}},
                "post": {}},
            "/send": {"post": {}}
        }
    })
}

fn rule(method: &str, path: &str) -> UndoRule {
    propose(&spec(), &|m, p| Some(format!("{m} {p}")))
        .into_iter()
        .find(|p| p.method == method && p.path == path)
        .expect("proposed")
        .block
        .rules
        .remove(0)
}

#[test]
fn an_edit_puts_back_the_fields_the_read_shows() {
    let rule = rule("patch", "/r/{r}/issues/{index}");
    assert_eq!(rule.effect, Effect::Update);
    assert_eq!(rule.changes["labels"], "labels[].id");
    assert_eq!(rule.changes["assignee"], "assignee.login");
    // Not shown, so a call that sends it is not covered.
    assert!(!rule.changes.contains_key("notify"));
    assert_eq!(rule.proven, None);
    // Nothing says a title may be sent as null; an empty list is a list.
    assert!(rule.cannot_empty.contains(&"assignee".to_owned()));
    assert!(!rule.cannot_empty.contains(&"labels".to_owned()));
}

#[test]
fn a_create_is_removed_and_a_delete_made_again() {
    let made = rule("post", "/r/{r}/issues");
    assert_eq!(made.effect, Effect::Create);
    assert_eq!(made.item["index"], "{result.number}");
    assert_eq!(made.watch.len(), 1);
    assert!(!made.find.as_ref().expect("find").whole);
    let gone = rule("delete", "/r/{r}/issues/{index}");
    assert_eq!(
        (gone.effect, gone.restores),
        (Effect::Delete, Restores::Partly)
    );
    assert_eq!(gone.recreated["index"], "{result.number}");
}

#[test]
fn a_switch_is_an_update_of_its_field() {
    assert_eq!(
        rule("put", "/r/{r}/issues/{index}/lock").sets["locked"],
        true
    );
    assert_eq!(
        rule("delete", "/r/{r}/issues/{index}/lock").sets["locked"],
        false
    );
}

#[test]
fn what_the_document_does_not_show_is_a_no_with_a_reason() {
    for path in ["/send", "/r/{r}/issues/{index}/comments"] {
        let rule = rule("post", path);
        assert_eq!(rule.effect, Effect::Cannot);
        assert!(!rule.leaves.is_empty());
    }
}

/// Vikunja's way round: put makes, post changes, and what a post leaves out
/// is emptied.
#[test]
fn a_put_on_a_collection_makes_and_a_post_on_an_item_sends_it_whole() {
    let item = json!({"type": "object", "properties": {
        "id": {"type": "integer"}, "title": {"type": "string"}, "created": {"type": "string"}}});
    let answer = json!({"200": {"schema": item}});
    let body = json!([{"in": "body", "name": "x", "schema": item}]);
    let spec = json!({"swagger": "2.0", "paths": {
        "/projects/{id}/tasks": {"put": {"parameters": body, "responses": answer}},
        "/tasks/{id}": {"get": {"responses": answer}, "delete": {},
            "post": {"parameters": body, "responses": answer}}}});
    let rule = |method: &str, path: &str| {
        propose(&spec, &|m, p| Some(format!("{m} {p}")))
            .into_iter()
            .find(|p| p.method == method && p.path == path)
            .expect("proposed")
            .block
            .rules
    };
    let made = rule("put", "/projects/{id}/tasks");
    assert_eq!(made[0].effect, Effect::Create);
    assert_eq!(made[0].item["id"], "{result.id}");
    let changed = rule("post", "/tasks/{id}");
    assert!(
        changed
            .iter()
            .any(|r| r.effect == Effect::Update && r.whole)
    );
    // Making it again would need the project, which nothing here says.
    assert_eq!(rule("delete", "/tasks/{id}")[0].effect, Effect::Cannot);
}
