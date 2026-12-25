// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows of the parent table kept beside it (the gateway status read, the
//! configured-keys read, the web UI tool call) so the table stays under the file-size limit. The parent's tests read it through
//! `all_rows`; the rules for a row are the parent's.

use super::*;

pub(super) const ROWS: &[Row] = &[
    // PR1 contract: the empty object reaches the handler's fixed 422 JSON.
    row(
        "/ui/api/gateway/restart",
        Method::POST,
        "/ui/api/gateway/restart",
        Payload::Json("{}"),
        [401, 403, 403, 422],
    ),
    row(
        "/ui/api/gateway/restart",
        Method::GET,
        "/ui/api/gateway/restart",
        Payload::None,
        [401, 403, 403, 200],
    ),
    // src/gateway/ui/gateway_status.rs (gateway; admin-only read, like refusals)
    row(
        "/ui/api/gateway",
        Method::GET,
        "/ui/api/gateway",
        Payload::None,
        [401, 403, 403, 200],
    ),
    // src/gateway/ui/gateway_health.rs (the gateway's health history; admin
    // only as the read above). This fixture starts no history, so the admin is
    // told it is not running (503); the served body is cited in `SERVED_BY`.
    row(
        "/ui/api/gateway/health",
        Method::GET,
        "/ui/api/gateway/health",
        Payload::None,
        [401, 403, 403, 503],
    ),
    // src/gateway/ui/keys.rs (keys; admin-only read of the configured keys)
    row(
        "/ui/api/keys",
        Method::GET,
        "/ui/api/keys",
        Payload::None,
        [401, 403, 403, 200],
    ),
    // src/gateway/ui/keys_create.rs (create_key; admin-only, and `{}` names no
    // key, so the admin's answer is the fixed invalid_body refusal)
    row(
        "/ui/api/keys",
        Method::POST,
        "/ui/api/keys",
        Payload::Json("{}"),
        [401, 403, 403, 422],
    ),
    // keys_revoke.rs: the admin's empty object lacks the required revision.
    row(
        "/ui/api/keys/{name}",
        Method::DELETE,
        "/ui/api/keys/target",
        Payload::Json("{}"),
        [401, 403, 403, 422],
    ),
    // key_lookup.rs: admin-only; the admin's empty object lacks the required
    // email, a 400 before anything is hashed or read.
    row(
        "/ui/api/key-server/audit/lookup-email",
        Method::POST,
        "/ui/api/key-server/audit/lookup-email",
        Payload::Json("{}"),
        [401, 403, 403, 400],
    ),
    // src/gateway/ui/undo.rs (list and run; undo is off here, and says so to
    // everyone who may ask: each caller undoes its own writes)
    row(
        "/ui/api/undo",
        Method::GET,
        "/ui/api/undo",
        Payload::None,
        [401, 404, 404, 404],
    ),
    row(
        "/ui/api/undo",
        Method::POST,
        "/ui/api/undo",
        Payload::Json("{\"mine\": true}"),
        [401, 404, 404, 404],
    ),
    // src/gateway/ui/tool_call.rs (call; admin-only, and an empty body is
    // refused before anything runs)
    row(
        "/ui/api/tools/call",
        Method::POST,
        "/ui/api/tools/call",
        Payload::None,
        [401, 403, 403, 400],
    ),
    // src/gateway/ui/backends/signin.rs (start_sign_in; an admin bearer has no
    // dashboard session, so the admin cell is the session refusal)
    row(
        "/ui/api/backends/{name}/signin",
        Method::POST,
        "/ui/api/backends/docs/signin",
        Payload::Json("{}"),
        [401, 403, 403, 403],
    ),
    // signin.rs (confirm_sign_in; same session rule as the start)
    row(
        "/ui/api/backends/{name}/signin/confirm",
        Method::POST,
        "/ui/api/backends/docs/signin/confirm",
        Payload::Json(r#"{"attempt_id":"a","decision":"cancel"}"#),
        [401, 403, 403, 403],
    ),
];
