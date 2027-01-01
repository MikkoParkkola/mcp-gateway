// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The imported APIs in the gateway's folders and their setting.
//!
//! - `GET /ui/api/imports`: each import with its setting
//! - `POST /ui/api/imports/{name}/access`: read only, or read and write
//!
//! Both read every tool file, so they do it off the threads that serve
//! requests.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use tokio::task::spawn_blocking;

use super::super::router::AppState;
use super::admin_audit::AuditDetail;
use super::errors::flat_error;
use super::guard::Guard;
use crate::capability::{Access, Folder, NoSwitch, several};

/// Body of a change.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    access: Access,
}

/// Names the import, the setting and the tools it concerned on the record of
/// this request.
pub(super) fn record(response: &mut Response, name: &str, access: Access, tools: &[String]) {
    let mut detail = serde_json::Map::new();
    let change = json!({ "name": name, "access": access, "tools": tools });
    detail.insert("import".into(), change);
    response.extensions_mut().insert(AuditDetail(detail));
}

fn stopped() -> Response {
    let why = "reading the capability folders stopped early";
    flat_error(StatusCode::INTERNAL_SERVER_ERROR, why).into_response()
}

pub(super) async fn list_handler(State(state): State<Arc<AppState>>, guard: Guard) -> Response {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }
    let dirs = state.capability_dirs.clone();
    let read = move || {
        let folder = Folder::read(&dirs);
        json!({ "imports": folder.imports(), "notes": folder.notes() })
    };
    match spawn_blocking(read).await {
        Ok(answer) => Json(answer).into_response(),
        Err(_) => stopped(),
    }
}

pub(super) async fn access_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    guard: Guard,
    Json(Change { access }): Json<Change>,
) -> Response {
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }
    let dirs = state.capability_dirs.clone();
    let wanted = name.clone();
    let switch = move || Folder::read(&dirs).switch(&wanted, access);
    let done = match spawn_blocking(switch).await {
        Ok(Ok(done)) => done,
        Ok(Err(NoSwitch::Unknown)) => {
            let why = "no import here has that name";
            return flat_error(StatusCode::NOT_FOUND, why).into_response();
        }
        Ok(Err(NoSwitch::Several(places))) => {
            let [what, remedy] = several(&name, places.len(), access);
            let why = format!("{what}: {}. {remedy}", places.join("; "));
            return flat_error(StatusCode::CONFLICT, why).into_response();
        }
        Err(_) => return stopped(),
    };
    let mut answer = json!({
        "name": name,
        "access": access,
        "switched": done.switched,
        "stayed": done.stayed,
        "not_seen": done.not_seen,
        "text": done.text(&name, access),
    });
    let status = if done.complete(access) {
        StatusCode::OK
    } else {
        answer["error"] = answer["text"].clone();
        StatusCode::CONFLICT
    };
    let mut response = (status, Json(answer)).into_response();
    record(&mut response, &name, access, &done.switched);
    response
}
