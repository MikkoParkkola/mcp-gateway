// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the settings routes read: the two request bodies, and each entry
//! turned into a known field and a value of that field's type.

use super::{Asked, answer, field_error};
use crate::config_persistence::keyedit::{FiniteF64, Scalar};
use crate::config_reload::UiRefused;
use crate::config_reload::ui_fields::{FieldId, Param, ValueKind};
use crate::wiped_bytes::WipedBytes;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Deserializer};
use serde_json::json;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gateway::ui) struct DiffBody {
    pub(super) fields: Vec<FieldBody<ValueBody>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gateway::ui) struct SaveBody {
    pub(super) base_revision: String,
    pub(super) fields: Vec<FieldBody<SaveValueBody>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FieldBody<S> {
    pub(super) field: String,
    backend: Option<String>,
    index: Option<usize>,
    pub(super) value: S,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ValueBody {
    Set(serde_json::Value),
    Remove(bool),
    Secret(bool),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum SaveValueBody {
    Set(serde_json::Value),
    Remove(bool),
    Secret(#[serde(deserialize_with = "secret")] WipedBytes),
}

/// Move the parser's owned string allocation directly into the wiping owner.
fn secret<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WipedBytes, D::Error> {
    String::deserialize(deserializer).map(|s| WipedBytes::new(s.into_bytes()))
}

pub(super) fn identify<S>(
    body: FieldBody<S>,
    entry: usize,
) -> Result<(FieldId, Param, S), Box<Response>> {
    let Some(id) = FieldId::of(&body.field) else {
        return Err(Box::new(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": "unknown_field", "entry": entry})),
            )
                .into_response(),
        ));
    };
    Ok((
        id,
        Param {
            backend: body.backend,
            index: body.index,
        },
        body.value,
    ))
}

pub(super) fn scalar(
    id: FieldId,
    value: &serde_json::Value,
    asked: Asked,
) -> Result<Scalar, Box<Response>> {
    let Some(kind) = id.spec().kind else {
        return Err(Box::new(answer(UiRefused::WrongKind(id), asked)));
    };
    let converted = match kind {
        ValueKind::Bool => value.as_bool().map(Scalar::Bool),
        ValueKind::Int { .. } => value.as_i64().map(Scalar::Int),
        ValueKind::Num { .. } => value.as_f64().and_then(FiniteF64::new).map(Scalar::Num),
        ValueKind::Str { .. } | ValueKind::Enum(_) => {
            value.as_str().map(|v| Scalar::Str(v.to_owned()))
        }
    };
    converted.ok_or_else(|| {
        Box::new(field_error(
            id,
            "bad_value",
            "value does not match the field's type",
        ))
    })
}
