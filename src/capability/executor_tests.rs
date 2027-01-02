// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tests for `CapabilityExecutor` and `ResponseCache`

use super::*;
use crate::cache::ResponseCache;
use crate::capability::CapabilityExecutionContext;
use crate::identity_grants::GrantSubject;
use axum::{
    Json, Router,
    body::Body,
    http::header,
    response::Response as AxumResponse,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[path = "executor_tests/address.rs"]
mod address;
#[path = "executor_tests/body_content_type.rs"]
mod body_content_type;
#[path = "executor_tests/cache_partitioning.rs"]
mod cache_partitioning;
#[path = "executor_tests/field_styles.rs"]
mod field_styles;
#[path = "executor_tests/form_body.rs"]
mod form_body;
#[path = "executor_tests/imported_bodies.rs"]
mod imported_bodies;
#[path = "executor_tests/imported_sign_in.rs"]
mod imported_sign_in;
#[path = "executor_tests/null_body.rs"]
mod null_body;
#[path = "executor_tests/path_values.rs"]
mod path_values;
#[path = "executor_tests/rate_limit_errors.rs"]
mod rate_limit_errors;
#[path = "executor_tests/request_params.rs"]
mod request_params;
#[path = "executor_tests/request_shape.rs"]
mod request_shape;
#[path = "executor_tests/static_params.rs"]
mod static_params;
#[path = "executor_tests/upload_body.rs"]
mod upload_body;
