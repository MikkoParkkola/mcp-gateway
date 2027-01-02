// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! OAuth 2.0 Client for MCP Gateway
//!
//! Implements OAuth Authorization Code flow with PKCE (RFC 7636) for
//! MCP backends that require authentication.
//!
//! Features:
//! - OAuth metadata discovery (RFC 8414)
//! - Authorization code flow with PKCE
//! - Token storage and automatic refresh
//! - Browser-based authorization
//! - Callback server for auth code reception

pub(crate) mod answer;
mod callback;
pub mod client;
pub(crate) mod login_gate;
mod metadata;
mod storage;
mod token_file;
#[cfg(tp5)]
#[cfg(test)]
mod upgrade_path_tests;

#[cfg(feature = "webui")]
pub(crate) use callback::{PortHolder, holder_of};
pub(crate) use client::OAUTH_AUTHORIZATION_WINDOW;
pub use client::{OAuthClient, OAuthClientConfig};
pub use metadata::{AuthorizationServerMetadata, IssuerSource, ProtectedResourceMetadata};
pub(crate) use storage::{
    ConfiguredKey, KeyWatch, SignInKeys, Stored, key_source_for, no_config_read, saved_sign_ins_row,
};
#[cfg(test)]
pub(crate) use storage::{KeyAnswer, MemoryKeys, SaveFor};
pub use storage::{TokenInfo, TokenStorage};
