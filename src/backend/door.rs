// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a backend will send (ADR-036).
//!
//! Every send to a backend names what it sends by a value, not by a string:
//! a tool call by the [`Permit`] that lets it be made, or by the
//! [`DefinitionCall`] a capability's permit gives its own definition; any other
//! method by an [`OtherMethod`], which cannot name `tools/call`. Only
//! `gateway_access` makes those values, and only [`Outgoing`] turns one into
//! the [`Method`] the send takes, so a route that skipped the check does not
//! compile.

use gateway_access::permit::{DefinitionCall, OtherMethod, Permit};
use serde_json::Value;

use crate::{Error, Result};

const TOOL_CALL: &str = "tools/call";

/// A method this gateway may send now. Made only here.
#[derive(Clone, Copy)]
pub(super) struct Method<'a>(&'a str);

impl<'a> Method<'a> {
    pub(super) const fn as_str(self) -> &'a str {
        self.0
    }
}

impl std::fmt::Display for Method<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

mod sealed {
    pub trait Sealed {
        /// Whether this value is for a send to `backend` with `params`.
        fn covers(&self, backend: &str, params: Option<&serde_json::Value>) -> bool;
    }
}

/// Something that may be sent to a backend; see the module documentation.
/// Sealed: no other crate and no other module can add one.
pub trait Outgoing<'a>: sealed::Sealed {
    /// The method's name on the wire.
    fn method(&self) -> &'a str;
}

/// Spend `outgoing` on one send to `backend` with `params`.
pub(super) fn vouch<'a>(
    outgoing: impl Outgoing<'a>,
    backend: &str,
    params: Option<&Value>,
) -> Result<Method<'a>> {
    Some(outgoing)
        .filter(|outgoing| outgoing.covers(backend, params))
        .map(|outgoing| Method(outgoing.method()))
        // Fail closed: a permit for another call.
        .ok_or_else(|| Error::Forbidden {
            code: crate::error::rpc_codes::INVALID_REQUEST,
            status: 403,
            message: format!("This call to '{backend}' was not the one permitted"),
        })
}

/// The tool a `tools/call` with `params` calls, as the backend reads it.
fn called(params: Option<&Value>) -> &str {
    params
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl sealed::Sealed for Permit {
    fn covers(&self, backend: &str, params: Option<&Value>) -> bool {
        Self::covers(self, backend, called(params))
    }
}

impl<'a> Outgoing<'a> for Permit {
    fn method(&self) -> &'a str {
        TOOL_CALL
    }
}

impl sealed::Sealed for DefinitionCall<'_> {
    fn covers(&self, backend: &str, params: Option<&Value>) -> bool {
        Self::covers(self, backend, called(params))
    }
}

impl<'a> Outgoing<'a> for DefinitionCall<'_> {
    fn method(&self) -> &'a str {
        TOOL_CALL
    }
}

/// `None` is a method that turned out to be a tool call: it is refused.
impl sealed::Sealed for Option<OtherMethod<'_>> {
    fn covers(&self, _backend: &str, _params: Option<&Value>) -> bool {
        self.is_some()
    }
}

impl<'a> Outgoing<'a> for Option<OtherMethod<'a>> {
    fn method(&self) -> &'a str {
        self.as_ref().map_or("", OtherMethod::as_str)
    }
}

/// The crate's own tests are about what a send does, not about who may make
/// it, and name the method. Not in any build that serves.
#[cfg(test)]
impl sealed::Sealed for &str {
    fn covers(&self, _backend: &str, _params: Option<&Value>) -> bool {
        true
    }
}

#[cfg(test)]
impl<'a> Outgoing<'a> for &'a str {
    fn method(&self) -> &'a str {
        self
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;
