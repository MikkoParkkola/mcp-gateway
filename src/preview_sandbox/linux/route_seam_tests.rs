// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The route rows' way to a real cold npx start (test builds only): the
//! launcher, helper and proxy of the Linux sandbox fetching a package from the
//! fake registry, handed to the web UI route's scripted-start seam.

use super::fetch_registry::Registry;
use crate::preview_sandbox::{Started, Target};

/// The fake registry's one package, and the bin it ships.
pub(crate) const PACKAGE: &str = "mcp-cold";

/// Keeps the fake registry serving while the route's preview runs.
pub(crate) struct Cold {
    _registry: Registry,
}

/// `npx mcp-cold`, the command the route is asked to preview.
pub(crate) fn target() -> Target {
    Target {
        program: "npx".into(),
        args: vec![PACKAGE.into()],
    }
}

/// `script` as the package's bin, fetched cold from the fake registry through
/// the production fetch step: the started preview, or `None` where this host
/// cannot run the rows and they are not required.
pub(crate) async fn start(script: &[u8]) -> Option<(Cold, Started)> {
    use super::fetch_registry::script_package;
    use super::fetch_rows::{gateway_bin, host_npx, sandbox_runs, started_npx};
    let gateway = gateway_bin()?;
    host_npx()?;
    if !sandbox_runs(&gateway).await {
        return None;
    }
    let registry = Registry::start(vec![script_package(PACKAGE, script)], "route rows CA").await;
    let started = started_npx(&gateway, &registry, PACKAGE).await;
    Some((
        Cold {
            _registry: registry,
        },
        started,
    ))
}
