// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Some tools need the user's own address, so their file ships with an example
//! one. A call stops with a message until that address is filled in.

use crate::capability::CapabilityDefinition;
use crate::{Error, Result};

/// The first host label of each example address, and what a real one looks
/// like. Matched whole: a real host may begin with the same word.
const EXAMPLES: [(&str, &str); 3] = [
    ("your-domain", "https://acme.atlassian.net"),
    ("your-instance", "https://acme.my.salesforce.com"),
    ("your-node", "https://node.example.com"),
];

/// Refuse a tool whose file still holds an example address.
pub(super) fn require_filled_in(capability: &CapabilityDefinition) -> Result<()> {
    let Some(provider) = capability.primary_provider() else {
        return Ok(());
    };
    let config = &provider.config;
    let (field, address) = if config.uses_endpoint() {
        ("endpoint", &config.endpoint)
    } else {
        ("base_url", &config.base_url)
    };
    let Ok(url) = url::Url::parse(address) else {
        return Ok(());
    };
    let label = url.host_str().and_then(|host| host.split('.').next());
    let Some((_, example)) = EXAMPLES.iter().find(|(first, _)| Some(*first) == label) else {
        return Ok(());
    };
    let name = &capability.name;
    Err(Error::Config(format!(
        "'{name}' stops here until its address is filled in. Set `{field}` in the tool's file \
         ({name}.yaml, unless you renamed it) to your own address, for example {example}, then \
         run `mcp-gateway cap pin` on the file."
    )))
}
