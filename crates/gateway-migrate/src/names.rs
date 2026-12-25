// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The name under which each old gateway offered a tool, for asking it.

use crate::model::Product;

/// Letters, digits, `_` and `-` only, as `sanitizeName` of `MetaMCP`.
fn bare(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || "_-".contains(*c))
        .collect()
}

/// Small letters and digits, runs of the rest as one `-`, as `slugify` of
/// `ContextForge`.
fn slug(name: &str) -> String {
    let dashed: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    dashed
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// Every name `product` may show `tool` of `server` under; the likeliest
/// first.
pub fn shown(product: Product, server: &str, tool: &str) -> Vec<String> {
    let mut out = match product {
        Product::LiteLlm => vec![format!("{server}-{tool}")],
        Product::MetaMcp => vec![format!("{}__{tool}", bare(server))],
        Product::ContextForge => vec![
            format!("{}-{}", slug(server), slug(tool)),
            format!("{}-{tool}", slug(server)),
        ],
        Product::AgentGateway => vec![format!("{server}_{tool}")],
        Product::Docker => vec![
            tool.to_owned(),
            format!("{server}__{tool}"),
            format!("{server}:{tool}"),
        ],
        Product::Obot | Product::Kong | Product::Portkey => vec![tool.to_owned()],
    };
    if !out.contains(&tool.to_owned()) {
        out.push(tool.to_owned());
    }
    out
}

/// What was offered in each place.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Matched {
    /// Offered by both: old name, server, tool.
    pub both: Vec<(String, String, String)>,
    /// Offered by the new gateway alone: server, tool.
    pub new_only: Vec<(String, String)>,
    /// Offered by the old gateway alone.
    pub old_only: Vec<String>,
}

/// Match what the old gateway lists with what the new one lists for each
/// server (by its old name).
pub fn matched(product: Product, old: &[String], new: &[(String, Vec<String>)]) -> Matched {
    let mut out = Matched::default();
    let mut left: Vec<&String> = old.iter().collect();
    // Longer names first, so a tool shown bare never takes the place of one
    // shown with its server.
    for attempt in 0..3 {
        for (server, tools) in new {
            for tool in tools {
                if out.both.iter().any(|(_, s, t)| s == server && t == tool) {
                    continue;
                }
                let names = shown(product, server, tool);
                let Some(name) = names.get(attempt) else {
                    continue;
                };
                if let Some(i) = left.iter().position(|o| *o == name) {
                    out.both
                        .push((left.remove(i).clone(), server.clone(), tool.clone()));
                }
            }
        }
    }
    for (server, tools) in new {
        for tool in tools {
            if !out.both.iter().any(|(_, s, t)| s == server && t == tool) {
                out.new_only.push((server.clone(), tool.clone()));
            }
        }
    }
    out.old_only = left.into_iter().cloned().collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_product_names_tools_its_own_way() {
        let new = vec![
            (
                "My Files".to_owned(),
                vec!["read_it".to_owned(), "same".to_owned()],
            ),
            (
                "web".to_owned(),
                vec!["same".to_owned(), "extra".to_owned()],
            ),
        ];
        let old: Vec<String> = ["my-files-read-it", "my-files-same", "web-same", "gone"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let m = matched(Product::ContextForge, &old, &new);
        assert_eq!(m.both.len(), 3);
        assert_eq!(m.new_only, [("web".to_owned(), "extra".to_owned())]);
        assert_eq!(m.old_only, ["gone"]);
        let old = vec!["MyFiles__same".to_owned()];
        assert_eq!(matched(Product::MetaMcp, &old, &new).both[0].1, "My Files");
    }
}
