// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Writes an [`Expr`] in the two lists mcp-gateway has: allowed and denied
//! names, each exact or `prefix*`, a denial winning.
//!
//! Whatever the lists cannot say stays off. The caller learns what was lost
//! by comparing, never from here, so an error here cannot hide itself.

use std::collections::{BTreeMap, BTreeSet};

use crate::expr::{Expr, Point, Truth, points};

/// The two lists, for one server's tools by their own names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    /// Allowed patterns; `None` is every tool.
    pub allow: Option<Vec<String>>,
    /// Denied patterns.
    pub deny: Vec<String>,
}

impl Lists {
    /// Whether the lists let nothing through.
    pub fn is_nothing(&self) -> bool {
        self.allow.as_ref().is_some_and(Vec::is_empty) || self.deny.iter().any(|d| d == "*")
    }
}

/// Whether mcp-gateway can call a tool so named: letters, digits, `_`, `-`.
pub fn callable(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

struct Tree {
    /// Whether each region is allowed.
    regions: BTreeMap<String, bool>,
    /// Whether each named tool is allowed.
    names: BTreeMap<String, bool>,
}

impl Tree {
    fn new(expr: &Expr, known: &BTreeSet<String>) -> Self {
        let mut tree = Self {
            regions: BTreeMap::new(),
            names: BTreeMap::new(),
        };
        for point in points([expr], known) {
            let yes = expr.at(&point) == Truth::Yes;
            match point {
                Point::Name(n) if callable(&n) => tree.names.insert(n, yes),
                Point::Rest(p) if callable(&p) => tree.regions.insert(p, yes),
                _ => None,
            };
        }
        tree
    }

    /// Regions with the answer `want` inside `within` that no wider region
    /// with that answer, also inside `within`, covers.
    fn outermost(&self, want: bool, within: &str) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for (p, yes) in &self.regions {
            if *yes == want && p.starts_with(within) && !out.iter().any(|o| p.starts_with(o)) {
                out.push(p);
            }
        }
        out
    }
}

fn pattern(prefix: &str) -> String {
    format!("{prefix}*")
}

/// The two lists for `expr`; `known` tools are listed by name where a rule
/// about future names cannot be written.
pub fn both_lists(expr: &Expr, known: &BTreeSet<String>) -> Lists {
    let tree = Tree::new(expr, known);
    let allowed = tree.outermost(true, "");
    let mut lists = Lists::default();
    let mut allow: Vec<String> = Vec::new();
    for region in &allowed {
        allow.push(pattern(region));
        let denied = tree.outermost(false, region);
        for (name, yes) in &tree.names {
            if !yes && name.starts_with(region) && !denied.iter().any(|d| name.starts_with(d)) {
                lists.deny.push(name.clone());
            }
        }
        lists.deny.extend(denied.iter().map(|d| pattern(d)));
    }
    for (name, yes) in &tree.names {
        if *yes && !allowed.iter().any(|r| name.starts_with(r)) {
            allow.push(name.clone());
        }
    }
    if allowed != [""] {
        lists.allow = Some(allow);
    }
    lists
}

/// One list of allowed patterns for `expr`, for a place that has no list of
/// denied ones; `None` is every tool.
pub fn allow_list(expr: &Expr, known: &BTreeSet<String>) -> Option<Vec<String>> {
    let tree = Tree::new(expr, known);
    // A region counts only when nothing inside it is refused.
    let whole: Vec<&str> = tree
        .regions
        .iter()
        .filter(|(p, yes)| {
            **yes
                && !tree.regions.iter().any(|(q, y)| !y && q.starts_with(*p))
                && !tree.names.iter().any(|(n, y)| !y && n.starts_with(*p))
        })
        .map(|(p, _)| p.as_str())
        .collect();
    let outer: Vec<&str> = whole
        .iter()
        .filter(|p| !whole.iter().any(|q| q != *p && p.starts_with(q)))
        .copied()
        .collect();
    if outer == [""] {
        return None;
    }
    let mut list: Vec<String> = outer.iter().map(|p| pattern(p)).collect();
    for (name, yes) in &tree.names {
        if *yes && !outer.iter().any(|r| name.starts_with(r)) {
            list.push(name.clone());
        }
    }
    Some(list)
}
