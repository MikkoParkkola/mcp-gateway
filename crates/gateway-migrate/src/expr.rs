// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A rule about tool names, and the comparison of two of them over every
//! possible name, tools added tomorrow included.
//!
//! Every product's rules become one [`Expr`]. mcp-gateway itself knows only
//! exact names and `prefix*`, so all names fall into finitely many classes: a
//! name some rule spells out, or "starts with this prefix, and with no longer
//! prefix a rule uses". One [`Point`] stands for each class, so checking the
//! points checks every name. A rule that a class cannot settle (a suffix, a
//! regular expression) is [`Truth::Unknown`] there, and unknown always counts
//! as "the old gateway did not allow it".

use std::collections::BTreeSet;

/// A condition on a tool's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// No tool.
    Never,
    /// Every tool, later ones included.
    Always,
    /// This name.
    Exact(String),
    /// Names that start with this.
    Prefix(String),
    /// Names that end with this.
    Suffix(String),
    /// Names that hold this.
    Contains(String),
    /// Names in which this regular expression finds a match.
    Regex(String),
    /// A condition that names alone cannot settle; the text says which.
    Unknown(String),
    /// The opposite.
    Not(Box<Expr>),
    /// At least one of these.
    Any(Vec<Expr>),
    /// All of these.
    All(Vec<Expr>),
}

/// The answer of a rule at one point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truth {
    /// The rule holds for every name the point stands for.
    Yes,
    /// The rule holds for none of them.
    No,
    /// It cannot be told, or differs among them.
    Unknown,
}

impl Truth {
    fn of(b: bool) -> Self {
        if b { Self::Yes } else { Self::No }
    }

    fn not(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// One class of tool names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Point {
    /// This one name.
    Name(String),
    /// Every other name whose longest listed prefix is this.
    Rest(String),
}

impl Point {
    /// Words for a report.
    pub fn describe(&self) -> String {
        match self {
            Self::Name(n) => format!("the tool {n:?}"),
            Self::Rest(p) if p.is_empty() => {
                "any tool no rule names, one added later included".to_owned()
            }
            Self::Rest(p) => {
                format!("any tool starting {p:?} that no rule names, one added later included")
            }
        }
    }
}

impl Expr {
    /// At least one of `items`.
    pub fn any(items: impl IntoIterator<Item = Self>) -> Self {
        let mut out = Vec::new();
        for item in items {
            match item {
                Self::Never => {}
                Self::Always => return Self::Always,
                Self::Any(inner) => out.extend(inner),
                other => out.push(other),
            }
        }
        match out.len() {
            0 => Self::Never,
            1 => out.remove(0),
            _ => Self::Any(out),
        }
    }

    /// All of `items`.
    pub fn all(items: impl IntoIterator<Item = Self>) -> Self {
        let mut out = Vec::new();
        for item in items {
            match item {
                Self::Always => {}
                Self::Never => return Self::Never,
                Self::All(inner) => out.extend(inner),
                other => out.push(other),
            }
        }
        match out.len() {
            0 => Self::Always,
            1 => out.remove(0),
            _ => Self::All(out),
        }
    }

    /// The opposite of `self`.
    #[must_use]
    pub fn negate(self) -> Self {
        match self {
            Self::Always => Self::Never,
            Self::Never => Self::Always,
            Self::Not(inner) => *inner,
            other => Self::Not(Box::new(other)),
        }
    }

    /// Exactly these names.
    pub fn names<S: Into<String>>(names: impl IntoIterator<Item = S>) -> Self {
        Self::any(names.into_iter().map(|n| Self::Exact(n.into())))
    }

    /// Whether no name can be allowed by it.
    pub fn is_never(&self) -> bool {
        matches!(self, Self::Never)
    }

    /// Every rule in it that is neither an exact name nor a prefix, in words.
    pub fn beyond_prefix(&self) -> Vec<String> {
        match self {
            Self::Suffix(s) => vec![format!("names ending {s:?}")],
            Self::Contains(s) => vec![format!("names holding {s:?}")],
            Self::Regex(s) => vec![format!("the regular expression {s:?}")],
            Self::Unknown(why) => vec![why.clone()],
            Self::Not(inner) => inner.beyond_prefix(),
            Self::Any(items) | Self::All(items) => {
                items.iter().flat_map(Self::beyond_prefix).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Whether it names the tool `name` itself.
    pub fn names_tool(&self, name: &str) -> bool {
        let mut names = BTreeSet::new();
        self.atoms(&mut names, &mut BTreeSet::new());
        names.contains(name)
    }

    fn atoms(&self, names: &mut BTreeSet<String>, prefixes: &mut BTreeSet<String>) {
        match self {
            Self::Exact(n) => {
                names.insert(n.clone());
            }
            Self::Prefix(p) => {
                prefixes.insert(p.clone());
            }
            Self::Not(inner) => inner.atoms(names, prefixes),
            Self::Any(items) | Self::All(items) => {
                for item in items {
                    item.atoms(names, prefixes);
                }
            }
            _ => {}
        }
    }

    /// The rule's answer at `point`. The point must come from [`points`] over
    /// a set that includes this rule.
    pub fn at(&self, point: &Point) -> Truth {
        let (text, whole) = match point {
            Point::Name(n) => (n.as_str(), true),
            Point::Rest(p) => (p.as_str(), false),
        };
        match self {
            Self::Never => Truth::No,
            Self::Always => Truth::Yes,
            Self::Exact(n) => Truth::of(whole && n == text),
            Self::Prefix(p) => Truth::of(text.starts_with(p.as_str())),
            Self::Suffix(s) if whole || s.is_empty() => Truth::of(text.ends_with(s.as_str())),
            Self::Contains(s) if whole || text.contains(s.as_str()) => {
                Truth::of(text.contains(s.as_str()))
            }
            Self::Regex(r) if whole => {
                regex::Regex::new(r).map_or(Truth::Unknown, |r| Truth::of(r.is_match(text)))
            }
            Self::Suffix(_) | Self::Contains(_) | Self::Regex(_) | Self::Unknown(_) => {
                Truth::Unknown
            }
            Self::Not(inner) => inner.at(point).not(),
            Self::Any(items) => fold(items, point, Truth::No, Truth::Yes),
            Self::All(items) => fold(items, point, Truth::Yes, Truth::No),
        }
    }
}

/// Three-valued OR (`stop` is Yes) or AND (`stop` is No) over `items`.
fn fold(items: &[Expr], point: &Point, start: Truth, stop: Truth) -> Truth {
    let mut best = start;
    for item in items {
        let truth = item.at(point);
        if truth == stop {
            return stop;
        }
        if truth == Truth::Unknown {
            best = Truth::Unknown;
        }
    }
    best
}

/// One point for every class of names the rules in `exprs` and the names in
/// `known` can tell apart.
pub fn points<'a>(
    exprs: impl IntoIterator<Item = &'a Expr>,
    known: impl IntoIterator<Item = &'a String>,
) -> Vec<Point> {
    let mut names: BTreeSet<String> = known.into_iter().cloned().collect();
    let mut prefixes = BTreeSet::from([String::new()]);
    for expr in exprs {
        expr.atoms(&mut names, &mut prefixes);
    }
    names
        .into_iter()
        .map(Point::Name)
        .chain(prefixes.into_iter().map(Point::Rest))
        .collect()
}

/// How `after` compares with `before` over every tool name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Difference {
    /// Where `after` allows what `before` did not surely allow.
    pub gained: Vec<Point>,
    /// Where `before` allowed, or may have allowed, what `after` refuses.
    pub lost: Vec<Point>,
}

/// Compare two rules over every tool name, `known` ones named one by one.
pub fn compare(before: &Expr, after: &Expr, known: &BTreeSet<String>) -> Difference {
    let mut difference = Difference::default();
    for point in points([before, after], known) {
        let was = before.at(&point);
        if after.at(&point) == Truth::No {
            if was != Truth::No {
                difference.lost.push(point);
            }
        } else if was != Truth::Yes {
            difference.gained.push(point);
        }
    }
    difference
}
