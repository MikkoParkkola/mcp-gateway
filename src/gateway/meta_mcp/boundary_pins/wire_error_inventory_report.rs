// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The wire error inventory's judgement: each site's form against the reviewed rows, and the report.

use std::fmt::Write as _;

use super::*;

/// A site's code as judged after the walk, with the bindings and the class rows known.
enum Judged {
    /// A number the site sends: its text, and its value when it could be read.
    Number(String, Option<i64>),
    /// A `to_rpc_code` call.
    Mapped,
    /// The enclosing function's own `code` parameter, inside a function that has one.
    Forwarded,
    /// A bare `code` whose origin the function proves (COPY.1): where it comes from.
    Copied(String),
    /// Anything else: needs a reviewed row. `copy_of` says whether a COPY-OF row may cover it.
    Other { rest: Rest, copy_of: bool },
}

fn number(inv: &Inventory, form: &Form) -> Option<Judged> {
    match form {
        Form::Literal(n) => Some(Judged::Number(format!("literal {n}"), Some(*n))),
        Form::Constant(name) => {
            let value = value_of(inv, name, 4);
            let text = value.map_or_else(
                || format!("constant {name} (value not read)"),
                |n| format!("constant {name} = {n}"),
            );
            Some(Judged::Number(text, value))
        }
        _ => None,
    }
}

/// Whether the struct or variant named by `path` has a `code` field none of whose
/// definitions is classed NOT WIRE.
fn copy_eligible(inv: &Inventory, classes: &BTreeMap<String, String>, path: &str) -> bool {
    let fields = code_fields(inv, path);
    !fields.is_empty()
        && fields
            .iter()
            .all(|d| classes.get(&def_key(d)).map(String::as_str) != Some("NOT WIRE"))
}

/// A number form as the inner numbers SUB.1 checks: an unread constant is kept by name, so a
/// table check fails it instead of losing it.
fn inner_of(form: &Form) -> Vec<Inner> {
    match form {
        Form::Literal(n) => vec![Inner::Literal(*n)],
        Form::Constant(name) => vec![Inner::Constant(name.clone())],
        _ => Vec::new(),
    }
}

fn judge(inv: &Inventory, classes: &BTreeMap<String, String>, site: &Site) -> Judged {
    let other = |desc: &str| Judged::Other {
        rest: Rest {
            desc: desc.to_owned(),
            inner: Vec::new(),
            field_read: false,
        },
        copy_of: false,
    };
    // A `Self { code }` literal always needs a row: the walk cannot tell its impl (fail closed);
    // a number written there is still checked.
    if site.what == "literal Self" && !matches!(site.form, Form::Other(_)) {
        return Judged::Other {
            rest: Rest {
                desc: "a Self literal's code".to_owned(),
                inner: inner_of(&site.form),
                field_read: false,
            },
            copy_of: false,
        };
    }
    match &site.form {
        Form::Literal(_) | Form::Constant(_) => {
            number(inv, &site.form).unwrap_or_else(|| other("a number"))
        }
        Form::Mapped => Judged::Mapped,
        Form::Other(rest) => Judged::Other {
            rest: rest.clone(),
            copy_of: rest.field_read,
        },
        Form::Bare { line, column } => {
            let Some(origin) = inv.origins.get(&(site.file.clone(), *line, *column)) else {
                return other("code, not inside a function body");
            };
            match origin {
                Origin::Param
                    if inv
                        .forwarders
                        .contains(&(site.file.clone(), site.func.clone())) =>
                {
                    Judged::Forwarded
                }
                Origin::Param => other("code, the parameter of another function"),
                Origin::Pattern { mutable: true, .. } => other("code, bound mut by a pattern"),
                Origin::Pattern { path, .. } if copy_eligible(inv, classes, path) => {
                    Judged::Copied(format!("pattern {path}"))
                }
                Origin::Pattern { path, .. } => other(&format!(
                    "code, from a pattern of {path}, not an eligible type"
                )),
                Origin::Tuple { mutable: true, .. } => other("code, bound mut from a tuple"),
                Origin::Tuple {
                    owner,
                    callee,
                    member,
                    ..
                } => {
                    let source = tuple_is_source(inv, classes, owner.as_deref(), callee, *member);
                    if source {
                        Judged::Copied(format!("tuple from {callee}"))
                    } else {
                        other(&format!(
                            "code, from a tuple of {callee}, not classed SOURCE"
                        ))
                    }
                }
                // The site is the `let`'s own expression, read as OTHER (SUB.1 searches it);
                // a COPY-OF row may cover it only when the binding is immutable and it is a field read.
                Origin::Let { init, mutable } => {
                    let rest = match init {
                        Form::Other(rest) => rest.clone(),
                        allowed => Rest {
                            desc: match allowed {
                                Form::Literal(_) | Form::Constant(_) => "a let of a number",
                                Form::Mapped => "a let of a to_rpc_code result",
                                _ => "a let of another binding",
                            }
                            .to_owned(),
                            inner: inner_of(allowed),
                            field_read: false,
                        },
                    };
                    let copy_of = !mutable && rest.field_read;
                    let desc = format!(
                        "let {}code = {}",
                        if *mutable { "mut " } else { "" },
                        rest.desc
                    );
                    Judged::Other {
                        rest: Rest { desc, ..rest },
                        copy_of,
                    }
                }
                Origin::Elsewhere(how) => other(&format!("code, {how}")),
            }
        }
    }
}

fn tuple_is_source(
    inv: &Inventory,
    classes: &BTreeMap<String, String>,
    owner: Option<&str>,
    callee: &str,
    member: usize,
) -> bool {
    // Every tuple function the call could name must be SOURCE at that member: one
    // same-named function classed otherwise makes it OTHER (fail closed).
    let mut candidates = inv
        .definitions
        .iter()
        .filter(|d| {
            matches!(d.kind, DefKind::Tuple { .. })
                && d.name == *callee
                && match owner {
                    Some(o) if o.starts_with(|c: char| c.is_ascii_uppercase()) => o == d.owner,
                    // A bare or module-path call names a free function, as `reaches` reads it.
                    _ => d.owner == "-",
                }
        })
        .peekable();
    candidates.peek().is_some()
        && candidates.all(|d| {
            d.kind == DefKind::Tuple { member }
                && classes.get(&def_key(d)).map(String::as_str) == Some("SOURCE")
        })
}

fn judged_text(judged: &Judged) -> String {
    match judged {
        Judged::Number(text, _) => text.clone(),
        Judged::Mapped => "to_rpc_code".to_owned(),
        Judged::Forwarded => "forwarded code".to_owned(),
        Judged::Copied(from) => format!("copied, {from}"),
        Judged::Other { rest, .. } => format!("OTHER {}", rest.desc),
    }
}

/// Every site, the call sites matched to their definition; the bare name `code` outside a
/// function with that parameter is OTHER. A struct literal is a site only when its type has an
/// integer `code` field: a `code` of another type (a `String`, an enum) is no wire code (INV.1).
/// The type is matched by its last name, so a same-named type with an integer `code` elsewhere
/// still makes it a site. A `Self { code }` literal is always kept: the walk does not know the
/// impl it is in, so it cannot tell, and fails closed.
fn all_sites(inv: &Inventory) -> Vec<(Option<String>, Site)> {
    let mut sites: Vec<(Option<String>, Site)> = inv
        .sites
        .iter()
        .filter_map(|s| {
            let def = owning_def(inv, s);
            // A literal is a site when its type has an integer `code` field (one or several);
            // `Self` always is.
            let kept = match s.what.strip_prefix("literal ") {
                None | Some("Self") => true,
                Some(ty) => !code_fields(inv, ty).is_empty(),
            };
            kept.then(|| (def, s.clone()))
        })
        .collect();
    for call in &inv.calls {
        for def in &inv.definitions {
            let Some(at) = reaches(call, def) else {
                continue;
            };
            let Some(forms) = call.args.get(at) else {
                continue;
            };
            // A method call is matched by its name alone, so the report says so.
            let how = if call.method {
                "method (by name)"
            } else {
                "call"
            };
            for form in forms {
                sites.push((
                    Some(def_key(def)),
                    Site {
                        file: call.file.clone(),
                        line: call.line,
                        func: call.func.clone(),
                        what: format!("{how} {}::{}", def.owner, def.name),
                        form: form.clone(),
                    },
                ));
            }
        }
    }
    sites.sort_by(|a, b| a.1.cmp(&b.1));
    sites
}

/// The definition a non-call site belongs to: the tuple function for a tuple member, the
/// struct or variant's `code` field for a literal (`None` when several share its last name). A tuple site whose
/// function name two tuple functions in its file share has no single owner: `None`, so neither
/// one's NOT WIRE class can hide it.
fn owning_def(inv: &Inventory, site: &Site) -> Option<String> {
    if site.what.starts_with("tuple member") {
        let mut owners = inv.definitions.iter().filter(|d| {
            matches!(d.kind, DefKind::Tuple { .. }) && d.file == site.file && d.name == site.func
        });
        let first = owners.next()?;
        return owners.next().is_none().then(|| def_key(first));
    }
    let ty = site.what.strip_prefix("literal ")?;
    // Several `code` fields share the type's last name: no single owner, so no one class hides
    // the literal (fail closed, as for same-named tuple functions above).
    match code_fields(inv, ty).as_slice() {
        [only] => Some(def_key(only)),
        _ => None,
    }
}

/// The `code` field definitions of a struct or variant whose last name is `ty`.
fn code_fields<'a>(inv: &'a Inventory, ty: &str) -> Vec<&'a Definition> {
    let tail = ty.rsplit("::").next().unwrap_or(ty);
    inv.definitions
        .iter()
        .filter(|d| {
            d.kind == DefKind::Field
                && d.name == "code"
                && d.owner.rsplit("::").next() == Some(tail)
        })
        .collect()
}

/// A reviewed site row: its kind (`numbers`, `forward`, `REPLAY`, `COPY-OF`), its detail
/// (the numbers, where a replayed code was stored, or the type a copy is read from), and how many
/// OTHER sites it covers: one, or the `sites: N` its reason states when several share its file,
/// function and what (each reviewed; a new one fails the count until it is).
struct SiteRow {
    kind: String,
    detail: String,
    sites: usize,
}

/// The `sites: N` a row's reason states, else one.
fn stated_sites(reason: &str) -> usize {
    reason
        .split_once("sites: ")
        .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(1)
}

/// The reviewed rows: definition classes by `def_key`, site rows by (file, function, what),
/// and every row that is neither shape.
fn reviewed(
    text: &str,
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, SiteRow>,
    Vec<String>,
) {
    let mut definitions = BTreeMap::new();
    let mut sites = BTreeMap::new();
    let mut malformed = Vec::new();
    for row in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let cols: Vec<&str> = row.split('\t').collect();
        match cols.as_slice() {
            ["definition", file, owner, name, kind, class, _reason] => {
                let key = format!("{file}\t{owner}\t{name}\t{kind}");
                if definitions
                    .insert(key.clone(), (*class).to_owned())
                    .is_some()
                {
                    malformed.push(format!("duplicate definition row: {key}"));
                }
            }
            ["site", file, func, what, kind, detail, reason] => {
                let key = format!("{file}\t{func}\t{what}");
                let row = SiteRow {
                    kind: (*kind).to_owned(),
                    detail: (*detail).to_owned(),
                    sites: stated_sites(reason),
                };
                if sites.insert(key.clone(), row).is_some() {
                    malformed.push(format!("duplicate site row: {key}"));
                }
            }
            _ => malformed.push(format!("malformed row: {row}")),
        }
    }
    (definitions, sites, malformed)
}

/// The classes a definition row may carry: a tuple function is SOURCE or NOT WIRE, a field or
/// parameter SENDS, FORWARDS or NOT WIRE.
fn class_fits(def: &Definition, class: &str) -> bool {
    match def.kind {
        DefKind::Tuple { .. } => matches!(class, "SOURCE" | "NOT WIRE"),
        DefKind::Field | DefKind::Param { .. } => {
            matches!(class, "SENDS" | "FORWARDS" | "NOT WIRE")
        }
    }
}

/// Why a number fails against the table, if it does; `None` when no table is given (the
/// table is a later step) or the number is in it.
fn number_fails(number: Option<i64>, text: &str, table: Option<&BTreeSet<i64>>) -> Option<String> {
    let table = table?;
    match number {
        Some(n) if table.contains(&n) => None,
        Some(n) => Some(format!("{text}: {n} is no table entry")),
        None => Some(format!("{text}: its value is not read")),
    }
}

/// What is wrong with an OTHER site under `row` (none when the row covers it), with SUB.1: every
/// number written inside the expression is checked against the table whatever the row says.
fn other_fails(
    inv: &Inventory,
    classes: &BTreeMap<String, String>,
    rest: &Rest,
    copy_of: bool,
    row: Option<&SiteRow>,
    table: Option<&BTreeSet<i64>>,
) -> Vec<String> {
    let mut wrong: Vec<String> = rest
        .inner
        .iter()
        .filter_map(|inner| match inner {
            Inner::Literal(n) => number_fails(Some(*n), &format!("inside {}", rest.desc), table),
            Inner::Constant(name) => number_fails(
                value_of(inv, name, 4),
                &format!("{name} inside {}", rest.desc),
                table,
            ),
        })
        .collect();
    let Some(row) = row else {
        return wrong;
    };
    match row.kind.as_str() {
        "REPLAY" if matches!(row.detail.trim(), "" | "-") => {
            wrong.push("a REPLAY row must name where the stored code was written".to_owned());
        }
        "forward" if row.detail.trim() != "-" => {
            wrong.push("a forward row's detail is -".to_owned());
        }
        "forward" | "REPLAY" => {}
        "COPY-OF" if !copy_of => wrong.push(format!(
            "a COPY-OF row covers only an immutable read of a field named code, not {}",
            rest.desc
        )),
        "COPY-OF" => {
            // Eligible: a `code` field classed SENDS, or the backend's own error of the pass-through.
            let fields = code_fields(inv, &row.detail);
            let eligible = fields.iter().any(|d| {
                let class = classes.get(&def_key(d)).map(String::as_str);
                class == Some("SENDS")
                    || (d.owner.ends_with("BackendJsonRpc") && class != Some("NOT WIRE"))
            });
            if !eligible {
                wrong.push(format!(
                    "a COPY-OF row names {}, which has no code field classed SENDS",
                    row.detail
                ));
            }
        }
        "numbers" => {
            let numbers: Vec<&str> = row
                .detail
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if numbers.is_empty() {
                wrong.push("a numbers row records no number".to_owned());
            }
            for text in numbers {
                let value = text.parse::<i64>().ok().or_else(|| value_of(inv, text, 4));
                // A row number must read as a number with or without a table.
                if value.is_none() {
                    wrong.push(format!(
                        "row number {text} is neither an integer nor a constant the inventory reads"
                    ));
                }
                wrong.extend(
                    value.and_then(|_| number_fails(value, &format!("row number {text}"), table)),
                );
            }
        }
        other => wrong.push(format!("a site row of no class: {other}")),
    }
    wrong
}

/// What one reading of the inventory against the reviewed rows found.
struct Report {
    /// The whole inventory, one line per definition and site.
    text: String,
    /// Definitions with no class row.
    unclassed: usize,
    /// OTHER sites with no reviewed row: the fail-fast's count.
    needs_row: usize,
    /// Rows that are wrong, and numbers that fail against the table when one is given.
    wrong: Vec<String>,
}

/// Read the inventory against `rows`, and against `table` (the numbers the table holds) when
/// one is given; the production row gives none until the table exists.
fn report(inv: &Inventory, rows: &str, table: Option<&BTreeSet<i64>>) -> Report {
    let (classes, site_rows, mut wrong) = reviewed(rows);
    let mut out = String::new();
    let mut unclassed = 0;
    let mut seen_defs = BTreeSet::new();
    let mut seen_sites: BTreeMap<String, usize> = BTreeMap::new();
    let _ = writeln!(out, "== definitions ({})", inv.definitions.len());
    for def in &inv.definitions {
        let key = def_key(def);
        seen_defs.insert(key.clone());
        let class = classes.get(&key).map_or("NO ROW", String::as_str);
        if class == "NO ROW" {
            unclassed += 1;
        } else if !class_fits(def, class) {
            wrong.push(format!("class {class} does not fit: {key}"));
        }
        let _ = writeln!(out, "definition\t{key}\t{class}\t:{}", def.line);
    }
    let sites = all_sites(inv);
    let mut needs_row = 0;
    let mut per_def: BTreeMap<String, usize> = BTreeMap::new();
    let _ = writeln!(out, "== sites ({})", sites.len());
    for (def, site) in &sites {
        // A site of a definition classed NOT WIRE is not a wire site.
        if def
            .as_ref()
            .is_some_and(|k| classes.get(k).is_some_and(|c| c == "NOT WIRE"))
        {
            continue;
        }
        let key = format!("{}\t{}\t{}", site.file, site.func, site.what);
        let judged = judge(inv, &classes, site);
        let mut mark = String::new();
        match &judged {
            Judged::Number(text, value) => {
                if let Some(why) = number_fails(*value, text, table) {
                    wrong.push(format!("{key}: {why}"));
                }
            }
            Judged::Other { rest, copy_of } => {
                *seen_sites.entry(key.clone()).or_default() += 1;
                let row = site_rows.get(&key);
                if row.is_none() {
                    needs_row += 1;
                    *per_def
                        .entry(def.clone().unwrap_or_else(|| site.what.clone()))
                        .or_default() += 1;
                    mark = if *copy_of {
                        "NEEDS ROW (COPY-OF fits)"
                    } else {
                        "NEEDS ROW"
                    }
                    .to_owned();
                }
                for why in other_fails(inv, &classes, rest, *copy_of, row, table) {
                    wrong.push(format!("{key}: {why}"));
                }
            }
            Judged::Mapped | Judged::Forwarded | Judged::Copied(_) => {}
        }
        let _ = writeln!(
            out,
            "site\t{key}\t{}\t:{}\t{mark}",
            judged_text(&judged),
            site.line
        );
    }
    // A row that matches nothing is stale (its site or definition moved or went away).
    for key in classes.keys().filter(|k| !seen_defs.contains(*k)) {
        wrong.push(format!("a definition row matches no definition: {key}"));
    }
    for key in site_rows.keys().filter(|k| !seen_sites.contains_key(*k)) {
        wrong.push(format!("a site row matches no OTHER site: {key}"));
    }
    // A row clears the sites it counts, never more: several OTHER sites sharing file, function and
    // what need `sites: N` to match, so a new one fails until it is reviewed.
    for (key, count) in &seen_sites {
        if let Some(row) = site_rows.get(key)
            && row.sites != *count
        {
            wrong.push(format!(
                "{key}: the row covers {} site(s) but {count} share it (state `sites: {count}` once each is reviewed)",
                row.sites
            ));
        }
    }
    let _ = writeln!(out, "== OTHER sites with no row, by definition or kind");
    for (key, n) in &per_def {
        let _ = writeln!(out, "{n}\t{key}");
    }
    let _ = writeln!(out, "== wrong ({})", wrong.len());
    for line in &wrong {
        let _ = writeln!(out, "{line}");
    }
    Report {
        text: out,
        unclassed,
        needs_row,
        wrong,
    }
}

fn scan(root: &Path, roots: &[&str]) -> Inventory {
    let mut inv = Inventory::default();
    walk(root, roots, &mut inv).expect("the walk reads every module");
    inv.settle();
    inv
}

impl Inventory {
    /// The tuple sites, once the walk has seen every function: a tuple in a function whose name
    /// is ambiguous has every member as a site (fail closed); otherwise the member its function's
    /// return type names.
    fn settle(&mut self) {
        for (file, func, members) in std::mem::take(&mut self.tuple_literals) {
            let key = (file.clone(), func.clone().unwrap_or_default());
            let chosen: Vec<usize> = if self.ambiguous_tuple_fns.contains(&key) {
                (0..members.len()).collect()
            } else {
                self.tuple_fns.get(&key).copied().into_iter().collect()
            };
            for member in chosen {
                let Some((at_line, forms)) = members.get(member) else {
                    continue;
                };
                for form in forms {
                    self.sites.push(Site {
                        file: file.clone(),
                        line: *at_line,
                        func: func.clone().unwrap_or_else(|| "-".to_owned()),
                        what: format!("tuple member {member}"),
                        form: form.clone(),
                    });
                }
            }
        }
    }
}

#[path = "wire_error_inventory_rows.rs"]
mod rows;
