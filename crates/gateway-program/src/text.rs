// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Values as text: `str`, `repr` and format specs.

use crate::error::Fault;
use crate::value::Val;

/// The most characters a `repr` or `str` of a container writes.
const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_DEPTH: usize = 60;
const MAX_WIDTH: usize = 10_000;

/// `text` cut to `max` characters, for an error message.
pub(crate) fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// A float as Python prints it.
pub(crate) fn float(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_owned();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.to_owned();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_owned();
    }
    let size = f.abs();
    if (1e-4..1e16).contains(&size) {
        let text = format!("{f}");
        return if text.contains('.') {
            text
        } else {
            text + ".0"
        };
    }
    exponent(&format!("{f:e}"))
}

/// Rust's `1e-7` as Python's `1e-07`.
fn exponent(text: &str) -> String {
    let (digits, power) = text.split_once('e').unwrap_or((text, "0"));
    let (sign, power) = match power.strip_prefix('-') {
        Some(rest) => ('-', rest),
        None => ('+', power),
    };
    format!("{digits}e{sign}{power:0>2}")
}

pub(crate) fn str_of(value: &Val) -> Result<String, Fault> {
    match value {
        Val::Str(s) => Ok(s.text.to_string()),
        Val::Exc(e) => Ok(e.raised.message.clone()),
        Val::Date(d) => Ok(d.iso().replace('T', " ")),
        other => repr(other),
    }
}

pub(crate) fn repr(value: &Val) -> Result<String, Fault> {
    let mut out = String::new();
    write_repr(value, &mut out, 0)?;
    Ok(out)
}

pub(crate) fn quote(text: &str, out: &mut String) {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    out.push(quote);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
}

fn write_items(
    items: &[Val],
    (open, close): (&str, &str),
    out: &mut String,
    depth: usize,
) -> Result<(), Fault> {
    out.push_str(open);
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        write_repr(item, out, depth + 1)?;
    }
    out.push_str(close);
    Ok(())
}

fn write_repr(value: &Val, out: &mut String, depth: usize) -> Result<(), Fault> {
    if out.len() > MAX_TEXT {
        return Err(Fault::raise("ValueError", "the text form is too large"));
    }
    if depth > MAX_DEPTH {
        return Err(Fault::raise(
            "RecursionError",
            "the value is nested too deeply",
        ));
    }
    match value {
        Val::None => out.push_str("None"),
        Val::Bool(b) => out.push_str(if *b { "True" } else { "False" }),
        Val::Int(i) => out.push_str(&i.to_string()),
        Val::Float(f) => out.push_str(&float(*f)),
        Val::Str(s) => quote(&s.text, out),
        Val::List(l) => write_items(&l.borrow(), ("[", "]"), out, depth)?,
        Val::Tuple(t) => {
            let close = if t.items.len() == 1 { ",)" } else { ")" };
            write_items(&t.items, ("(", close), out, depth)?;
        }
        Val::Set(s) if s.len() == 0 => out.push_str("set()"),
        Val::Set(s) => {
            let items: Vec<Val> = s.borrow().values().map(|(k, _)| k.clone()).collect();
            write_items(&items, ("{", "}"), out, depth)?;
        }
        Val::Dict(d) => {
            out.push('{');
            for (i, (key, item)) in d.borrow().values().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_repr(key, out, depth + 1)?;
                out.push_str(": ");
                write_repr(item, out, depth + 1)?;
            }
            out.push('}');
        }
        Val::Range(start, stop, 1) => out.push_str(&format!("range({start}, {stop})")),
        Val::Range(start, stop, step) => {
            out.push_str(&format!("range({start}, {stop}, {step})"));
        }
        Val::Func(f) => out.push_str(&format!("<function {}>", f.def.name)),
        Val::Native(name) => out.push_str(&format!("<class '{name}'>")),
        Val::Method(m) => out.push_str(&format!("<method {}>", m.name)),
        Val::Module(name) => out.push_str(&format!("<module '{name}'>")),
        Val::Exc(e) => {
            out.push_str(&e.raised.kind);
            out.push('(');
            quote(&e.raised.message, out);
            out.push(')');
        }
        Val::Date(d) => out.push_str(&format!("{}('{}')", d.type_name(), d.iso())),
        Val::Delta(s) => out.push_str(&delta(*s)),
        Val::Pattern(p) => out.push_str(&format!("re.compile('{}')", p.regex.as_str())),
        Val::Match(_) => out.push_str("<re.Match>"),
    }
    Ok(())
}

pub(crate) fn delta(seconds: i64) -> String {
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let clock = format!("{}:{:02}:{:02}", rest / 3600, rest / 60 % 60, rest % 60);
    match days {
        0 => clock,
        1 | -1 => format!("{days} day, {clock}"),
        _ => format!("{days} days, {clock}"),
    }
}

/// A parsed format spec: `[[fill]align][sign][0][width][,][.precision][type]`.
#[derive(Default)]
struct Spec {
    fill: Option<char>,
    align: Option<char>,
    sign: Option<char>,
    zero: bool,
    width: usize,
    comma: Option<char>,
    precision: Option<usize>,
    kind: Option<char>,
}

fn parse_spec(text: &str) -> Result<Spec, Fault> {
    let bad = || {
        Fault::raise(
            "ValueError",
            format!("Invalid format specifier '{}'", clip(text, 40)),
        )
    };
    let chars: Vec<char> = text.chars().collect();
    let mut spec = Spec::default();
    let mut at = 0;
    let is_align = |c: Option<&char>| matches!(c, Some('<' | '>' | '^' | '='));
    if is_align(chars.get(1)) {
        spec.fill = chars.first().copied();
        spec.align = chars.get(1).copied();
        at = 2;
    } else if is_align(chars.first()) {
        spec.align = chars.first().copied();
        at = 1;
    }
    if let Some(c @ ('+' | '-' | ' ')) = chars.get(at) {
        spec.sign = Some(*c);
        at += 1;
    }
    if chars.get(at) == Some(&'0') {
        spec.zero = true;
        at += 1;
    }
    let number = |at: &mut usize| -> Option<usize> {
        let start = *at;
        while chars.get(*at).is_some_and(char::is_ascii_digit) {
            *at += 1;
        }
        chars[start..*at].iter().collect::<String>().parse().ok()
    };
    if chars.get(at).is_some_and(char::is_ascii_digit) {
        spec.width = number(&mut at)
            .filter(|w| *w <= MAX_WIDTH)
            .ok_or_else(bad)?;
    }
    if let Some(c @ (',' | '_')) = chars.get(at) {
        spec.comma = Some(*c);
        at += 1;
    }
    if chars.get(at) == Some(&'.') {
        at += 1;
        spec.precision = Some(number(&mut at).filter(|p| *p <= 300).ok_or_else(bad)?);
    }
    if let Some(c) = chars.get(at) {
        spec.kind = Some(*c);
        at += 1;
    }
    if at != chars.len() {
        return Err(bad());
    }
    Ok(spec)
}

fn group(digits: &str, mark: char) -> String {
    let (whole, rest) = match digits.find(['.', 'e']) {
        Some(at) => digits.split_at(at),
        None => (digits, ""),
    };
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i).is_multiple_of(3) {
            out.push(mark);
        }
        out.push(c);
    }
    out + rest
}

/// `%g`: `precision` significant digits, no trailing zeros.
fn general(f: f64, precision: usize) -> String {
    let precision = precision.max(1);
    if f == 0.0 {
        return "0".to_owned();
    }
    let sci = format!("{f:.*e}", precision - 1);
    let (digits, power) = sci.split_once('e').unwrap_or((&sci, "0"));
    let power: i32 = power.parse().unwrap_or(0);
    let trim = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s.to_owned()
        }
    };
    let digits_shown = i32::try_from(precision).unwrap_or(i32::MAX);
    if power < -4 || power >= digits_shown {
        return exponent(&format!("{}e{power}", trim(digits)));
    }
    let places = usize::try_from(digits_shown - 1 - power).unwrap_or(0);
    trim(&format!("{f:.places$}"))
}

/// `format(value, spec)`.
pub(crate) fn format_value(value: &Val, spec_text: &str) -> Result<String, Fault> {
    if spec_text.is_empty() {
        return str_of(value);
    }
    if let Val::Date(d) = value {
        return d.format(spec_text);
    }
    let spec = parse_spec(spec_text)?;
    let unknown = |kind: char| {
        Fault::raise(
            "ValueError",
            format!(
                "Unknown format code '{kind}' for object of type '{}'",
                value.type_name()
            ),
        )
    };
    let (negative, mut body, numeric) = match value {
        Val::Int(_) | Val::Bool(_) | Val::Float(_) => {
            let (negative, body) =
                number_body(value, &spec).ok_or_else(|| unknown(spec.kind.unwrap_or('d')))?;
            (negative, body, true)
        }
        Val::Str(_) if matches!(spec.kind, None | Some('s')) => {
            let text = str_of(value)?;
            let text = match spec.precision {
                Some(p) => text.chars().take(p).collect(),
                None => text,
            };
            (false, text, false)
        }
        Val::Str(_) => return Err(unknown(spec.kind.unwrap_or('s'))),
        _ => {
            return Err(Fault::raise(
                "TypeError",
                format!(
                    "unsupported format string passed to {}.__format__",
                    value.type_name()
                ),
            ));
        }
    };
    if let Some(mark) = spec.comma {
        body = group(&body, mark);
    }
    let sign = match (negative, spec.sign) {
        (true, _) => "-",
        (false, Some('+')) => "+",
        (false, Some(' ')) => " ",
        _ => "",
    };
    let missing = spec.width.saturating_sub(body.chars().count() + sign.len());
    let fill = spec.fill.unwrap_or(if spec.zero { '0' } else { ' ' });
    let pad = |n: usize| std::iter::repeat_n(fill, n).collect::<String>();
    let align = spec.align.unwrap_or(match (numeric, spec.zero) {
        (true, true) => '=',
        (true, false) => '>',
        _ => '<',
    });
    Ok(match align {
        '=' => format!("{sign}{}{body}", pad(missing)),
        '>' => format!("{}{sign}{body}", pad(missing)),
        '^' => format!(
            "{}{sign}{body}{}",
            pad(missing / 2),
            pad(missing - missing / 2)
        ),
        _ => format!("{sign}{body}{}", pad(missing)),
    })
}

/// A number's sign and digits under `spec`; `None` for a code that does not
/// fit the type.
#[allow(clippy::cast_precision_loss)] // as Python's int-to-float formatting
fn number_body(value: &Val, spec: &Spec) -> Option<(bool, String)> {
    let int = match value {
        Val::Int(i) => Some(*i),
        Val::Bool(b) => Some(i64::from(*b)),
        _ => None,
    };
    let f = match value {
        Val::Float(f) => *f,
        _ => int? as f64,
    };
    if let Some(i) = int
        && matches!(spec.kind, None | Some('d' | 'n' | 'x' | 'X' | 'b' | 'o'))
    {
        let size = i.unsigned_abs();
        let body = match spec.kind {
            Some('x') => format!("{size:x}"),
            Some('X') => format!("{size:X}"),
            Some('b') => format!("{size:b}"),
            Some('o') => format!("{size:o}"),
            _ => size.to_string(),
        };
        return Some((i < 0, body));
    }
    let size = f.abs();
    let negative = f < 0.0 || (f == 0.0 && f.is_sign_negative());
    if !size.is_finite() {
        return Some((negative, float(size)));
    }
    let places = spec.precision.unwrap_or(6);
    let body = match spec.kind {
        Some('f' | 'F') => format!("{size:.places$}"),
        Some('%') => format!("{:.places$}%", size * 100.0),
        Some('e' | 'E') => exponent(&format!("{size:.places$e}")),
        Some('g' | 'G') => general(size, places),
        None => match spec.precision {
            Some(p) => {
                let text = general(size, p);
                if text.contains(['.', 'e']) || p == 0 {
                    text
                } else {
                    text + ".0"
                }
            }
            None => float(size),
        },
        _ => return None,
    };
    Some((negative, body))
}
