// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Scrambled programs never make the interpreter panic. A release gateway
//! aborts on a panic, so one here would take every caller down.
//!
//! `GATEWAY_PROGRAM_SCRAMBLES=200000` runs more than the usual few thousand.

mod common;

use std::time::Duration;

use common::Recorder;
use gateway_program::{Limits, run};
use serde_json::{Value, json};

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(sides.max(1)).unwrap()).unwrap()
    }
}

/// Whole expressions: these replace a name or a number.
const VALUES: &[&str] = &[
    "0",
    "-1",
    "1",
    "2",
    "9223372036854775807",
    "(-9223372036854775807 - 1)",
    "1.5",
    "float('nan')",
    "float('inf')",
    "1e308",
    "''",
    "'é'",
    "'日本語'",
    "'a\\u0301'",
    "[]",
    "{}",
    "()",
    "None",
    "True",
    "[1, [2, 3]]",
    "{'a': 1}",
    "{1, 2}",
    "range(3)",
    "range(5, 0, -2)",
    "(lambda v: v)",
    "len",
    "str",
    "args",
    "x",
    "a",
    "s",
    "d",
    "m",
    "call('a:b', n=1)",
    "[*'ab']",
    "'%s'",
    "'{}'",
    "'{:>5}'",
    "'%5.1f'",
    "re.search(r'(a)|(b)', 'é b')",
    "date(1, 1, 1)",
    "timedelta(days=99999999)",
    "datetime(9999, 12, 31, 23, 59, 59)",
    "Counter('aab')",
    "re",
    "ValueError('x')",
];

/// Pieces that go anywhere, often making nonsense.
const PIECES: &[&str] = &[
    " - ",
    " + ",
    " * ",
    " ** ",
    " // ",
    " % ",
    " << ",
    " >> ",
    "[::-1]",
    "[1:]",
    "[-1]",
    "(1)",
    "()",
    ".sort()",
    ".pop()",
    ".split()",
    ".format(1)",
    ".strftime('%é%%Y%')",
    ".center(7, 'é')",
    ".replace('', 'é')",
    ".zfill(9)",
    ".find('', 9)",
    " if ",
    " else ",
    " for ",
    " in ",
    " not ",
    "lambda ",
    "return ",
    ":",
    ",",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "=",
    "\n",
    "'",
    "\"",
    "\\",
    "f'{",
    "}'",
    "#",
];

#[test]
fn scrambled_programs_do_not_panic() {
    let cases: Value = serde_json::from_str(include_str!("python/expected.json")).unwrap();
    let cases: Vec<&str> = cases
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["program"].as_str().unwrap())
        .collect();
    let rounds = std::env::var("GATEWAY_PROGRAM_SCRAMBLES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(2000);
    let limits = Limits {
        steps: 20_000,
        wall: Duration::from_secs(2),
        memory_bytes: 2 * 1024 * 1024,
        output_bytes: 200,
        ..Limits::default()
    };
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
    let start = "import json, re, math\nfrom collections import Counter, defaultdict\nfrom datetime import datetime, date, timedelta\nx = 5; s = 'héllo wörld'; d = {'a': 1}; a = [3, 1, 2]; n = 7; m = re.search('l+', s)\n";
    let mut ran = 0;
    for _ in 0..rounds {
        // One printed line at a time, or a whole case: a line that fails
        // early would hide the rest of its case.
        let case = cases[dice.roll(cases.len())];
        let lines: Vec<&str> = case.lines().filter(|l| l.starts_with("print(")).collect();
        let picked = if lines.is_empty() || dice.roll(3) == 0 {
            case
        } else {
            lines[dice.roll(lines.len())]
        };
        let mut words = split(picked);
        for _ in 0..=dice.roll(3) {
            let at = dice.roll(words.len());
            if dice.roll(5) == 0 {
                words.insert(at, PIECES[dice.roll(PIECES.len())].to_owned());
                continue;
            }
            let from = words[at..].iter().position(|w| {
                w.chars().all(char::is_alphanumeric)
                    && !matches!(w.as_str(), "print" | "in" | "for" | "if" | "else")
            });
            if let Some(found) = from {
                VALUES[dice.roll(VALUES.len())].clone_into(&mut words[at + found]);
            }
        }
        let program = format!("{start}{}\n", words.concat());
        let out = run(
            &program,
            &json!({"n": 1}),
            &limits,
            &mut Recorder::default(),
        );
        if let Err(error) = &out.result {
            assert!(
                !error.message.contains("the interpreter failed"),
                "panicked on:\n{program}"
            );
        }
        ran += usize::from(out.stats.steps > 0);
    }
    // Most must get past the parser, or this tests little else.
    assert!(ran * 2 > rounds, "only {ran} of {rounds} ran");
}

fn split(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut word = false;
    for c in line.chars() {
        let here = c.is_alphanumeric() || c == '_';
        match out.last_mut() {
            Some(last) if here && word => last.push(c),
            _ => out.push(c.to_string()),
        }
        word = here;
    }
    out
}
