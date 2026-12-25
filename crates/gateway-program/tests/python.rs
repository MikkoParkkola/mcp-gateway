// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Programs print and fail here as they do in Python. `expected.json` is
//! what `python3` said; see `python/expected.py`.

mod common;

use std::fmt::Write as _;

use common::Nothing;
use gateway_program::{Limits, run};
use serde_json::{Value, json};

#[test]
fn programs_behave_as_in_python() {
    let cases: Value = serde_json::from_str(include_str!("python/expected.json")).unwrap();
    let mut wrong = Vec::new();
    for case in cases.as_array().unwrap() {
        let program = case["program"].as_str().unwrap();
        let out = run(program, &json!({}), &Limits::default(), &mut Nothing);
        let error = out.result.as_ref().err().map(ToString::to_string);
        let same_end = match (&error, case["error"].as_str()) {
            (None, None) => true,
            (Some(got), Some(kind)) => got.contains(kind),
            _ => false,
        };
        let printed = case["printed"].as_str().unwrap();
        if !same_end || out.printed != printed {
            let mut differ = String::new();
            for (python, here) in printed.lines().zip(out.printed.lines()) {
                if python != here {
                    let _ = write!(differ, "  python: {python}\n  here:   {here}\n");
                }
            }
            wrong.push(format!(
                "{}\n{differ}  error here {error:?}, in Python {}",
                program.lines().next().unwrap_or(""),
                case["error"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
