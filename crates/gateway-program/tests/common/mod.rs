// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Hosts the tests share.

#![allow(dead_code)] // each test file uses some of them

use std::time::Duration;

use gateway_program::{Host, Stop, ToolCall};
use serde_json::Value;

/// A host with no tools.
pub struct Nothing;

impl Host for Nothing {
    fn call(
        &mut self,
        calls: Vec<ToolCall>,
        _: Duration,
    ) -> Result<Vec<Result<Value, String>>, Stop> {
        Ok(calls
            .iter()
            .map(|_| Err("no such tool".to_owned()))
            .collect())
    }
}

/// Answers every call with the call itself and keeps a list of them.
#[derive(Default)]
pub struct Recorder {
    pub calls: Vec<ToolCall>,
    pub batches: usize,
}

impl Host for Recorder {
    fn call(
        &mut self,
        calls: Vec<ToolCall>,
        _: Duration,
    ) -> Result<Vec<Result<Value, String>>, Stop> {
        self.batches += 1;
        self.calls.extend(calls.iter().cloned());
        Ok(calls
            .into_iter()
            .map(|c| match c.tool.as_str() {
                "bad:tool" => Err("it broke".to_owned()),
                _ => Ok(serde_json::json!({"tool": c.tool, "got": c.arguments})),
            })
            .collect())
    }
}
