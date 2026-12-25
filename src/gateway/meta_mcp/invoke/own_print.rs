// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a text block is the gateway's own printing of a value, and which.
//!
//! `wrap_tool_success` pretty-prints a backend's value into one text block.
//! The final receipt pass asks twice whether a delivered block is still that
//! printing: once to see if a late pass rewrote it, once to read it decoded.
//! A [`PrintRead`] carries the first answer to the second, so the block is
//! parsed and printed once.

use std::io::{self, Write};

use serde_json::Value;

/// A text block and what it reads as.
pub(super) struct PrintRead<'a> {
    text: &'a str,
    /// The value `text` is the gateway's printing of, if it is one.
    value: Option<Value>,
}

impl<'a> PrintRead<'a> {
    pub(super) fn of(text: &'a str) -> Self {
        Self {
            text,
            value: own_print(text),
        }
    }

    /// Whether the block is not the gateway's own printing.
    pub(super) fn is_rewritten(&self) -> bool {
        self.value.is_none()
    }

    /// What `text` is the printing of: the answer already read when it is the
    /// block read here, else read now.
    pub(super) fn value_of(read: Option<Self>, text: &str) -> Option<Value> {
        match read {
            Some(read) if read.text == text => read.value,
            _ => own_print(text),
        }
    }
}

/// The value `text` is exactly the pretty printing of, if there is one.
pub(super) fn own_print(text: &str) -> Option<Value> {
    let value = serde_json::from_str::<Value>(text).ok()?;
    let mut expected = Expected(text.as_bytes());
    serde_json::to_writer_pretty(&mut expected, &value).ok()?;
    expected.0.is_empty().then_some(value)
}

/// Accepts exactly the bytes it holds, in order, and refuses the first other
/// one: a printing is compared as it is made, never kept.
struct Expected<'a>(&'a [u8]);

impl Write for Expected<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = (self.0.strip_prefix(bytes)).ok_or(io::ErrorKind::InvalidData)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "own_print_tests.rs"]
mod tests;
