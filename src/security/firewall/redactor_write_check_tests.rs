// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The check every redaction in the test build passes through: a digest of the
//! value before and after, so each fixture that reaches the redactor also
//! holds "a credential finding means a write, and a write means a finding".

use std::hash::{DefaultHasher, Hasher};

use serde_json::Value;

struct Sink(DefaultHasher);

impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A digest of `value` as serialized. Streamed, so the allocation rows that
/// run through the redactor do not see it.
pub(super) fn digest(value: &Value) -> u64 {
    let mut sink = Sink(DefaultHasher::new());
    serde_json::to_writer(&mut sink, value).expect("a JSON value serializes");
    sink.0.finish()
}
