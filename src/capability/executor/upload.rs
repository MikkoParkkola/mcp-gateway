// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request body sent as an upload (`multipart/form-data`).

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;

use super::form::{given, refused, written};
use crate::Result;
use crate::capability::definition::FieldStyle;

/// The media type a tool file names in `body_content_type`.
pub(super) const UPLOAD: &str = "multipart/form-data";

/// `body` as an upload: the content type, which names the boundary, and the
/// bytes. A field in the `file` style is base64 text and goes out decoded.
/// `template` is what `body` was filled from (see [`given`]).
pub(super) fn encode(
    body: &Value,
    template: &Value,
    styles: &HashMap<String, FieldStyle>,
) -> Result<(String, Vec<u8>)> {
    // Each part as its header lines and its content.
    let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
    for (field, name, value) in given(body, template, styles)? {
        let style = styles.get(name).copied().unwrap_or_default();
        if style == FieldStyle::File {
            let file = value
                .as_str()
                .and_then(|text| STANDARD.decode(text).ok())
                .ok_or_else(|| refused(field, "a file is given as base64 text"))?;
            let name = escaped(name);
            let head = format!(
                "Content-Disposition: form-data; name=\"{name}\"; filename=\"{name}\"\r\n\
                 Content-Type: application/octet-stream"
            );
            parts.push((head, file));
        } else {
            for (name, text) in written(field, name, value, style)? {
                let name = escaped(&name);
                let mut head = format!("Content-Disposition: form-data; name=\"{name}\"");
                if style == FieldStyle::Json {
                    // Without it a part is plain text.
                    head.push_str("\r\nContent-Type: application/json");
                }
                parts.push((head, text.into_bytes()));
            }
        }
    }

    let contents: Vec<&[u8]> = parts
        .iter()
        .flat_map(|(head, content)| [head.as_bytes(), content.as_slice()])
        .collect();
    let boundary = free_boundary(&contents, || crate::ids::new_v4().simple().to_string());

    let mut bytes = Vec::new();
    for (head, content) in &parts {
        bytes.extend_from_slice(format!("--{boundary}\r\n{head}\r\n\r\n").as_bytes());
        bytes.extend_from_slice(content);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("{UPLOAD}; boundary={boundary}"), bytes))
}

/// The first `candidate` that is nowhere in `contents`: one that is there would
/// end its part early and let the rest of the content pass for a part.
fn free_boundary(contents: &[&[u8]], mut candidate: impl FnMut() -> String) -> String {
    loop {
        let boundary = candidate();
        let taken = contents.iter().any(|content| {
            content
                .windows(boundary.len())
                .any(|window| window == boundary.as_bytes())
        });
        if !taken {
            return boundary;
        }
    }
}

/// A name inside a quoted header value. These three escapes, and no others, are
/// the HTML standard's; without them a name could end its line and add another.
fn escaped(name: &str) -> String {
    name.replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('"', "%22")
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "upload_tests.rs"]
mod tests;
