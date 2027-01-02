// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The boundary of an upload.

use super::free_boundary;

/// The candidates come from outside here, so that one can be in the content.
#[test]
fn a_boundary_that_occurs_in_the_content_is_not_used() {
    let mut candidates = ["taken", "in-name", "free"].into_iter().map(String::from);
    let contents: [&[u8]; 2] = [b"..taken..", b"name in-name"];
    let chosen = free_boundary(&contents, || candidates.next().unwrap());
    assert_eq!(chosen, "free");
}
