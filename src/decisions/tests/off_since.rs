// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A changed item's tool is off since the item was first seen off, not since
//! the item itself first appeared while its tool still answered.

use super::super::Serving;
use super::{at, change, ready};

#[test]
fn off_since_is_when_the_tool_was_first_seen_off() {
    let mut set = ready();
    let served = super::super::CapabilityChange {
        serving: Serving::Served,
        ..change("/c/a.yaml", "h1", Some("stripe.charges"))
    };
    set.set_capability_changes("caps", vec![served], at(1));
    let item = &set.list()[0];
    assert!(item["off_since"].is_null(), "still served: {item}");
    let first_shown = item["observed_at"].clone();

    let off = change("/c/a.yaml", "h1", Some("stripe.charges"));
    set.set_capability_changes("caps", vec![off], at(5));
    let item = &set.list()[0];
    assert_eq!(item["observed_at"], first_shown, "the same item: {item}");
    assert_eq!(
        item["off_since"],
        at(5).to_rfc3339(),
        "off from now: {item}"
    );

    let still_off = change("/c/a.yaml", "h1", Some("stripe.charges"));
    set.set_capability_changes("caps", vec![still_off], at(8));
    let item = &set.list()[0];
    assert_eq!(
        item["off_since"],
        at(5).to_rfc3339(),
        "stable while off: {item}"
    );

    let back = super::super::CapabilityChange {
        serving: Serving::Served,
        ..change("/c/a.yaml", "h1", Some("stripe.charges"))
    };
    set.set_capability_changes("caps", vec![back], at(10));
    let item = &set.list()[0];
    assert!(item["off_since"].is_null(), "served again: {item}");

    let off_again = change("/c/a.yaml", "h1", Some("stripe.charges"));
    set.set_capability_changes("caps", vec![off_again], at(12));
    let item = &set.list()[0];
    assert_eq!(
        item["off_since"],
        at(12).to_rfc3339(),
        "a second outage starts its own time: {item}"
    );
}
