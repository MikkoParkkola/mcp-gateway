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

/// The file is edited while its tool is off (a new item, by content), then
/// one pass cannot read it at all. Neither ends the outage: off_since stays
/// when the tool first went off.
#[test]
fn off_since_holds_over_an_edit_and_a_pass_that_could_not_judge() {
    let mut set = ready();
    let off = change("/c/a.yaml", "h1", Some("stripe.charges"));
    set.set_capability_changes("caps", vec![off], at(5));
    assert_eq!(set.list()[0]["off_since"], at(5).to_rfc3339());

    let edited = change("/c/a.yaml", "h2", Some("stripe.charges"));
    set.set_capability_changes("caps", vec![edited], at(8));
    let item = &set.list()[0];
    assert_eq!(item["off_since"], at(5).to_rfc3339(), "edit: {item}");

    let unread = super::super::CapabilityUnreadable {
        file: "/c/a.yaml".to_owned(),
        loaded_as: Some("stripe.charges".to_owned()),
        reason: super::super::UnreadableReason::NoPermission,
    };
    set.set_capability_unreadable("caps", vec![unread]);
    set.set_capability_changes("caps", Vec::new(), at(10));
    let _ = set.list();
    set.set_capability_unreadable("caps", Vec::new());

    let again = change("/c/a.yaml", "h2", Some("stripe.charges"));
    set.set_capability_changes("caps", vec![again], at(12));
    let item = &set.list()[0];
    assert_eq!(item["off_since"], at(5).to_rfc3339(), "pass: {item}");
}
