// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Protocol extensions, declared and negotiated (MCP 2026-07-28).
//!
//! The revision added an `extensions` field to client and server capabilities,
//! which gives a gateway's own additions a sanctioned home instead of a bespoke
//! field nobody else can read.
//!
//! The negotiation rule is the specification's: if one party supports an
//! extension and the other does not, the supporting party **MUST** either
//! revert to core behaviour or reject the request. This gateway reverts —
//! rejecting would refuse a conforming client for declining something optional.

use serde_json::Value;

/// An extension this gateway knows about.
///
/// Declaration order is the canonical order an [`ExtensionSet`] keeps, so two
/// sets with the same members compare equal however they were built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Extension {
    /// `io.modelcontextprotocol/tasks` — long-running calls, polled rather than
    /// held open.
    Tasks,
    /// `io.modelcontextprotocol/events` — SEP-3415 events, offered only while
    /// the events service runs with something to offer.
    Events,
}

impl Extension {
    /// The reverse-DNS identifier this extension is declared under.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Tasks => "io.modelcontextprotocol/tasks",
            Self::Events => "io.modelcontextprotocol/events",
        }
    }

    /// The extension with this identifier, if it is one we know.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "io.modelcontextprotocol/tasks" => Some(Self::Tasks),
            "io.modelcontextprotocol/events" => Some(Self::Events),
            _ => None,
        }
    }
}

/// Whether this gateway offers the Events extension on a surface.
///
/// Tasks is always declared; Events depends on runtime state (the events
/// service, its catalogue and the 2026 revision), so the caller that knows
/// that state says which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventsOffer {
    /// The events service can serve `events/*` to a peer reading this surface.
    Offered,
    /// It cannot: events are off, nothing is offered, or the peer's revision
    /// has no Events.
    NotOffered,
}

/// A set of extensions one party supports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtensionSet {
    supported: Vec<Extension>,
}

impl ExtensionSet {
    /// What this gateway declares: the single source of that answer.
    ///
    /// Reached from `server/discover` and from a 2026-era `initialize`
    /// through [`Self::to_extensions`], so the advertised identifiers and the
    /// negotiated ones cannot drift. A 2025-era `initialize` carries no
    /// extensions at all (`meta_mcp_helpers::initialize_extensions`): the
    /// peers on that path cannot reach the methods behind them.
    ///
    /// The task model in `super::tasks` is knowingly short of the extension
    /// specification for 4.0.0 — `input_required` is out of scope by design,
    /// and the timestamp fields with it. Advertising while the model is short
    /// is the intended 4.0.0 state, not an oversight: discovery states which
    /// extension the gateway speaks, and MIK-7311 completes the model behind
    /// it.
    #[must_use]
    pub(crate) fn gateway_declares(events: EventsOffer) -> Self {
        let mut supported = vec![Extension::Tasks];
        if events == EventsOffer::Offered {
            supported.push(Extension::Events);
        }
        Self { supported }
    }

    /// Read a peer's declared extensions from its capabilities.
    ///
    /// An identifier we do not know is skipped rather than kept: carrying it
    /// would let a peer's declaration decide what this gateway claims to do.
    #[must_use]
    pub fn from_capabilities(capabilities: &Value) -> Self {
        // The key names the extension; the value carries its settings and the
        // specification requires an object. Accepting a key whose value is a
        // null, a number or a string let a malformed declaration switch on
        // behaviour the peer never validly negotiated — presence is not
        // agreement.
        let mut supported: Vec<Extension> = capabilities
            .get("extensions")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .filter(|(_, settings)| settings.is_object())
                    .filter_map(|(id, _)| Extension::from_id(id))
                    .collect()
            })
            .unwrap_or_default();
        // The JSON map yields keys by identifier, not in `Extension` order.
        supported.sort_unstable();
        Self { supported }
    }

    /// The `extensions` field a party carrying this set advertises.
    ///
    /// Each identifier maps to an empty settings object, which is the
    /// specification's "supported, no settings" — and the shape
    /// [`Self::from_capabilities`] requires on the way back in, so a value this
    /// produces survives a round trip through a peer.
    ///
    /// Keys come out sorted by identifier, as `serde_json` orders every object
    /// it writes (no `preserve_order`); JSON gives object key order no meaning,
    /// so the canonical [`Extension`] order stays internal to the set.
    #[must_use]
    pub fn to_extensions(&self) -> serde_json::Map<String, Value> {
        self.supported
            .iter()
            .map(|extension| (extension.id().to_string(), serde_json::json!({})))
            .collect()
    }

    /// Whether this set contains an extension.
    #[must_use]
    pub fn contains(&self, extension: Extension) -> bool {
        self.supported.contains(&extension)
    }

    /// The extensions in this set.
    ///
    /// Yields [`Extension`], never the peer's own identifier strings: an
    /// unknown identifier was already dropped on the way in, and re-admitting
    /// one here would undo that.
    pub fn iter(&self) -> impl Iterator<Item = Extension> + '_ {
        self.supported.iter().copied()
    }

    /// Whether it contains nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.supported.is_empty()
    }

    /// What both parties support.
    ///
    /// An intersection, never a union: a peer declaring something this gateway
    /// cannot do must not make the gateway behave as though it can.
    #[must_use]
    pub fn negotiate(&self, peer: &Self) -> Self {
        Self {
            supported: self
                .supported
                .iter()
                .copied()
                .filter(|extension| peer.contains(*extension))
                .collect(),
        }
    }
}

#[cfg(tp4)]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // These came from `tests/mik_7272_exploit_acs.rs`, where they sat under a
    // `MIK-7272.EXT.1` banner they could not honour: EXT.1 is about the
    // `extensions` field on serialised `ServerCapabilities`, which this module
    // never touches. They are unit tests of negotiation and always were. The
    // banner was the defect, not the assertions.
    //
    // EXT.1's own evidence is cases E1-E5 of
    // the cluster b capability and trace metadata test plan,
    // which are red on HEAD by design. Nothing here is expected to fail today.
    //
    // Both sides are built through `from_capabilities` on purpose. Using
    // `gateway_declares` for the gateway side would pin these to a static list
    // that MIK-7311 changes, and would test policy where the subject is
    // mechanism.

    #[test]
    fn an_extension_the_peer_does_not_support_is_not_negotiated() {
        // The specification: if one party supports an extension and the other
        // does not, the supporting party MUST either revert to core behaviour
        // or reject the request. Reverting is the choice here — rejecting would
        // refuse a conforming client for declining something optional.
        let client = ExtensionSet::from_capabilities(&json!({ "extensions": {} }));
        assert!(!client.contains(Extension::Tasks));

        let gateway = ExtensionSet::from_capabilities(&json!({
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        }));
        assert!(
            gateway.negotiate(&client).is_empty(),
            "an extension the client does not support is not used on that request"
        );
    }

    #[test]
    fn a_shared_extension_is_negotiated() {
        let both = ExtensionSet::from_capabilities(&json!({
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        }));
        assert!(both.negotiate(&both).contains(Extension::Tasks));
    }

    #[test]
    fn an_extension_only_the_peer_has_is_not_acquired() {
        // Negotiation is an intersection, not a union. A peer declaring
        // something this gateway cannot do must not make the gateway claim it,
        // and an identifier we do not know is dropped on the way in.
        let client = ExtensionSet::from_capabilities(
            &json!({ "extensions": { "com.example/not-ours": {} } }),
        );
        assert!(client.is_empty());

        let gateway = ExtensionSet::from_capabilities(&json!({
            "extensions": { "io.modelcontextprotocol/tasks": {} }
        }));
        assert!(gateway.negotiate(&client).is_empty());
    }

    #[test]
    fn what_this_gateway_advertises_parses_back_to_what_it_declared() {
        // `to_extensions` documents itself as producing the shape
        // `from_capabilities` requires on the way back in. That was a CLAIM in
        // a doc comment: the discover test pins the served shape and the
        // negotiation tests pin the parser, but nothing joined them, so the
        // advertised settings value and the value the parser accepts could
        // drift apart without a single case going red.
        //
        // The join is the assertion. It fails if either side moves alone --
        // give the settings a non-object value and the parser drops the key;
        // tighten the parser past an empty object and the gateway stops being
        // able to read its own advertisement.
        let declared = ExtensionSet::gateway_declares(EventsOffer::Offered);
        let map = declared.to_extensions();
        assert!(
            !map.is_empty(),
            "an empty declaration would satisfy the round trip vacuously"
        );
        let advertised = json!({ "extensions": map });

        assert_eq!(
            ExtensionSet::from_capabilities(&advertised),
            declared,
            "a peer that echoes this gateway's own advertisement back at it \
             must negotiate the set the gateway declared: {advertised}"
        );
    }

    #[test]
    fn events_is_known_by_its_identifier() {
        assert_eq!(Extension::Events.id(), "io.modelcontextprotocol/events");
        assert_eq!(
            Extension::from_id("io.modelcontextprotocol/events"),
            Some(Extension::Events)
        );
    }

    #[test]
    fn an_events_declaration_needs_a_settings_object() {
        let declared = ExtensionSet::from_capabilities(&json!({
            "extensions": { "io.modelcontextprotocol/events": {} }
        }));
        assert!(declared.contains(Extension::Events));
        for malformed in [json!(true), json!(null), json!("yes"), json!([]), json!(1)] {
            let declared = ExtensionSet::from_capabilities(&json!({
                "extensions": { "io.modelcontextprotocol/events": malformed }
            }));
            assert!(
                !declared.contains(Extension::Events),
                "a non-object settings value declared Events: {malformed}"
            );
        }
    }

    #[test]
    fn the_events_offer_decides_whether_events_is_declared() {
        // The settings value is `{}`: the specification reads an empty object
        // as support with `listChanged` false, which is what this gateway does.
        let offered = ExtensionSet::gateway_declares(EventsOffer::Offered).to_extensions();
        assert_eq!(offered.get(Extension::Events.id()), Some(&json!({})));
        assert_eq!(offered.get(Extension::Tasks.id()), Some(&json!({})));

        let not_offered = ExtensionSet::gateway_declares(EventsOffer::NotOffered).to_extensions();
        assert!(!not_offered.contains_key(Extension::Events.id()));
        assert_eq!(not_offered.get(Extension::Tasks.id()), Some(&json!({})));
    }
}
