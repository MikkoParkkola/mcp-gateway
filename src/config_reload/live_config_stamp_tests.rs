// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The revision a generation carries: fixed at publish, re-stamped (never
//! published) by a revision-only change, and read by a record from the
//! request's pin.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::Config;
use crate::config_reload::Generation;
use crate::config_reload::LiveConfig;
use crate::config_reload::history::Source;
use crate::config_reload::revision::{CapabilityPart, PartDigest, RawInputs};
use crate::security::decision_record::{Decided, Decision, Noted, Refused};

const YAML: &[u8] = b"server:\n  port: 1\n";
const RELOADED: &[u8] = b"server:\n  port: 2\n";

fn started() -> LiveConfig {
    LiveConfig::new(Config::default())
        .with_revision_key(
            crate::gateway::record_principal::test_record_key().config_revision_key(),
        )
        .with_applied(raw(YAML))
}

fn raw(yaml: &[u8]) -> RawInputs {
    RawInputs {
        gateway_yaml: yaml.to_vec().into(),
        ..RawInputs::default()
    }
}

fn revision(generation: &Generation) -> String {
    generation
        .stamp()
        .published
        .as_ref()
        .expect("a revision is stamped")
        .revision
        .clone()
}

/// The record a request pinned to `pin` writes, under `live`.
fn record(pin: &Generation, live: &LiveConfig) -> Decision {
    Noted::default().decision(
        Decided::Fresh,
        Refused::No,
        (Some(pin.stamp()), Some(live)),
        crate::security::audit::CredentialKind::None,
    )
}

/// A reload of the config file: a new generation and new inputs.
fn reload(live: &LiveConfig, yaml: &[u8]) {
    let generation = live
        .prepare(Config::default(), &crate::config::EnvOverlay::none())
        .expect("the config prepares");
    let _ = live.set_applied(Arc::new(generation), raw(yaml), &[], Source::File);
}

fn part_a() -> CapabilityPart<PartDigest> {
    CapabilityPart::Loaded(vec![("caps/a.yaml".to_owned(), [0xa1; 32])])
}

/// K3: a reload between a request's gate and its record leaves the record
/// naming the pinned generation's revision.
#[test]
fn k3_a_reload_mid_call_leaves_the_record_on_the_pinned_revision() {
    let live = started();
    let pin = live.generation();
    let pinned = revision(&pin);
    reload(&live, RELOADED);
    assert_ne!(
        revision(&live.generation()),
        pinned,
        "the reload moved the revision"
    );
    let written = record(&pin, &live);
    assert_eq!(written.config_revision.as_deref(), Some(pinned.as_str()));
}

/// K5: `running_revision`, coverage and `pending_restart` come from the same
/// pin as the revision. The pin is taken after a reload (published and running
/// differ) and before the first capability publish; then the live running
/// revision, coverage and pending fields all move.
#[test]
fn k5_every_revision_field_is_read_from_the_pin() {
    let live = LiveConfig::new(Config::default())
        .with_revision_key(
            crate::gateway::record_principal::test_record_key().config_revision_key(),
        )
        .with_applied(RawInputs {
            capabilities: CapabilityPart::NotLoaded,
            ..raw(YAML)
        });
    reload(&live, RELOADED);
    let pin = live.generation();
    let pinned = record(&pin, &live);
    let pinned_running = live.running_revision();
    assert!(
        pinned.running_revision.is_some(),
        "published and running differ at the pin"
    );
    live.set_capabilities(1, part_a());
    live.set_inputs(raw(RELOADED), &["MCP_GATEWAY_PORT".to_owned()]);
    let now = record(&live.generation(), &live);
    assert_ne!(
        live.running_revision(),
        pinned_running,
        "the live running revision moved"
    );
    assert_ne!(
        now.config_revision_capabilities,
        pinned.config_revision_capabilities
    );
    assert_ne!(
        now.pending_restart, pinned.pending_restart,
        "the live pending fields moved"
    );
    let written = record(&pin, &live);
    assert_eq!(
        written.config_revision.as_deref(),
        Some(revision(&pin).as_str())
    );
    assert_eq!(written.running_revision, pinned_running);
    assert_eq!(
        written.config_revision_capabilities,
        Some(crate::security::decision_record::Coverage::NotLoaded)
    );
    assert_eq!(written.pending_restart, pinned.pending_restart);
}

/// K4 with a refused reload: a grants change landing while a config reload
/// is refused still gives a request pinned after it the new id.
#[test]
fn k4_grants_while_a_reload_is_refused() {
    let live = started();
    let fired = crate::config_reload::generation::refuse_hook::arm("refused for the test");
    assert!(
        live.prepare(Config::default(), &crate::config::EnvOverlay::none())
            .is_err(),
        "the reload is refused"
    );
    assert!(fired.load(Ordering::SeqCst), "the refusal fired");
    let before = revision(&live.generation());
    live.set_grants(Some(b"grants: []\n"));
    let pin = live.generation();
    assert_ne!(revision(&pin), before, "a new id");
    assert_eq!(
        record(&pin, &live).config_revision.as_deref(),
        Some(
            live.applied_now()
                .published
                .expect("published")
                .revision
                .as_str()
        )
    );
}

/// K1: a prepared generation carries no revision until it is published.
#[test]
fn k1_a_generation_is_stamped_at_publish() {
    let live = started();
    let prepared = live
        .prepare(Config::default(), &crate::config::EnvOverlay::none())
        .expect("the config prepares");
    assert!(
        prepared.stamp().published.is_none(),
        "no revision before the publish"
    );
    reload(&live, RELOADED);
    let published = live
        .applied_now()
        .published
        .expect("published")
        .revision
        .clone();
    assert_eq!(revision(&live.generation()), published);
}

/// One named step that changes the revision without a new config.
type RevisionOnlyChange = (&'static str, Box<dyn Fn(&LiveConfig)>);

/// The steps that change the revision without a new config.
fn revision_only_changes() -> Vec<RevisionOnlyChange> {
    vec![
        (
            "grants",
            Box::new(|live| live.set_grants(Some(b"grants: []\n"))),
        ),
        (
            "env file",
            Box::new(|live| {
                let mut inputs = raw(YAML);
                inputs.env_files = vec![("a.env".to_owned(), Some(b"K=v\n".to_vec().into()))];
                live.set_inputs(inputs, &[]);
            }),
        ),
        (
            "capabilities",
            Box::new(|live| live.set_capabilities(1, part_a())),
        ),
    ]
}

/// K4: each revision-only change puts in place a generation holding the
/// same config by reference and the new revision, so a pin taken after it
/// names the new id.
#[test]
fn k4_a_revision_only_change_restamps_the_same_config() {
    for (name, change) in revision_only_changes() {
        let live = started();
        let before = live.generation();
        change(&live);
        let after = live.generation();
        assert_ne!(revision(&after), revision(&before), "{name}: a new id");
        assert!(
            Arc::ptr_eq(after.config(), before.config()),
            "{name}: the same config"
        );
        assert_eq!(
            record(&after, &live).config_revision.as_deref(),
            Some(revision(&after).as_str()),
            "{name}: a pin taken after it names the new id"
        );
    }
}

/// A revision-only change is not a publish: no publish observer call, no
/// policy-epoch change, no credentials signal. A reload, the control, does
/// all three, so the counters are live.
#[test]
fn a_revision_only_change_is_not_a_publish() {
    let epoch = Arc::new(AtomicU64::new(0));
    let control = started().with_policy_epoch(Arc::clone(&epoch));
    reload(&control, RELOADED);
    assert_eq!(
        control.signals(),
        (1, 1),
        "a reload calls the observer and signals"
    );
    assert_eq!(epoch.load(Ordering::SeqCst), 1, "a reload moves the epoch");
    for (name, change) in revision_only_changes() {
        let epoch = Arc::new(AtomicU64::new(0));
        let live = started().with_policy_epoch(Arc::clone(&epoch));
        change(&live);
        assert_eq!(
            live.signals(),
            (0, 0),
            "{name}: no observer call, no credentials signal"
        );
        assert_eq!(
            epoch.load(Ordering::SeqCst),
            0,
            "{name}: the policy epoch stays"
        );
    }
}

/// A change that leaves the stamp as it was keeps the same generation.
#[test]
fn an_unchanged_stamp_keeps_the_generation() {
    let live = started();
    live.set_grants(Some(b"grants: []\n"));
    let once = live.generation();
    live.set_grants(Some(b"grants: []\n"));
    assert!(
        Arc::ptr_eq(&once, &live.generation()),
        "the same generation"
    );
}

/// K1: the startup generation's stamp is fixed when it is installed: a
/// publish later handed that very generation publishes a copy, and a request
/// pinned to it before keeps naming no revision.
#[test]
fn k1_a_pinned_startup_generation_keeps_its_stamp_when_republished() {
    let live = LiveConfig::new(Config::default()).with_revision_key(
        crate::gateway::record_principal::test_record_key().config_revision_key(),
    );
    let pin = live.generation();
    assert!(
        pin.stamp().published.is_none(),
        "premise: no revision at startup"
    );
    let _ = live.set_applied(Arc::clone(&pin), raw(YAML), &[], Source::File);
    assert!(
        live.applied_now().published.is_some(),
        "premise: the publish named a revision"
    );
    assert!(
        pin.stamp().published.is_none(),
        "the pinned startup generation stays unstamped"
    );
    assert!(
        !Arc::ptr_eq(&pin, &live.generation()),
        "a copy was published"
    );
}

/// A full publish of a fresh generation publishes that very generation.
#[test]
fn k1_a_full_publish_publishes_the_generation_it_was_handed() {
    let live = started();
    let fresh = Arc::new(
        live.prepare(Config::default(), &crate::config::EnvOverlay::none())
            .expect("the config prepares"),
    );
    let _ = live.set_applied(Arc::clone(&fresh), raw(RELOADED), &[], Source::File);
    assert!(
        Arc::ptr_eq(&fresh, &live.generation()),
        "the handed generation"
    );
    assert_eq!(revision(&fresh), revision(&live.generation()));
}

/// A stamp's debug form names the revision and the running revision, each
/// under its own label: after a reload the two differ.
#[test]
fn a_stamp_debugs_as_its_revisions() {
    let live = started();
    reload(&live, RELOADED);
    let running = live.running_revision().expect("a running revision");
    let published = revision(&live.generation());
    assert_ne!(
        published, running,
        "premise: the reload moved the published revision"
    );
    let shown = format!("{:?}", live.generation().stamp());
    assert!(shown.starts_with("Stamp"), "{shown}");
    assert!(
        shown.contains(&format!("revision: Some({published:?})")),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("running: Some({running:?})")),
        "{shown}"
    );
}
