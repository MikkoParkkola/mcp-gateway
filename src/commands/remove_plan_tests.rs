// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row D19 (the plan-then-apply design, its section-5.2 row): the refusal of a removal nobody consented to, exercised with no timing.
//! The config already holds the backend a concurrent writer would have added; a plan of `remove`'s own edit, made
//! without consent, refuses it, and the config's bytes do not change.
//!
//! On the red-stage stubs this row PASSES (the stub plan runs the same refusing edit through today's writer): it is a
//! guard, proven by its mutant (the edit ignores consent).

use std::path::Path;

use super::{Consent, remove_edit};
use crate::cli_support::SecretPlan;
use crate::config_persistence::{CommentLoss, plan_config};

/// The folder's file names, leaving out the lock file a first plan legitimately creates beside the config.
fn listed_without_the_lock(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .expect("read the folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name != ".gateway.yaml.lock")
        .collect();
    found.sort();
    found
}

/// D19: unconsented, the plan refuses a backend that is present, the config's bytes stay as they were, and the folder
/// gains nothing but the lock file.
#[test]
fn d19_a_removal_nobody_consented_to_is_refused_by_the_plan() {
    let home = tempfile::tempdir().expect("a folder");
    let config = home.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &config,
        "backends:\n  a:\n    command: echo a\n",
    )
    .expect("the config");
    let before = std::fs::read(&config).expect("its bytes");
    let folder = listed_without_the_lock(home.path());

    let refused = plan_config(&config, CommentLoss::Refuse, |gateway| {
        remove_edit(gateway, "a", &config, Consent::Ask).map(|()| SecretPlan::none())
    });
    let message = refused.expect_err("a removal nobody consented to is refused");
    assert!(
        message.contains("'a' appeared in") && message.ends_with("so it was not removed unasked"),
        "#5509's refusal: {message}"
    );
    assert_eq!(
        std::fs::read(&config).expect("its bytes"),
        before,
        "the config is unchanged"
    );
    assert_eq!(
        listed_without_the_lock(home.path()),
        folder,
        "the folder gains nothing but the lock file"
    );

    // With consent the same edit proceeds (grok red review r2 IMP): an edit that refused every removal, or that
    // swapped the consent check, fails here.
    let plan = plan_config(&config, CommentLoss::Refuse, |gateway| {
        remove_edit(gateway, "a", &config, Consent::Given).map(|()| SecretPlan::none())
    })
    .expect("a consented removal plans");
    plan.apply().expect("and applies");
    let after = std::fs::read_to_string(&config).expect("the config");
    // The splice empties the mapping to `backends: {}` (config_persistence_splice.rs, remove_entry): the fixture's one
    // backend gone and nothing else rewritten (grok red review r5 IMP). UNVERIFIED until the first run: the trailing
    // newline the splice keeps.
    assert_eq!(after, "backends: {}\n", "the consented removal is written");
}

/// Row 4 of the dry-run design: the dry run's route refuses the unconsented removal with the real route's message,
/// and the config keeps its bytes.
#[test]
fn the_dry_run_refuses_an_unconsented_removal_as_the_real_run_does() {
    let home = tempfile::tempdir().expect("a folder");
    let config = home.path().join("gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &config,
        "backends:\n  a:\n    command: echo a\n",
    )
    .expect("the config");
    let before = std::fs::read(&config).expect("its bytes");
    let mut out = Vec::new();
    let dry = crate::commands::config_write::preview(
        &config,
        CommentLoss::Refuse,
        |gateway| remove_edit(gateway, "a", &config, Consent::Ask).map(|()| SecretPlan::none()),
        &mut out,
    )
    .map(drop)
    .expect_err("refused");
    let real = crate::commands::config_write::write(&config, CommentLoss::Refuse, |gateway| {
        remove_edit(gateway, "a", &config, Consent::Ask).map(|()| SecretPlan::none())
    })
    .map(drop)
    .expect_err("refused");
    assert_eq!(dry, real);
    assert!(out.is_empty(), "a refusal prints no preview");
    assert_eq!(std::fs::read(&config).expect("its bytes"), before);
}
