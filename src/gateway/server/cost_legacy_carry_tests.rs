// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A 4.0 start picks up the spend 3.x saved today in its own directory.
//!
//! 3.x kept `costs.json` under `~/.mcp-gateway` whatever the override said, so
//! an upgrade that sets `MCP_GATEWAY_CONFIG_DIR` elsewhere would start today's
//! budgets at zero. Each row writes snapshots into two tempdirs, one standing
//! for this gateway's directory and one for the 3.x directory, boots once, and
//! reads the spend and the log.

use std::path::Path;

use super::persistence::boot_cost_governance_from;
use super::support::build_persisted_costs;
use crate::cost_accounting::config::CostGovernanceConfig;
use crate::cost_accounting::persistence::{self as cost_persistence, PersistedCosts, ToolTotal};
use crate::test_day::same_utc_day;
use crate::test_log_capture::{capture_at, capture_warnings};

fn governed() -> CostGovernanceConfig {
    let mut cfg = CostGovernanceConfig {
        enabled: Some(true),
        ..CostGovernanceConfig::default()
    };
    cfg.budgets.daily = Some(10.0);
    cfg
}

fn now() -> u64 {
    crate::clock::unix_secs().expect("a readable clock")
}

/// The first second of the current UTC day.
fn utc_midnight() -> u64 {
    now() / 86_400 * 86_400
}

/// A `costs.json` in `dir` holding `usd` on one tool and one key.
fn write(dir: &Path, usd: f64, saved_at: u64, day_basis: Option<&str>) {
    let mut persisted = PersistedCosts {
        saved_at,
        day_basis: day_basis.map(str::to_owned),
        ..PersistedCosts::default()
    };
    persisted.tool_totals.insert(
        "search".to_owned(),
        ToolTotal {
            call_count: 1,
            total_cost_usd: usd,
            avg_cost_usd: usd,
        },
    );
    persisted.key_totals.insert("dev".to_owned(), usd);
    cost_persistence::save(&dir.join("costs.json"), &persisted).expect("save");
}

/// Today's global spend after one boot from `own` with `legacy` beside it.
fn boot(own: &Path, legacy: &Path) -> f64 {
    let (_, enforcer) = boot_cost_governance_from(&governed(), own, Some(legacy));
    enforcer.expect("enforcer").snapshot().global_daily_usd
}

fn costs(dir: &Path) -> String {
    dir.join("costs.json").display().to_string()
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[test]
fn cost_legacy_carry_restores_legacy_when_own_is_absent() {
    let (spend, info) = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(legacy.path(), 0.7, now(), None);
        let (spend, info) = capture_at(tracing::Level::INFO, || boot(own.path(), legacy.path()));
        (spend, (info, costs(legacy.path())))
    });
    assert!(
        close(spend, 0.7),
        "today's 3.x spend was not restored: {spend}"
    );
    assert!(
        info.0.lines().any(|line| line.contains(&info.1)),
        "the log does not name the restored file {}:\n{}",
        info.1,
        info.0
    );
}

#[test]
fn cost_legacy_carry_prefers_open_legacy_over_closed_own() {
    let spend = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(own.path(), 0.4, now() - 2 * 86_400, None);
        write(legacy.path(), 0.7, now(), None);
        boot(own.path(), legacy.path())
    });
    assert!(
        close(spend, 0.7),
        "an open 3.x day lost to a closed own day: {spend}"
    );
}

/// 3.x saved after this gateway last did, so spend diverged: keep the own
/// file, never add the two, and say so once, naming both.
#[test]
fn cost_legacy_carry_both_open_keeps_own_and_warns_once() {
    let (spend, warnings, paths) = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(own.path(), 0.4, utc_midnight(), None);
        write(legacy.path(), 0.7, utc_midnight() + 1, None);
        let (spend, warnings) = capture_warnings(|| boot(own.path(), legacy.path()));
        (spend, warnings, (costs(own.path()), costs(legacy.path())))
    });
    assert!(
        close(spend, 0.4),
        "the own snapshot was not kept alone: {spend}"
    );
    let naming_both: Vec<&str> = warnings
        .lines()
        .filter(|line| line.contains(&paths.0) && line.contains(&paths.1))
        .collect();
    assert_eq!(
        naming_both.len(),
        1,
        "want one warning naming both files:\n{warnings}"
    );
    assert!(
        !warnings.contains("0.4") && !warnings.contains("0.7"),
        "a log line carries a spend figure:\n{warnings}"
    );
}

/// The own file was saved after the 3.x one, as on any restart after a carry:
/// it already holds that spend, so there is nothing to warn about.
#[test]
fn cost_legacy_carry_own_newer_stays_silent() {
    let (spend, warnings) = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(own.path(), 0.9, utc_midnight() + 1, None);
        write(legacy.path(), 0.7, utc_midnight(), None);
        capture_warnings(|| boot(own.path(), legacy.path()))
    });
    assert!(close(spend, 0.9), "the own snapshot was not kept: {spend}");
    assert!(warnings.is_empty(), "no warning expected:\n{warnings}");
}

#[test]
fn cost_legacy_carry_ignores_a_closed_legacy_day() {
    let spend = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(legacy.path(), 0.7, now() - 2 * 86_400, None);
        boot(own.path(), legacy.path())
    });
    assert!(
        spend.abs() < 1e-12,
        "yesterday's 3.x spend counted today: {spend}"
    );
}

/// With the override unset the two directories are one, so the file is never
/// read a second time as a 3.x file. A damaged file shows it: read as 3.x,
/// it would be reported as 3.x cost data.
#[test]
fn cost_legacy_carry_same_directory_is_one_source() {
    let own = tempfile::tempdir().expect("tempdir");
    std::fs::write(own.path().join("costs.json"), "not json").expect("write");
    let (spend, warnings) = capture_warnings(|| boot(own.path(), own.path()));
    assert!(
        spend.abs() < 1e-12,
        "a damaged file restored spend: {spend}"
    );
    assert!(
        !warnings.contains("3.x"),
        "the own file was read as 3.x:\n{warnings}"
    );
}

/// A symlink to the old directory reaches the same file under another path.
#[cfg(unix)]
#[test]
fn cost_legacy_carry_symlinked_directory_is_one_source() {
    let own = tempfile::tempdir().expect("tempdir");
    let links = tempfile::tempdir().expect("tempdir");
    let legacy = links.path().join("legacy");
    std::os::unix::fs::symlink(own.path(), &legacy).expect("symlink");
    std::fs::write(own.path().join("costs.json"), "not json").expect("write");
    let (_, warnings) = capture_warnings(|| boot(own.path(), &legacy));
    assert!(
        !warnings.contains("3.x"),
        "the own file was read as 3.x:\n{warnings}"
    );
}

/// Another 4.0 gateway's file in the default directory is not a 3.x file:
/// every 4.0 save lists its budgeted names, which 3.x never wrote. The file
/// is written by the production save path, so a writer that dropped the
/// marker fails here; booted as its own directory it restores the spend, so
/// the zero is the filter's doing, not an empty fixture's.
#[test]
fn cost_legacy_carry_ignores_a_4x_file_in_the_default_directory() {
    let (taken, own_spend) = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let other = tempfile::tempdir().expect("tempdir");
        let (_, writer) = boot_cost_governance_from(&governed(), other.path(), None);
        let writer = writer.expect("enforcer");
        writer.record_spend("search", Some("dev"), 0.7);
        let snap = writer.snapshot_for_save().expect("a readable clock");
        cost_persistence::save(
            &other.path().join("costs.json"),
            &build_persisted_costs(&snap),
        )
        .expect("save");
        (
            boot(own.path(), other.path()),
            boot(other.path(), own.path()),
        )
    });
    assert!(
        taken.abs() < 1e-12,
        "another 4.0 gateway's spend was taken: {taken}"
    );
    assert!(
        close(own_spend, 0.7),
        "the 4.0 file did not restore as its own: {own_spend}"
    );
}

/// A damaged 3.x file is reported by path and the own file still counts.
#[test]
fn cost_legacy_carry_damaged_legacy_keeps_own() {
    let (spend, warnings, path) = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(own.path(), 0.4, now(), None);
        std::fs::write(legacy.path().join("costs.json"), "not json").expect("write");
        let (spend, warnings) = capture_warnings(|| boot(own.path(), legacy.path()));
        (spend, warnings, costs(legacy.path()))
    });
    assert!(close(spend, 0.4), "the own snapshot was not kept: {spend}");
    assert!(
        warnings.contains(&path),
        "the damaged file is not named:\n{warnings}"
    );
}

/// A damaged own file does not hide today's 3.x spend.
#[test]
fn cost_legacy_carry_damaged_own_restores_legacy() {
    let (spend, warnings, path) = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        std::fs::write(own.path().join("costs.json"), "not json").expect("write");
        write(legacy.path(), 0.7, now(), None);
        let (spend, warnings) = capture_warnings(|| boot(own.path(), legacy.path()));
        (spend, warnings, costs(own.path()))
    });
    assert!(
        close(spend, 0.7),
        "today's 3.x spend was not restored: {spend}"
    );
    assert!(
        warnings.contains(&path),
        "the damaged own file is not named:\n{warnings}"
    );
}

/// Looking at the 3.x file must not change how the kept snapshot counts its
/// day: an own file on local days still saves as local days.
#[test]
fn cost_legacy_carry_probe_leaves_the_day_basis_alone() {
    let basis = same_utc_day(|| {
        let own = tempfile::tempdir().expect("tempdir");
        let legacy = tempfile::tempdir().expect("tempdir");
        write(own.path(), 0.9, now(), Some("local"));
        write(legacy.path(), 0.7, utc_midnight(), None);
        let (_, enforcer) = boot_cost_governance_from(&governed(), own.path(), Some(legacy.path()));
        let snap = enforcer
            .expect("enforcer")
            .snapshot_for_save()
            .expect("a readable clock");
        snap.day_basis
    });
    assert_eq!(basis.as_deref(), Some("local"));
}

/// The 3.x directory is `.mcp-gateway` under home whatever the override
/// says, and with the override unset it is the 4.0 directory too.
#[test]
fn cost_legacy_carry_unset_override_resolves_both_alike() {
    let home = crate::home_dir::home_dir().unwrap_or_else(|| ".".into());
    let expected = std::path::absolute(home.join(".mcp-gateway")).expect("absolute");
    assert_eq!(crate::config_persistence::legacy_data_dir(), expected);
    if std::env::var_os("MCP_GATEWAY_CONFIG_DIR").is_none() {
        assert_eq!(expected, crate::config_persistence::gateway_data_dir());
    }
}
