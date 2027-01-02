// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway upgrade` makes a 3.x config file private on Windows, and only
//! a file whose content can be trusted: 3.x left `gateway.yaml` with the
//! permissions of its folder, which the load `serve` uses refuses.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::private_fs::test_support::{
    OwnerPlant, assert_owner_only, parse_sddl, plant_file_with, plant_owner, plant_owner_only,
    read_sddl, user_sid,
};

const SYSTEM: &str = "S-1-5-18";
/// A config no rewrite of `upgrade` has to change.
const CONFIG: &str = "# kept by the upgrade\nserver:\n  port: 39400\n";

struct Install {
    dir: tempfile::TempDir,
    config: PathBuf,
}

/// A folder with a config file as a plain write leaves it: the user's, with the
/// folder's permissions. Under the working directory, not TEMP: the runner's
/// TEMP holds a `~`, and such a path gets no repair lines.
fn from_3x(row: &str) -> Install {
    let dir = std::env::current_dir()
        .and_then(tempfile::tempdir_in)
        .unwrap_or_else(|e| panic!("WT-FIXTURE {row}: {e}"));
    let config = dir.path().join("gateway.yaml");
    std::fs::write(&config, CONFIG).unwrap_or_else(|e| panic!("WT-FIXTURE {row}: {e}"));
    // An elevated runner may create files that the Administrators group owns.
    plant_owner(row, &config, &user_sid(), OwnerPlant::AsToken);
    Install { dir, config }
}

fn upgrade(install: &Install, dry_run: bool) -> ExitCode {
    let data = install.dir.path().join("data");
    super::run_upgrade_with_config(dry_run, true, Some(&data), Some(&install.config))
}

/// The load `serve` uses; the refusal's text when it refuses.
fn load(config: &Path) -> Result<(), String> {
    crate::config::Config::load(Some(config))
        .map(drop)
        .map_err(|e| e.to_string())
}

/// `act` changes neither the bytes nor the owner or permissions of the config.
fn assert_untouched(row: &str, install: &Install, act: impl FnOnce()) {
    let before = parse_sddl(&read_sddl(row, &install.config));
    act();
    assert_eq!(
        std::fs::read_to_string(&install.config).unwrap(),
        CONFIG,
        "{row}: the bytes changed"
    );
    assert_eq!(
        parse_sddl(&read_sddl(row, &install.config)),
        before,
        "{row}: the owner or the permissions changed"
    );
}

/// 1: `serve` stays strict, and names `upgrade` before the lines to paste.
#[test]
fn a_config_with_its_folders_permissions_is_refused_and_upgrade_is_named_first() {
    let row = "UPGRADE-PRIVATE-1";
    let install = from_3x(row);
    let why = load(&install.config).expect_err("inherited permissions must be refused");
    assert!(why.contains("gateway.yaml"), "{row}: no file name: {why}");
    let lines = why
        .find("PowerShell")
        .unwrap_or_else(|| panic!("{row}: no repair lines: {why}"));
    let named = why
        .find(" upgrade")
        .unwrap_or_else(|| panic!("{row}: `upgrade` is not named: {why}"));
    assert!(named < lines, "{row}: `upgrade` comes second: {why}");
}

/// 2 and 3: `upgrade` makes it private, keeps its bytes, and then it loads.
#[test]
fn upgrade_makes_the_config_private_and_it_loads() {
    let row = "UPGRADE-PRIVATE-2";
    let install = from_3x(row);
    assert!(load(&install.config).is_err(), "{row}: premise: refused");

    assert_eq!(upgrade(&install, false), ExitCode::SUCCESS, "{row}");

    assert_owner_only(row, &install.config, false);
    assert_eq!(std::fs::read_to_string(&install.config).unwrap(), CONFIG);
    load(&install.config).unwrap_or_else(|why| panic!("{row}: still refused: {why}"));
}

/// 2: a file that others could only read is repaired too.
#[test]
fn upgrade_makes_a_config_that_everyone_reads_private() {
    let row = "UPGRADE-PRIVATE-2B";
    let install = from_3x(row);
    plant_file_with(row, &install.config, "(A;;FR;;;WD)");

    assert_eq!(upgrade(&install, false), ExitCode::SUCCESS, "{row}");

    assert_owner_only(row, &install.config, false);
    assert_eq!(std::fs::read_to_string(&install.config).unwrap(), CONFIG);
}

/// 4: a preview succeeds and changes nothing.
#[test]
fn a_preview_leaves_the_config_as_it_is() {
    let row = "UPGRADE-PRIVATE-4";
    let install = from_3x(row);
    assert_untouched(row, &install, || {
        assert_eq!(upgrade(&install, true), ExitCode::SUCCESS, "{row}");
    });
}

/// 5: another account's file is refused and stays as it is.
#[test]
fn upgrade_leaves_another_accounts_config_alone() {
    let row = "UPGRADE-PRIVATE-5";
    let install = from_3x(row);
    plant_owner(
        row,
        &install.config,
        SYSTEM,
        OwnerPlant::WithRestorePrivilege,
    );
    for dry_run in [true, false] {
        assert_untouched(row, &install, || {
            assert_ne!(upgrade(&install, dry_run), ExitCode::SUCCESS, "{row}");
        });
    }
}

/// 6: a file that others can change may not hold the user's own text.
#[test]
fn upgrade_leaves_a_config_that_others_can_change_alone() {
    let row = "UPGRADE-PRIVATE-6";
    let install = from_3x(row);
    plant_file_with(row, &install.config, "(A;;FW;;;WD)");
    for dry_run in [true, false] {
        assert_untouched(row, &install, || {
            assert_ne!(upgrade(&install, dry_run), ExitCode::SUCCESS, "{row}");
        });
    }
}

/// 7: a private file is not written again.
#[test]
fn upgrade_does_not_rewrite_a_private_config() {
    let row = "UPGRADE-PRIVATE-7";
    let install = from_3x(row);
    plant_owner_only(row, &install.config);
    let written = || {
        std::fs::metadata(&install.config)
            .and_then(|meta| meta.modified())
            .unwrap()
    };
    let before = written();
    assert_untouched(row, &install, || {
        assert_eq!(upgrade(&install, false), ExitCode::SUCCESS, "{row}");
    });
    assert_eq!(written(), before, "{row}: it was written again");
}
