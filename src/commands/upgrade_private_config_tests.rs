// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway upgrade` makes a 3.x config file private on Windows, and only
//! a file whose content can be trusted: 3.x left `gateway.yaml` with the
//! permissions of its folder, which the load `serve` uses refuses.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::private_config::{apply, lines};
use crate::private_fs::upgrade::{Repair, config_access_at};

use crate::private_fs::test_support::{
    OwnerPlant, assert_owner_only, everyone_full_dir, icacls, parse_sddl, plant_any,
    plant_file_with, plant_owner, plant_owner_only, read_sddl, user_sid,
};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// A config no rewrite of `upgrade` has to change.
const CONFIG: &str = "# kept by the upgrade\nserver:\n  port: 39400\n";

struct Install {
    dir: tempfile::TempDir,
    config: PathBuf,
}

/// A folder with a config file as 3.x left it on an ordinary PC: the user's, and
/// open to what a folder in the user's profile is open to. Under the working
/// directory, not TEMP: the runner's TEMP holds a `~`, and such a path gets no
/// repair lines.
fn from_3x(row: &str) -> Install {
    let dir = std::env::current_dir()
        .and_then(tempfile::tempdir_in)
        .unwrap_or_else(|e| panic!("WT-FIXTURE {row}: {e}"));
    let user = user_sid();
    let [user, system, admins] =
        [user.as_str(), SYSTEM, ADMINISTRATORS].map(|sid| format!("*{sid}:(OI)(CI)F"));
    let args = ["/inheritance:r", "/grant:r", &user, &system, &admins];
    icacls(row, dir.path(), &args);
    install_in(row, dir)
}

/// A config file in `dir`, with the folder's permissions.
fn install_in(row: &str, dir: tempfile::TempDir) -> Install {
    let config = dir.path().join("gateway.yaml");
    std::fs::write(&config, CONFIG).unwrap_or_else(|e| panic!("WT-FIXTURE {row}: {e}"));
    // An elevated runner may create files that the Administrators group owns.
    plant_owner(row, &config, &user_sid(), OwnerPlant::AsToken);
    Install { dir, config }
}

/// Which file `path` names; a file saved as a new copy is another one.
fn identity(path: &Path) -> (u64, u128) {
    crate::win_acl::file_identity(&std::fs::File::open(path).unwrap()).unwrap()
}

/// `upgrade` and its preview refuse the config and leave it as it is, and the
/// start does not send the user to `upgrade`.
fn assert_left_to_the_user(row: &str, install: &Install) {
    assert_refused_and_untouched(row, install);
    let why = load(&install.config).expect_err("the start must refuse it");
    assert!(!why.contains(" upgrade"), "{row}: names `upgrade`: {why}");
}

fn assert_refused_and_untouched(row: &str, install: &Install) {
    for dry_run in [true, false] {
        assert_untouched(row, install, || {
            assert_ne!(upgrade(install, dry_run), ExitCode::SUCCESS, "{row}");
        });
    }
}

fn upgrade(install: &Install, dry_run: bool) -> ExitCode {
    upgrade_at(&install.config, install, dry_run)
}

/// `upgrade --config <config>`, with the data folder of `install`.
fn upgrade_at(config: &Path, install: &Install, dry_run: bool) -> ExitCode {
    let data = install.dir.path().join("data");
    super::run_upgrade_with_config(dry_run, true, Some(&data), Some(config))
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
    let file = identity(&install.config);

    assert_eq!(upgrade(&install, false), ExitCode::SUCCESS, "{row}");

    assert_owner_only(row, &install.config, false);
    assert_eq!(std::fs::read_to_string(&install.config).unwrap(), CONFIG);
    assert_eq!(identity(&install.config), file, "{row}: saved as a copy");
    load(&install.config).unwrap_or_else(|why| panic!("{row}: still refused: {why}"));
}

/// 2: a file Windows keeps encrypted stays encrypted.
#[test]
fn upgrade_keeps_an_encrypted_config_encrypted() {
    use std::os::windows::fs::MetadataExt as _;
    const ENCRYPTED: u32 = 0x4000;
    let row = "UPGRADE-PRIVATE-2C";
    let install = from_3x(row);
    let encrypted = || {
        std::fs::metadata(&install.config)
            .unwrap()
            .file_attributes()
            & ENCRYPTED
            != 0
    };
    let out = std::process::Command::new("cipher")
        .args(["/e", "/a"])
        .arg(&install.config)
        .output()
        .unwrap();
    assert!(encrypted(), "WT-FIXTURE {row}: not encrypted: {out:?}");

    assert_eq!(upgrade(&install, false), ExitCode::SUCCESS, "{row}");

    assert_owner_only(row, &install.config, false);
    assert!(encrypted(), "{row}: no longer encrypted");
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

/// 2: the advice to replace the keys is for a file that another account could
/// read, repaired or not; on an ordinary PC nobody gets it.
#[test]
fn only_a_config_others_could_read_gets_the_advice_to_replace_its_keys() {
    use super::super::config_write::RewriteMode::{Apply, DryRun};
    let row = "UPGRADE-PRIVATE-2D";
    let install = from_3x(row);
    let said = |mode, quiet| {
        let access = config_access_at(&install.config);
        let (done, warning) = lines(&install.config, access, mode, quiet);
        (done.unwrap_or_default(), warning.unwrap_or_default())
    };
    for (mode, made) in [(Apply, "Made "), (DryRun, "Would make ")] {
        let (done, warning) = said(mode, false);
        assert!(done.starts_with(made), "{row}: {done}");
        assert_eq!(warning, "", "{row}");
    }
    plant_file_with(row, &install.config, "(A;;FR;;;WD)");
    let (done, warning) = said(Apply, false);
    assert!(done.starts_with("Made "), "{row}: {done}");
    assert!(warning.contains("Replace"), "{row}: {warning}");
    // After the repair nothing can tell it again, so `--quiet` keeps it.
    let (done, warning) = said(Apply, true);
    assert_eq!(done, "", "{row}: --quiet");
    assert!(warning.contains("Replace"), "{row}: --quiet: {warning}");
    plant_file_with(row, &install.config, "(A;;FA;;;WD)");
    let (done, warning) = said(Apply, false);
    assert_eq!(done, "", "{row}: left to the user");
    assert!(warning.contains("Replace"), "{row}: {warning}");
}

/// 2: the report follows the file that was changed, and keeps the readers that
/// the first look saw.
#[test]
fn the_report_follows_the_file_that_was_changed() {
    let row = "UPGRADE-PRIVATE-2E";
    let install = from_3x(row);
    let seen = config_access_at(&install.config);
    assert!(!seen.others_read, "{row}: premise");

    // Opened to readers since: still repaired, and they are reported.
    plant_file_with(row, &install.config, "(A;;FR;;;WD)");
    let told = apply(&install.config, seen).unwrap();
    assert_owner_only(row, &install.config, false);
    assert_eq!(told.repair, Repair::ByUpgrade, "{row}");
    assert!(told.others_read, "{row}: the readers are not reported");

    // Made private by another program since: `upgrade` did not do it.
    let told = apply(&install.config, seen).unwrap();
    assert_eq!(told.repair, Repair::NotNeeded, "{row}: claimed as its own");

    // Closed to the readers of the first look since, and still to be repaired.
    plant_file_with(row, &install.config, "(A;;FR;;;WD)");
    let seen = config_access_at(&install.config);
    assert!(seen.others_read, "{row}: premise");
    plant_file_with(row, &install.config, &format!("(A;;FA;;;{SYSTEM})"));
    let told = apply(&install.config, seen).unwrap();
    assert_owner_only(row, &install.config, false);
    assert_eq!(told.repair, Repair::ByUpgrade, "{row}");
    assert!(told.others_read, "{row}: the earlier readers are forgotten");
}

/// 2: when the change fails, the error carries the advice to replace the keys.
#[test]
fn a_failed_change_still_says_that_others_could_read() {
    let row = "UPGRADE-PRIVATE-2F";
    let install = from_3x(row);
    // With readers at the first look, and with none until the change.
    for (account, readers) in [("WD", true), (SYSTEM, false)] {
        plant_file_with(row, &install.config, &format!("(A;;FR;;;{account})"));
        let seen = config_access_at(&install.config);
        assert_eq!(seen.others_read, readers, "{row}: premise");
        // Opened to all since: no longer a file `upgrade` may repair.
        plant_file_with(row, &install.config, "(A;;FA;;;WD)");
        assert_untouched(row, &install, || {
            let why = apply(&install.config, seen).expect_err("the change must fail");
            assert!(why.contains("not made private"), "{row}: {why}");
            assert!(why.contains("PowerShell"), "{row}: no repair: {why}");
            assert!(why.contains("Replace the keys"), "{row} {readers}: {why}");
        });
    }
}

/// The files that crash recovery keeps beside a config are never repaired as
/// one, by name or as a hard link.
#[test]
fn upgrade_leaves_the_recovery_files_of_a_config_alone() {
    use crate::config_persistence::journal::{journal_path, original_path};
    let row = "UPGRADE-PRIVATE-8";
    for beside in [journal_path, original_path] {
        let mut install = from_3x(row);
        install.config = beside(&install.config);
        std::fs::write(&install.config, CONFIG).unwrap();
        plant_owner(row, &install.config, &user_sid(), OwnerPlant::AsToken);
        assert_refused_and_untouched(row, &install);
    }
    let install = from_3x(row);
    std::fs::hard_link(&install.config, original_path(&install.config)).unwrap();
    assert_refused_and_untouched(row, &install);
}

/// A link to a config: `upgrade` and the guarded read mean the file it names,
/// and that file is judged like any other.
#[test]
fn a_link_to_a_config_stands_for_the_file_it_names() {
    let row = "UPGRADE-PRIVATE-9";
    let linked = |install: &Install| {
        let link = install.dir.path().join("linked.yaml");
        std::os::windows::fs::symlink_file(&install.config, &link)
            .unwrap_or_else(|e| panic!("WT-FIXTURE {row}: {e}"));
        link
    };
    let install = from_3x(row);
    let link = linked(&install);
    assert!(load(&link).is_err(), "{row}: premise: refused");
    assert_eq!(
        upgrade_at(&link, &install, false),
        ExitCode::SUCCESS,
        "{row}"
    );
    assert_owner_only(row, &install.config, false);
    assert!(link.is_symlink(), "{row}: the link was replaced");
    load(&link).unwrap_or_else(|why| panic!("{row}: still refused: {why}"));

    let install = from_3x(row);
    plant_file_with(row, &install.config, "(A;;FW;;;WD)");
    let link = linked(&install);
    for dry_run in [true, false] {
        assert_untouched(row, &install, || {
            assert_ne!(
                upgrade_at(&link, &install, dry_run),
                ExitCode::SUCCESS,
                "{row}"
            );
        });
    }
}

/// Rows that need the privileged CI step, which makes a FAT32 drive.
mod win_privileged {
    /// 5: without access rights on the drive, no repair is offered.
    #[test]
    #[ignore = "needs the privileged CI step"]
    fn a_config_on_a_drive_without_access_rights_is_told_to_move() {
        let root = std::env::var("MGW_FAT32_ROOT").expect("WT-FIXTURE: MGW_FAT32_ROOT unset");
        let config = std::path::Path::new(&root).join("gateway.yaml");
        std::fs::write(&config, super::CONFIG).unwrap();
        let why = super::load(&config).expect_err("the start must refuse it");
        assert!(why.contains("NTFS"), "{why}");
        assert!(!why.contains("PowerShell"), "{why}");
        assert!(!why.contains(" upgrade"), "{why}");
        for dry_run in [true, false] {
            let code = super::super::run_upgrade_with_config(
                dry_run,
                true,
                Some(std::path::Path::new(&root)),
                Some(&config),
            );
            assert_ne!(code, std::process::ExitCode::SUCCESS);
        }
        assert_eq!(std::fs::read_to_string(&config).unwrap(), super::CONFIG);
    }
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

/// 4: the preview refuses beside a write the gateway left pending, as the run does.
#[test]
fn a_preview_beside_a_pending_write_refuses_as_the_run_does() {
    let row = "UPGRADE-PRIVATE-4B";
    let install = from_3x(row);
    let journal = crate::config_persistence::journal::journal_path(&install.config);
    std::fs::write(journal, "{}").unwrap();
    for dry_run in [true, false] {
        assert_untouched(row, &install, || {
            assert_ne!(upgrade(&install, dry_run), ExitCode::SUCCESS, "{row}");
        });
    }
}

/// 5: another account's file is refused and stays as it is. Administrators
/// owns what an elevated program creates, and is no exception.
#[test]
fn upgrade_leaves_another_accounts_config_alone() {
    let row = "UPGRADE-PRIVATE-5";
    for owner in [SYSTEM, ADMINISTRATORS] {
        let install = from_3x(row);
        plant_owner(
            row,
            &install.config,
            owner,
            OwnerPlant::WithRestorePrivilege,
        );
        assert_left_to_the_user(row, &install);
    }
}

/// 5: a file another account put into a folder everyone can write to belongs
/// to that account, and that alone refuses it. The owner is planted here: that
/// Windows gives a new file to the account that made it, and lets no ordinary
/// account name another owner, is Windows' rule and not shown by this row.
#[test]
fn upgrade_leaves_a_config_another_account_put_there_alone() {
    let row = "UPGRADE-PRIVATE-5B";
    let install = install_in(row, everyone_full_dir(row));
    plant_owner_only(row, &install.config);
    plant_owner(
        row,
        &install.config,
        SYSTEM,
        OwnerPlant::WithRestorePrivilege,
    );
    assert_left_to_the_user(row, &install);
}

/// 6: a file that others can change may not hold the user's own text.
#[test]
fn upgrade_leaves_a_config_that_others_can_change_alone() {
    let row = "UPGRADE-PRIVATE-6";
    let install = from_3x(row);
    plant_file_with(row, &install.config, "(A;;FW;;;WD)");
    assert_left_to_the_user(row, &install);
}

/// 6: with an entry that denies something, the repair would give access.
#[test]
fn upgrade_leaves_a_config_that_denies_access_alone() {
    let row = "UPGRADE-PRIVATE-6B";
    let install = from_3x(row);
    let user = user_sid();
    plant_any(
        row,
        &install.config,
        &format!("O:{user}D:P(D;;0x2;;;{user})(A;;FA;;;{user})"),
    );
    assert_left_to_the_user(row, &install);
}

/// The env files a config names stay the user's to repair: the load that ends
/// `upgrade` names the refused one, and it is left as it is.
#[test]
fn upgrade_names_a_refused_env_file_and_leaves_it_alone() {
    use super::grant_rows::{GrantsCheck, check_grant_rows};
    let row = "UPGRADE-PRIVATE-ENV";
    let install = from_3x(row);
    let env = install.dir.path().join("keys.env");
    std::fs::write(&env, "UPGRADE_PRIVATE_ENV=1\n").unwrap();
    plant_owner(row, &env, &user_sid(), OwnerPlant::AsToken);
    let text = format!("env_files:\n  - '{}'\n", env.display());
    std::fs::write(&install.config, text).unwrap();
    let before = parse_sddl(&read_sddl(row, &env));

    assert_ne!(upgrade(&install, false), ExitCode::SUCCESS, "{row}");

    assert_owner_only(row, &install.config, false);
    assert_eq!(parse_sddl(&read_sddl(row, &env)), before, "{row}");
    let GrantsCheck::ConfigDoesNotLoad(why) = check_grant_rows(Some(&install.config)) else {
        panic!("{row}: the env file was not refused");
    };
    assert!(why.contains("keys.env"), "{row}: not named: {why}");
    assert!(why.contains("PowerShell"), "{row}: no repair: {why}");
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
