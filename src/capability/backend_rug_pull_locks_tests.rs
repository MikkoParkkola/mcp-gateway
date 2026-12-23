// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The check that keeps the changed-file list current judges each record under
//! two locks: the one in force (what the catalogue serves by) and the one on
//! disk now. A record is cleared only when both approve the file or neither
//! lists it, rebuilt only when both refuse it, and kept as it was otherwise.

use std::path::PathBuf;
use std::sync::Arc;

use tempfile::TempDir;

use super::lock_place::lock_path;
use super::op_gate::{self, Gate, Step};
use super::verify_fixture_tests::{cap_yaml, digest};
use super::{CapabilityBackend, CapabilityExecutor, RugPullReason, RugPullRecord};

/// What one lock says about the file `inner/a.yaml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
    /// Its entry approves the bytes on disk.
    Approved,
    /// Its entry lists the file and refuses those bytes.
    Unapproved,
    /// No entry lists the file.
    NoEntry,
    /// Two entries list the file, through the outer and the inner root, with
    /// different digests.
    Ambiguous,
    /// Whether it lists the file cannot be told: on disk, a lock that does not
    /// parse; in force, an entry of the same file name under the outer root
    /// whose path cannot be resolved.
    Unavailable,
}

const ALL: [Says; 5] = [
    Says::Approved,
    Says::Unapproved,
    Says::NoEntry,
    Says::Ambiguous,
    Says::Unavailable,
];

/// What the check does to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Clear,
    Keep,
    Rebuild,
}

/// The rule under test: clear only where both approve or neither lists the
/// file, rebuild only where both refuse it, keep every other cell.
fn expected(in_force: Says, disk: Says) -> Action {
    use Says::{Approved, NoEntry, Unapproved};
    match (in_force, disk) {
        (Approved | NoEntry, Approved | NoEntry) => Action::Clear,
        (Unapproved, Unapproved) => Action::Rebuild,
        _ => Action::Keep,
    }
}

/// The digest the old record carries: no lock in this file holds it.
const RECORDED: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// An outer root and a root nested in it, the file `a.yaml` in the inner one,
/// and a backend over both with the lock beside its config.
struct Nest {
    _cfg: TempDir,
    config: PathBuf,
    outer: TempDir,
    bytes: String,
    backend: CapabilityBackend,
}

impl Nest {
    fn new() -> Self {
        let cfg = TempDir::new().unwrap();
        let config = cfg.path().join("gateway.yaml");
        std::fs::write(&config, "server:\n  port: 1\n").unwrap();
        let outer = TempDir::new().unwrap();
        std::fs::create_dir_all(outer.path().join("inner")).unwrap();
        let bytes = cap_yaml("foo", "the bytes on disk");
        std::fs::write(outer.path().join("inner/a.yaml"), &bytes).unwrap();
        let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
            .with_config_path(config.clone());
        let nest = Self {
            _cfg: cfg,
            config,
            outer,
            bytes,
            backend,
        };
        nest.backend
            .register_directories(&[nest.outer_root(), nest.inner_root()]);
        nest
    }

    fn outer_root(&self) -> String {
        self.outer.path().to_str().unwrap().to_owned()
    }

    fn inner_root(&self) -> String {
        format!("{}/inner", self.outer_root())
    }

    fn file(&self) -> String {
        super::loader::source_path(&self.inner_root(), &self.outer.path().join("inner/a.yaml"))
    }

    /// The lock text for `says`; `refused` is the digest an entry that refuses
    /// the bytes holds.
    fn lock_text(&self, says: Says, refused: &str, on_disk: bool) -> String {
        let quoted = crate::yaml::double_quoted;
        let entry = |path: &str, sha: &str| {
            format!("    {}: {{sha256: \"{sha}\", name: foo}}\n", quoted(path))
        };
        let root = |root: &str, lines: &str| format!("  {}:\n{lines}", quoted(root));
        let approved = digest(&self.bytes);
        let inner = self.inner_root();
        let outer = self.outer_root();
        let roots = match says {
            Says::Approved => root(&inner, &entry("a.yaml", &approved)),
            Says::Unapproved => root(&inner, &entry("a.yaml", refused)),
            // Named apart, so the file's own name is not one the lock reserves.
            Says::NoEntry => root(
                &inner,
                &format!("    \"other.yaml\": {{sha256: \"{refused}\", name: other}}\n"),
            ),
            Says::Ambiguous => {
                root(&inner, &entry("a.yaml", &approved))
                    + &root(&outer, &entry("inner/a.yaml", refused))
            }
            Says::Unavailable if on_disk => return "version: 1\nroots: [not, a, map]\n".to_owned(),
            Says::Unavailable => {
                root(&inner, &entry("a.yaml", &approved))
                    + &root(&outer, &entry("gone/a.yaml", refused))
            }
        };
        format!("version: 1\nroots:\n{roots}")
    }

    fn write_lock(&self, text: &str) {
        std::fs::write(lock_path(&self.config), text).unwrap();
    }

    /// A lock that lists no entry for the file but reserves its name `foo`, so
    /// it refuses the file as shadowing.
    fn shadow_lock(&self, digest: &str) -> String {
        format!(
            "version: 1\nroots:\n  {}:\n    \"other.yaml\": {{sha256: \"{digest}\", name: foo}}\n",
            crate::yaml::double_quoted(&self.inner_root())
        )
    }

    /// Drop every record a load made, so the row's own record is the only one.
    fn forget_records(&self) {
        for record in self.backend.rug_pull_records() {
            self.backend.clear_rug_pull_if(&record.file, &record.actual);
        }
    }

    /// A record of the file as a load or scan under a lock would make it.
    fn plant(&self) {
        self.plant_as(RugPullReason::Mismatch);
    }

    fn plant_as(&self, reason: RugPullReason) {
        self.backend.mark_rug_pull(RugPullRecord {
            capability: "foo".to_owned(),
            file: self.file(),
            expected: RECORDED.to_owned(),
            actual: digest("the bytes some earlier pass read"),
            loaded_as: None,
            reason,
            root: self.inner_root(),
            relative: "a.yaml".to_owned(),
            lock_digest: String::new(),
        });
    }

    /// One pass of the check: whether the record is still held, and the
    /// expected digest of the change it lists for the file, if any.
    fn pass(&self) -> (bool, Option<String>) {
        let file = self.file();
        let listed = self
            .backend
            .current_mismatches()
            .changes
            .into_iter()
            .find(|(record, _, _)| record.file == file)
            .map(|(record, _, _)| record.expected);
        let held = self
            .backend
            .rug_pull_records()
            .iter()
            .any(|r| r.file == file);
        (held, listed)
    }
}

/// The digest an entry that refuses the bytes holds in the lock in force, and
/// a different one on disk, so a rebuild shows which lock it came from.
fn refused_in_force() -> String {
    digest("approved under the lock in force")
}

fn refused_on_disk() -> String {
    digest("approved under the lock on disk")
}

/// One cell: the lock in force committed by a reload, the record planted, the
/// lock on disk rewritten with no reload after it, one pass. The action the
/// pass took, read from what it left: the record gone and nothing listed is a
/// clear; still listed with the old digest is a keep; listed with the disk
/// entry's digest is a rebuild.
async fn run_cell(in_force: Says, disk: Says) -> Result<Action, String> {
    let nest = Nest::new();
    nest.write_lock(&nest.lock_text(in_force, &refused_in_force(), false));
    nest.backend
        .reload()
        .await
        .map_err(|e| format!("reload: {e}"))?;
    nest.forget_records();
    nest.plant();
    nest.write_lock(&nest.lock_text(disk, &refused_on_disk(), true));
    match nest.pass() {
        (false, None) => Ok(Action::Clear),
        (true, Some(digest)) if digest == RECORDED => Ok(Action::Keep),
        (true, Some(digest)) if digest == refused_on_disk() => Ok(Action::Rebuild),
        other => Err(format!("left {other:?}")),
    }
}

/// Every cell of the two-lock table, run and compared at once, so a failure
/// names each wrong cell.
#[tokio::test]
async fn each_pair_of_lock_verdicts_clears_keeps_or_rebuilds_as_the_table_says() {
    let mut wrong = Vec::new();
    for in_force in ALL {
        for disk in ALL {
            let want = expected(in_force, disk);
            let got = run_cell(in_force, disk).await;
            if got.as_ref() != Ok(&want) {
                wrong.push(format!(
                    "in force {in_force:?}, disk {disk:?}: want {want:?}, got {got:?}"
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong cells:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A lock file missing from disk is no entry for any file, not an unreadable
/// lock: under a lock in force that approves the file the record clears, under
/// one that refuses it the record stays.
#[tokio::test]
async fn a_lock_missing_from_disk_counts_as_listing_nothing() {
    for (in_force, want) in [
        (Says::Approved, Action::Clear),
        (Says::Unapproved, Action::Keep),
    ] {
        let nest = Nest::new();
        nest.write_lock(&nest.lock_text(in_force, &refused_in_force(), false));
        nest.backend.reload().await.unwrap();
        nest.forget_records();
        nest.plant();
        std::fs::remove_file(lock_path(&nest.config)).unwrap();
        let got = match nest.pass() {
            (false, None) => Action::Clear,
            (true, Some(digest)) if digest == RECORDED => Action::Keep,
            other => panic!("in force {in_force:?}: left {other:?}"),
        };
        assert_eq!(got, want, "in force {in_force:?}, lock removed from disk");
    }
}

/// A lock that refuses the file as shadowing counts as refusing it. Refused
/// that way by both locks, the record is rebuilt under the disk lock and stays
/// a shadowing record, with the load's shadowing finding beside it, so the
/// list shows a shadowing item, not a changed one. Refused that way in force
/// while the disk lock approves the file, the record is kept as it was.
#[tokio::test]
async fn a_lock_that_refuses_the_file_as_shadowing_counts_as_refusing_it() {
    use crate::decisions::FindingKind;
    for (disk_shadows, want) in [(true, Action::Rebuild), (false, Action::Keep)] {
        let nest = Nest::new();
        nest.write_lock(&nest.shadow_lock(&refused_in_force()));
        nest.backend.reload().await.unwrap();
        nest.forget_records();
        nest.plant_as(RugPullReason::Shadowing);
        let disk = if disk_shadows {
            nest.shadow_lock(&refused_on_disk())
        } else {
            nest.lock_text(Says::Approved, "", true)
        };
        nest.write_lock(&disk);
        let file = nest.file();
        let listed = nest
            .backend
            .current_mismatches()
            .changes
            .into_iter()
            .find(|(record, _, _)| record.file == file)
            .map(|(record, _, _)| record);
        let row = format!("disk shadows: {disk_shadows}, want {want:?}");
        let listed = listed.unwrap_or_else(|| panic!("{row}: still listed"));
        assert_eq!(listed.reason, RugPullReason::Shadowing, "{row}");
        let judged_by = match want {
            Action::Rebuild => crate::hashing::sha256_hex(disk.as_bytes()),
            _ => String::new(),
        };
        assert_eq!(listed.lock_digest, judged_by, "{row}: which lock judged it");
        assert!(
            nest.backend
                .rug_pull_records()
                .iter()
                .any(|r| r.file == file),
            "{row}: the record is kept"
        );
        assert!(
            nest.backend
                .held_lock_files()
                .iter()
                .any(|found| found.file == file && found.kind == FindingKind::Shadowing),
            "{row}: the shadowing finding stands beside it"
        );
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime")
}

/// The operator approves the changed bytes, and the reload that would apply
/// the approval is refused at its commit because the lock moved again while it
/// built. The catalogue still holds the file back under the old lock, so the
/// item stays listed until a reload commits.
#[test]
fn a_reload_refused_at_commit_after_the_disk_lock_approves_the_file_leaves_it_listed() {
    let nest = Nest::new();
    let rt = runtime();
    nest.write_lock(&nest.lock_text(Says::Unapproved, &refused_in_force(), false));
    rt.block_on(nest.backend.reload())
        .expect("the first reload commits");
    assert!(nest.pass().0, "the load recorded the file it holds back");

    let approving = nest.lock_text(Says::Approved, "", true);
    nest.write_lock(&approving);
    let (gate, arrived, release) = Gate::open(Step::Load);
    std::thread::scope(|scope| {
        let reloading = scope.spawn(|| {
            op_gate::arm(vec![gate]);
            runtime().block_on(nest.backend.reload())
        });
        arrived
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the reload reaches its load");
        // Still approving, but not the bytes the reload read: its commit is
        // refused.
        let unrelated = format!(
            "    \"other.yaml\": {{sha256: \"{}\", name: other}}\n",
            refused_on_disk()
        );
        nest.write_lock(&format!("{approving}{unrelated}"));
        release.send(()).expect("the reload is waiting");
        let _ = reloading.join().expect("the reload thread ends");
    });
    let in_force = nest.backend.lock_in_force().expect("a lock is in force");
    assert_eq!(
        in_force
            .get(&nest.inner_root(), "a.yaml")
            .map(|e| e.sha256.clone()),
        Some(refused_in_force()),
        "the refused reload left the old lock in force"
    );

    let (held, listed) = nest.pass();
    assert!(held, "the record is kept while the two locks disagree");
    assert!(listed.is_some(), "the file is still listed as changed");
}

/// No lock is in force (none has been committed in this process); a scan
/// recorded the file against a lock on disk. That lock then approves the
/// file. A lock not in force clears nothing: the catalogue has not applied it.
#[tokio::test]
async fn a_lock_on_disk_that_is_not_in_force_clears_no_record() {
    let nest = Nest::new();
    nest.backend.reload().await.expect("loads with no lock");
    nest.write_lock(&nest.lock_text(Says::Unapproved, &refused_on_disk(), true));
    nest.backend.detect_rug_pulls().await;
    assert!(
        nest.backend.lock_in_force().is_none(),
        "the scan commits no lock"
    );
    assert!(nest.pass().0, "the scan recorded the file");

    nest.write_lock(&nest.lock_text(Says::Approved, "", true));
    let (held, listed) = nest.pass();
    assert!(held, "the record is kept");
    assert!(listed.is_some(), "the file is still listed as changed");
}

/// A file whose own pin no longer matches, with no lock in force, and the
/// record its pin mismatch made.
fn pin_record() -> (Nest, String) {
    let mut nest = Nest::new();
    let text = cap_yaml("foo", "pinned text");
    let edited = super::verify_fixture_tests::with_pin(&text, &digest("some other text"));
    std::fs::write(nest.outer.path().join("inner/a.yaml"), &edited).unwrap();
    nest.bytes = edited;
    (nest, text)
}

/// With no lock in force a pin record is judged by its pin alone: a lock on
/// disk that approves the bytes, or lists nothing for the file, leaves it
/// listed while the bytes still differ from their pin.
#[tokio::test]
async fn with_no_lock_in_force_a_pin_record_ignores_the_lock_on_disk() {
    for disk in [Says::Approved, Says::NoEntry] {
        let (nest, _) = pin_record();
        nest.backend.detect_rug_pulls().await;
        assert!(
            nest.pass().0,
            "{disk:?}: the scan recorded the pin mismatch"
        );
        nest.write_lock(&nest.lock_text(disk, &refused_on_disk(), true));
        let (held, listed) = nest.pass();
        assert!(
            held && listed.is_some(),
            "{disk:?}: the pin record stays listed"
        );
    }
}

/// With no lock in force, bytes that match their pin again clear the record.
#[tokio::test]
async fn with_no_lock_in_force_a_pin_record_clears_when_the_pin_matches_again() {
    let (nest, text) = pin_record();
    nest.backend.detect_rug_pulls().await;
    assert!(nest.pass().0, "the scan recorded the pin mismatch");
    let pin = crate::capability::compute_capability_hash(&text);
    let restored = super::verify_fixture_tests::with_pin(&text, &pin);
    std::fs::write(nest.outer.path().join("inner/a.yaml"), restored).unwrap();
    nest.write_lock(&nest.lock_text(Says::Unapproved, &refused_on_disk(), true));
    assert_eq!(nest.pass(), (false, None), "restored to its pin: cleared");
}
