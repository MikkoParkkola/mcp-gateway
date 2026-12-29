// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The check that keeps the changed-file list current judges each record under
//! two locks: the one in force (what the catalogue serves by) and the one on
//! disk now. A record is cleared only when each lock on its own answers
//! Approved or `NoEntry` for the file, rebuilt only when both refuse it, and kept
//! exactly as it was otherwise.

use std::path::PathBuf;
use std::sync::Arc;

use tempfile::TempDir;

use super::lock_place::{Observed, lock_path, observe};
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
    /// Two roots that list the file with the same digest, the digest of the
    /// bytes, agree: that is no ambiguity, and counts as Approved.
    Agreeing,
    /// [`Self::Ambiguous`] with the two digests swapped between the roots.
    AmbiguousSwapped,
    /// On either lock, the entry of the same file name under the outer root
    /// whose path cannot be resolved: Unavailable.
    Unresolved,
}

/// Every way a lock is written in the table.
const ALL: [Says; 8] = [
    Says::Approved,
    Says::Unapproved,
    Says::NoEntry,
    Says::Ambiguous,
    Says::Unavailable,
    Says::Agreeing,
    Says::AmbiguousSwapped,
    Says::Unresolved,
];

impl Says {
    /// The answer the rule sees: the five of the table.
    const fn class(self) -> Says {
        match self {
            Self::Agreeing => Self::Approved,
            Self::AmbiguousSwapped => Self::Ambiguous,
            Self::Unresolved => Self::Unavailable,
            other => other,
        }
    }
}

/// What the check does to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Clear,
    Keep,
    Rebuild,
}

/// The rule under test: clear only where each lock on its own answers Approved
/// or `NoEntry` (so one approving and the other listing nothing clears too),
/// rebuild only where both refuse the bytes, keep every other cell.
fn expected(in_force: Says, disk: Says) -> Action {
    use Says::{Approved, NoEntry, Unapproved};
    match (in_force.class(), disk.class()) {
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
            Says::Unavailable | Says::Unresolved => {
                root(&inner, &entry("a.yaml", &approved))
                    + &root(&outer, &entry("gone/a.yaml", refused))
            }
            Says::Agreeing => {
                root(&inner, &entry("a.yaml", &approved))
                    + &root(&outer, &entry("inner/a.yaml", &approved))
            }
            Says::AmbiguousSwapped => {
                root(&inner, &entry("a.yaml", refused))
                    + &root(&outer, &entry("inner/a.yaml", &approved))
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
            lock_digest: planted_lock(),
            accept_at: None,
        });
    }

    /// Whether a record of the file is stored, read from the records alone,
    /// with no pass run.
    fn recorded(&self) -> bool {
        let file = self.file();
        self.backend
            .rug_pull_records()
            .iter()
            .any(|record| record.file == file)
    }

    /// One pass of the check: whether the record is still held, and the
    /// expected digest of the change it lists for the file, if any.
    fn pass(&self) -> (bool, Option<String>) {
        let seen = self.seen();
        (seen.stored.is_some(), seen.listed.map(|l| l.expected))
    }

    /// One pass of the check, and everything it left for the file: the stored
    /// record's digests, and the listed change's digests, reason and text.
    fn seen(&self) -> Seen {
        let file = self.file();
        let listed = self
            .backend
            .current_mismatches()
            .changes
            .into_iter()
            .find(|(record, _, _)| record.file == file)
            .map(|(record, content, actual)| Listed {
                expected: record.expected,
                lock_digest: record.lock_digest,
                reason: record.reason,
                content,
                actual,
            });
        let stored = self
            .backend
            .rug_pull_records()
            .into_iter()
            .find(|r| r.file == file)
            .map(|r| (r.expected, r.lock_digest));
        Seen { stored, listed }
    }
}

/// What one pass left for the file.
#[derive(Debug)]
struct Seen {
    /// The stored record's expected digest and lock digest.
    stored: Option<(String, String)>,
    listed: Option<Listed>,
}

/// The change one pass listed for the file.
#[derive(Debug)]
struct Listed {
    expected: String,
    lock_digest: String,
    reason: RugPullReason,
    /// The text the item is built from.
    content: String,
    /// The digest of the bytes the pass read.
    actual: String,
}

/// The lock digest the planted record carries: no lock in this file has it.
fn planted_lock() -> String {
    digest("the lock an earlier pass judged by")
}

/// The action a pass took on a planted mismatch record, read from what it
/// left. Clear: nothing stored and nothing listed. Keep: stored and listed
/// exactly as planted. Rebuild: listed with the disk entry's digest and the
/// disk lock's digest. Either way listed as a mismatch, with the bytes just
/// read and their digest.
fn action_of(seen: &Seen, bytes: &str, disk_text: &str) -> Result<Action, String> {
    let planted = (RECORDED.to_owned(), planted_lock());
    let left = || Err(format!("left {seen:?}"));
    let Some(listed) = &seen.listed else {
        return if seen.stored.is_none() {
            Ok(Action::Clear)
        } else {
            left()
        };
    };
    let read_now = listed.content == bytes && listed.actual == digest(bytes);
    if seen.stored.is_none() || !read_now || listed.reason != RugPullReason::Mismatch {
        return left();
    }
    let as_listed = (listed.expected.clone(), listed.lock_digest.clone());
    if seen.stored.as_ref() == Some(&planted) && as_listed == planted {
        return Ok(Action::Keep);
    }
    let by_disk = (
        refused_on_disk(),
        crate::hashing::sha256_hex(disk_text.as_bytes()),
    );
    if as_listed == by_disk {
        return Ok(Action::Rebuild);
    }
    left()
}

/// The digest an entry that refuses the bytes holds in the lock in force, and
/// a different one on disk, so a rebuild shows which lock it came from.
fn refused_in_force() -> String {
    digest("approved under the lock in force")
}

fn refused_on_disk() -> String {
    digest("approved under the lock on disk")
}

/// One cell: the lock in force committed by a reload (checked by its digest,
/// so a fixture that failed to commit names itself), the record planted, the
/// lock on disk rewritten with no reload after it, one pass.
async fn run_cell(in_force: Says, disk: Says) -> Result<Action, String> {
    let nest = Nest::new();
    nest.commit(&nest.lock_text(in_force, &refused_in_force(), false))
        .await?;
    nest.holds_entries_of(in_force)?;
    nest.plant();
    let disk_text = nest.lock_text(disk, &refused_on_disk(), true);
    nest.write_lock(&disk_text);
    action_of(&nest.seen(), &nest.bytes, &disk_text)
}

impl Nest {
    /// Commit `text` as the lock in force through a reload, check that it is
    /// the one in force, and drop the records that load made, so the row's
    /// own record is the only one.
    async fn commit(&self, text: &str) -> Result<(), String> {
        self.write_lock(text);
        self.backend
            .reload()
            .await
            .map_err(|e| format!("reload: {e}"))?;
        let committed = self.backend.lock_in_force().map(|l| l.digest().to_owned());
        let wanted = crate::hashing::sha256_hex(text.as_bytes());
        if committed.as_deref() != Some(wanted.as_str()) {
            return Err(format!("the lock in force is {committed:?}, not {wanted}"));
        }
        self.forget_records();
        Ok(())
    }

    /// The lock in force still holds every entry `says` is written with, so
    /// the cell is the one it is named.
    fn holds_entries_of(&self, says: Says) -> Result<(), String> {
        let (inner, outer) = (self.inner_root(), self.outer_root());
        let (inner, outer) = (inner.as_str(), outer.as_str());
        let wanted: Vec<(&str, &str)> = match says {
            Says::Approved | Says::Unapproved => vec![(inner, "a.yaml")],
            Says::NoEntry => vec![(inner, "other.yaml")],
            Says::Ambiguous | Says::AmbiguousSwapped | Says::Agreeing => {
                vec![(inner, "a.yaml"), (outer, "inner/a.yaml")]
            }
            Says::Unavailable | Says::Unresolved => {
                vec![(inner, "a.yaml"), (outer, "gone/a.yaml")]
            }
        };
        let lock = self.backend.lock_in_force().ok_or("no lock in force")?;
        match wanted
            .iter()
            .find(|(root, rel)| lock.get(root, rel).is_none())
        {
            Some(missing) => Err(format!("the lock in force lacks {missing:?}")),
            None => Ok(()),
        }
    }
}

/// Every pair of lock spellings (the 25 cells of the table, plus agreeing
/// entries, swapped ambiguous digests and an unresolvable entry on either
/// lock), run and compared at once, so a failure names each wrong cell.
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
        nest.commit(&nest.lock_text(in_force, &refused_in_force(), false))
            .await
            .unwrap();
        nest.plant();
        std::fs::remove_file(lock_path(&nest.config)).unwrap();
        let got = action_of(&nest.seen(), &nest.bytes, "");
        assert_eq!(
            got,
            Ok(want),
            "in force {in_force:?}, lock removed from disk"
        );
    }
}

/// The lock on disk is misplaced (a hard link of the config file), under a
/// lock in force that approves the file: like an unreadable lock it decides
/// nothing, so the record is kept. Fails if it counts as no lock file.
#[tokio::test]
async fn a_misplaced_lock_on_disk_keeps_the_record() {
    let nest = Nest::new();
    nest.commit(&nest.lock_text(Says::Approved, "", false))
        .await
        .unwrap();
    nest.plant();
    let lock = lock_path(&nest.config);
    std::fs::remove_file(&lock).unwrap();
    std::fs::hard_link(&nest.config, &lock).unwrap();
    let seen = observe(&nest.config, &[nest.outer_root(), nest.inner_root()]);
    assert!(matches!(seen, Observed::Misplaced(_)), "{seen:?}");
    assert_eq!(action_of(&nest.seen(), &nest.bytes, ""), Ok(Action::Keep));
}

/// How one lock in a shadowing row treats the file.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    /// Its entry lists the file with another digest.
    Digest,
    /// It lists no entry for the file but reserves its name.
    Shadow,
    /// Its entry approves the bytes.
    None,
}

impl Nest {
    fn refusing(&self, how: Refusal, digest: &str, on_disk: bool) -> String {
        match how {
            Refusal::Digest => self.lock_text(Says::Unapproved, digest, on_disk),
            Refusal::Shadow => self.shadow_lock(digest),
            Refusal::None => self.lock_text(Says::Approved, digest, on_disk),
        }
    }
}

/// A lock that refuses the file as shadowing counts as refusing it, alone or
/// mixed with a refusal by digest. Refused by both locks, the record is
/// rebuilt under the disk lock with the disk verdict's reason; refused as
/// shadowing by both, it stays a shadowing record with the load's shadowing
/// finding beside it, so the list shows a shadowing item, not a changed one.
/// Refused as shadowing in force while the disk lock approves, it is kept as
/// it was.
#[tokio::test]
async fn a_lock_that_refuses_the_file_as_shadowing_counts_as_refusing_it() {
    use crate::decisions::FindingKind;
    use RugPullReason::{Mismatch, Shadowing};
    // In force, on disk, then the listed reason and expected digest, or None
    // for a keep.
    let rows = [
        (
            Refusal::Shadow,
            Refusal::Shadow,
            Some((Shadowing, String::new())),
        ),
        (
            Refusal::Digest,
            Refusal::Shadow,
            Some((Shadowing, String::new())),
        ),
        (
            Refusal::Shadow,
            Refusal::Digest,
            Some((Mismatch, refused_on_disk())),
        ),
        (Refusal::Shadow, Refusal::None, None),
        // Seen as shadowing by the disk lock only, under a lock in force that
        // approves: a mismatch record kept as planted.
        (Refusal::None, Refusal::Shadow, None),
    ];
    for (in_force, disk, rebuilt) in rows {
        let row = format!("in force {in_force:?}, disk {disk:?}");
        let nest = Nest::new();
        nest.commit(&nest.refusing(in_force, &refused_in_force(), false))
            .await
            .unwrap_or_else(|e| panic!("{row}: {e}"));
        let planted = match in_force {
            Refusal::Shadow => Shadowing,
            _ => Mismatch,
        };
        nest.plant_as(planted);
        let disk_text = nest.refusing(disk, &refused_on_disk(), true);
        nest.write_lock(&disk_text);
        let seen = nest.seen();
        let listed = seen
            .listed
            .as_ref()
            .unwrap_or_else(|| panic!("{row}: still listed, left {seen:?}"));
        assert!(seen.stored.is_some(), "{row}: the record is kept");
        assert_eq!(listed.content, nest.bytes, "{row}: the bytes just read");
        assert_eq!(listed.actual, digest(&nest.bytes), "{row}: their digest");
        let want = match rebuilt {
            Some((reason, expected)) => (
                reason,
                expected,
                crate::hashing::sha256_hex(disk_text.as_bytes()),
            ),
            None => (planted, RECORDED.to_owned(), planted_lock()),
        };
        let got = (
            listed.reason,
            listed.expected.clone(),
            listed.lock_digest.clone(),
        );
        assert_eq!(got, want, "{row}: reason, expected and lock digest");
        if matches!((in_force, disk), (Refusal::Shadow, Refusal::Shadow)) {
            let file = nest.file();
            assert!(
                nest.backend
                    .held_lock_files()
                    .iter()
                    .any(|found| found.file == file && found.kind == FindingKind::Shadowing),
                "{row}: the shadowing finding stands beside it"
            );
        }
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
    assert!(nest.recorded(), "the load recorded the file it holds back");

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
        let refused = reloading.join().expect("the reload thread ends");
        let why = refused.expect_err("the commit is refused").to_string();
        assert!(
            why.contains("the capability lock changed during the reload; nothing was installed"),
            "{why}"
        );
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
    assert!(nest.recorded(), "the scan recorded the file");

    nest.write_lock(&nest.lock_text(Says::Approved, "", true));
    let (held, listed) = nest.pass();
    assert!(held, "the record is kept");
    assert!(listed.is_some(), "the file is still listed as changed");

    // With no lock on disk either, nothing decides: still kept. Only the file
    // being gone clears it.
    std::fs::remove_file(lock_path(&nest.config)).unwrap();
    let (held, listed) = nest.pass();
    assert!(held && listed.is_some(), "kept with the disk lock gone too");
    std::fs::remove_file(nest.outer.path().join("inner/a.yaml")).unwrap();
    assert_eq!(nest.pass(), (false, None), "the file is gone: cleared");
}

/// No lock is in force and a lock record is held: whatever the disk holds
/// (every spelling of the table, or no lock file at all), the record is kept
/// exactly as planted. Only the file being gone clears it.
#[tokio::test]
async fn with_no_lock_in_force_no_disk_lock_decides_a_lock_record() {
    let disks = ALL.into_iter().map(Some).chain([None]);
    let mut wrong = Vec::new();
    for disk in disks {
        let nest = Nest::new();
        nest.backend.reload().await.expect("loads with no lock");
        assert!(nest.backend.lock_in_force().is_none(), "no lock in force");
        nest.forget_records();
        nest.plant();
        assert!(nest.recorded(), "{disk:?}: planted");
        let disk_text = match disk {
            Some(says) => {
                let text = nest.lock_text(says, &refused_on_disk(), true);
                nest.write_lock(&text);
                text
            }
            None => String::new(),
        };
        let got = action_of(&nest.seen(), &nest.bytes, &disk_text);
        if got != Ok(Action::Keep) {
            wrong.push(format!("disk {disk:?}: got {got:?}"));
        }
        if disk.is_none() {
            std::fs::remove_file(nest.outer.path().join("inner/a.yaml")).unwrap();
            let got = action_of(&nest.seen(), &nest.bytes, "");
            assert_eq!(got, Ok(Action::Clear), "the file is gone");
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
            nest.recorded(),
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
    assert!(nest.recorded(), "the scan recorded the pin mismatch");
    let pin = crate::capability::compute_capability_hash(&text);
    let restored = super::verify_fixture_tests::with_pin(&text, &pin);
    std::fs::write(nest.outer.path().join("inner/a.yaml"), restored).unwrap();
    nest.write_lock(&nest.lock_text(Says::Unapproved, &refused_on_disk(), true));
    assert_eq!(nest.pass(), (false, None), "restored to its pin: cleared");
}
