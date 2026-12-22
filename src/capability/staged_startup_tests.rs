// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The staged startup load: every root read under one lock snapshot and
//! installed once, with the same per-root reports and the same catalogue the
//! incremental startup (one `load_from_directory_reporting` per root) gives.
//! Rows P9 and P16 of the stage-and-install design, with a mutant each.
//!
//! The interface these rows fix, for the change that adds it:
//! `CapabilityBackend::load_startup(&self, dirs: &[String]) -> StartupLoad`,
//! where `StartupLoad::Installed(Vec<(String, Result<DirectoryLoad, String>)>)`
//! holds each root's outcome in order (the text of the error for a root that
//! could not be read) and `StartupLoad::Discarded` means the lock changed while
//! the roots were read: nothing installed, nothing written.

use std::sync::Arc;

use super::verify_fixture_tests::{Fx, cap_yaml};
use super::{CapabilityBackend, CapabilityExecutor, DirectoryLoad, StartupLoad};

/// What one root held: `(relative path, file text)`; `None` text is a file that
/// is not valid YAML, `Err` roots are missing directories.
type Root = Option<Vec<(&'static str, Option<(&'static str, &'static str)>)>>;

/// The file text for `(name, description)`, or text no loader parses.
fn text(spec: Option<(&str, &str)>) -> String {
    match spec {
        Some((name, description)) => cap_yaml(name, description),
        None => "name: broken\n  : [unclosed".to_owned(),
    }
}

/// A fixture of `roots`; a `None` root is a directory that does not exist.
fn fixture(roots: &[Root]) -> (Fx, Vec<String>) {
    let fx = Fx::new(roots.len());
    let mut dirs = Vec::new();
    for (index, root) in roots.iter().enumerate() {
        if let Some(files) = root {
            for (rel, spec) in files {
                fx.write(index, rel, &text(*spec));
            }
            dirs.push(fx.root(index));
        } else {
            let gone = fx.root(index);
            std::fs::remove_dir_all(&gone).unwrap();
            dirs.push(gone);
        }
    }
    (fx, dirs)
}

fn backend_for(fx: &Fx) -> CapabilityBackend {
    CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(fx.config.clone())
}

/// What the catalogue serves: each name with its description, sorted.
fn served(backend: &CapabilityBackend) -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = backend
        .list_capabilities()
        .into_iter()
        .map(|cap| (cap.name, cap.description))
        .collect();
    all.sort();
    all
}

/// The incremental startup as `run_steps.rs` ran it before: one load per root.
async fn incremental(
    backend: &CapabilityBackend,
    dirs: &[String],
) -> Vec<(String, Result<DirectoryLoad, String>)> {
    backend.begin_incremental_coverage();
    let mut loads = Vec::new();
    for dir in dirs {
        let outcome = backend
            .load_from_directory_reporting(dir)
            .await
            .map_err(|error| error.to_string());
        loads.push((dir.clone(), outcome));
    }
    loads
}

fn same_report(left: &DirectoryLoad, right: &DirectoryLoad) -> bool {
    left.admitted == right.admitted
        && left.rejected == right.rejected
        && left.unreadable == right.unreadable
}

/// P9, P16: over a table of root layouts, the staged startup serves the same
/// catalogue and returns the same per-root reports as the incremental one,
/// including a later root shadowing an earlier name, a file no loader parses,
/// a missing root, a nested directory and empty roots.
/// One line that makes it fail: the staged load visiting the roots in reverse
/// order (the shadowed name's description flips in the third case). Not
/// checked by deleting it: nothing is compiled here.
#[tokio::test]
async fn the_staged_startup_matches_the_incremental_one() {
    let cases: Vec<(&str, Vec<Root>)> = vec![
        (
            "one good file",
            vec![Some(vec![("a.yaml", Some(("one", "d1")))])],
        ),
        (
            "two roots, distinct names",
            vec![
                Some(vec![("a.yaml", Some(("one", "d1")))]),
                Some(vec![("b.yaml", Some(("two", "d2")))]),
            ],
        ),
        (
            "a later root shadows an earlier name",
            vec![
                Some(vec![("a.yaml", Some(("same", "first")))]),
                Some(vec![("b.yaml", Some(("same", "second")))]),
            ],
        ),
        (
            "a missing root between two good ones",
            vec![
                Some(vec![("a.yaml", Some(("one", "d1")))]),
                None,
                Some(vec![("c.yaml", Some(("three", "d3")))]),
            ],
        ),
        (
            "a file no loader parses",
            vec![Some(vec![
                ("a.yaml", Some(("one", "d1"))),
                ("broken.yaml", None),
            ])],
        ),
        (
            "a nested directory",
            vec![Some(vec![("deep/er/a.yaml", Some(("nested", "dn")))])],
        ),
        ("empty roots", vec![Some(vec![]), Some(vec![])]),
    ];
    for (label, roots) in cases {
        let (fx, dirs) = fixture(&roots);
        let legacy_backend = backend_for(&fx);
        let legacy = incremental(&legacy_backend, &dirs).await;

        let staged_backend = backend_for(&fx);
        let StartupLoad::Installed(staged) = staged_backend.load_startup(&dirs).await else {
            panic!("{label}: nothing changed the lock, so the staged startup installs");
        };

        assert_eq!(
            served(&staged_backend),
            served(&legacy_backend),
            "{label}: the same catalogue"
        );
        assert_eq!(staged.len(), legacy.len(), "{label}: one outcome per root");
        for ((dir, got), (legacy_dir, want)) in staged.iter().zip(&legacy) {
            assert_eq!(dir, legacy_dir, "{label}: roots in order");
            match (got, want) {
                (Ok(got), Ok(want)) => {
                    assert!(
                        same_report(got, want),
                        "{label}: {dir}: {got:?} vs {want:?}"
                    );
                }
                (Err(_), Err(_)) => {}
                _ => panic!("{label}: {dir}: one load failed and the other did not"),
            }
        }
    }
}

/// Run one staged startup held at its first root's load; `edit` runs while it is
/// held, then it is released and joined. The load polls on the spawned thread,
/// which is the thread that armed the gate. `true` when the startup came back
/// discarded.
fn startup_holding(backend: &Arc<CapabilityBackend>, dirs: &[String], edit: impl FnOnce()) -> bool {
    use std::sync::mpsc::{Receiver, SyncSender};

    use super::op_gate::{self, Gate, Step};

    let (gate, arrived, release): (Gate, Receiver<()>, SyncSender<()>) = Gate::open(Step::Load);
    let (backend, dirs) = (Arc::clone(backend), dirs.to_vec());
    let held = std::thread::spawn(move || {
        op_gate::arm(vec![gate]);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime")
            .block_on(
                async move { matches!(backend.load_startup(&dirs).await, StartupLoad::Discarded) },
            )
    });
    arrived
        .recv_timeout(crate::test_wait::HANG_BOUND)
        .expect("the startup reached its first root");
    edit();
    release.send(()).expect("the startup is waiting");
    held.join().expect("the startup thread ends")
}

/// PUB.1 at startup: the lock is edited after the first root is being read and
/// before the commit check. The whole startup is discarded: neither root is
/// installed (the first root's file was fine under either lock), no lock state
/// or finding is written, and the scan is still not complete. A retry with the
/// lock stable installs what the new lock approves.
/// One line that makes it fail: the commit check in the staged install (without
/// it the first root's file is installed under the old lock). Not checked by
/// deleting it: nothing is compiled here.
#[tokio::test]
async fn a_lock_edited_while_the_roots_are_read_discards_the_whole_startup() {
    let (fx, dirs) = fixture(&[
        Some(vec![("a.yaml", Some(("one", "d1")))]),
        Some(vec![("b.yaml", Some(("two", "d2")))]),
    ]);
    // A lock that lists neither file and reserves no name they use.
    fx.lock(&[(0, "other.yaml", &cap_yaml("other", "d"), "other")]);
    let backend = Arc::new(backend_for(&fx));
    backend.begin_initial_scan();
    let before_lock = backend.lock_observed();
    let before_findings = backend.lock_findings();

    let discarded = startup_holding(&backend, &dirs, || {
        // The operator now reserves `two` for another file: b.yaml is held back.
        fx.lock(&[(0, "elsewhere.yaml", &cap_yaml("two", "d"), "two")]);
    });
    assert!(discarded, "the lock changed while the roots were read");
    assert!(served(&backend).is_empty(), "neither root is installed");
    assert_eq!(
        backend.lock_observed(),
        before_lock,
        "no lock state written"
    );
    assert_eq!(
        backend.lock_findings(),
        before_findings,
        "no findings written"
    );
    assert!(!backend.initial_scan_complete(), "the scan is not complete");

    let StartupLoad::Installed(_) = backend.load_startup(&dirs).await else {
        panic!("the retry, with the lock stable, installs");
    };
    assert_eq!(
        served(&backend),
        [("one".to_owned(), "d1".to_owned())],
        "the retry serves what the new lock approves: `two` is held back"
    );
}

/// A backend whose executor knows no account descriptors, so a capability that
/// names an account is refused by the admission gate. The fixture is the one
/// `backend_snapshot_tests.rs` builds (`admitting`, line 72, and the
/// `auth: account: missing` text of line 382).
fn admitting_backend(fx: &Fx) -> Arc<CapabilityBackend> {
    let registry = Arc::new(crate::identity_propagation::AccountStrategyRegistry::default());
    Arc::new(
        CapabilityBackend::new(
            "caps",
            Arc::new(CapabilityExecutor::new().with_account_strategies(registry)),
        )
        .with_config_path(fx.config.clone()),
    )
}

/// One attempt both finds an account refusal and sees the lock change: the
/// discard wins. The refusal may rest on a capability the new lock excludes, so
/// it is not reported; the retry, with the lock stable, reports it as final.
/// One line that makes it fail: returning the refusal before the commit check
/// (the first attempt would come back installed with the refusal in its
/// report). Not checked by deleting it: nothing is compiled here.
#[tokio::test]
async fn a_refusal_and_a_lock_edit_in_one_attempt_is_a_discard() {
    let (fx, dirs) = fixture(&[Some(vec![("a.yaml", Some(("one", "d1")))])]);
    let refused = format!("{}auth:\n  account: missing\n", cap_yaml("ghost", "d"));
    fx.write(0, "r.yaml", &refused);
    fx.lock(&[(0, "other.yaml", &cap_yaml("other", "d"), "other")]);
    let backend = admitting_backend(&fx);
    backend.begin_initial_scan();

    let discarded = startup_holding(&backend, &dirs, || {
        fx.lock(&[(0, "elsewhere.yaml", &cap_yaml("zzz", "d"), "zzz")]);
    });
    assert!(discarded, "the lock changed, so the attempt is discarded");
    assert!(served(&backend).is_empty(), "nothing installed");

    let StartupLoad::Installed(loads) = backend.load_startup(&dirs).await else {
        panic!("the retry, with the lock stable, installs");
    };
    let report = loads[0].1.as_ref().expect("the root loaded");
    assert_eq!(report.rejected.len(), 1, "the refusal is reported now");
    assert!(
        report.rejected[0].starts_with("ghost:"),
        "{:?}",
        report.rejected
    );
    assert_eq!(
        served(&backend),
        [("one".to_owned(), "d1".to_owned())],
        "the admitted file serves; the refused one does not"
    );
}

/// The order inside a reload is load-bearing: the findings are settled and
/// stored before the served names are recorded for the rug-pull scan
/// (`note_admitted`), and the names are not touched earlier. The load-time mark
/// of a held file reads the trusted name as it stands when the findings are
/// stored; a flip loses the name of a mismatched file and with it the access
/// request blocking. The reload is held after the findings are stored and
/// before the names are recorded: the new findings are visible, the new name is
/// not; after the release it is.
/// Mutant: `note_admitted` moved ahead of the findings (the new name is visible
/// at the hold).
#[test]
fn a_reload_stores_its_findings_before_it_records_the_served_names() {
    use std::sync::mpsc::{Receiver, SyncSender};

    use super::op_gate::{self, Gate, Step};

    let (fx, dirs) = fixture(&[Some(vec![("a.yaml", Some(("one", "d1")))])]);
    fx.lock(&[(0, "other.yaml", &cap_yaml("other", "d"), "other")]);
    let backend = Arc::new(backend_for(&fx));
    backend.begin_initial_scan();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");
    backend.register_directories(&dirs);
    runtime
        .block_on(backend.reload())
        .expect("the first reload installs");
    fx.write(0, "b.yaml", &cap_yaml("two", "d2"));

    let (gate, arrived, release): (Gate, Receiver<()>, SyncSender<()>) =
        Gate::open(Step::BeforePublish);
    let held = {
        let backend = Arc::clone(&backend);
        std::thread::spawn(move || {
            op_gate::arm(vec![gate]);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            runtime
                .block_on(backend.reload())
                .expect("the second reload installs");
        })
    };
    arrived
        .recv_timeout(crate::test_wait::HANG_BOUND)
        .expect("the reload reached the gap before its publish");
    let two_path = format!("{}/b.yaml", fx.root(0));
    let findings_name_two = backend
        .lock_findings()
        .iter()
        .any(|finding| finding.path == two_path);
    let names_hold_two = backend.served_names_recorded().contains_key(&two_path);
    release.send(()).expect("the reload is waiting");
    held.join().expect("the reload thread ends");

    assert!(
        findings_name_two,
        "the findings were stored before the hold"
    );
    assert!(
        !names_hold_two,
        "the served names are recorded only after the findings"
    );
    assert!(
        backend.served_names_recorded().contains_key(&two_path),
        "and are recorded once the reload goes on"
    );
}

/// A GraphQL capability on `url`, no `rate_limit`.
fn graphql_yaml(name: &str, url: &str) -> String {
    format!(
        "fulcrum: \"1.0\"\nname: {name}\ndescription: d\nschema:\n  input:\n    type: object\n\
         providers:\n  primary:\n    service: graphql\n    config:\n      endpoint: {url}\n      \
         method: m\n      body: \"{{ q }}\"\n"
    )
}

/// A REST capability that paces the host of `base`.
fn paced_yaml(name: &str, base: &str) -> String {
    format!(
        "name: {name}\ndescription: d\nproviders:\n  primary:\n    service: rest\n    \
         rate_limit:\n      interval_ms: 30000\n    config:\n      base_url: {base}\n      path: /k\n"
    )
}

/// The names the catalogue serves, sorted.
fn served_names(backend: &CapabilityBackend) -> Vec<String> {
    served(backend).into_iter().map(|(name, _)| name).collect()
}

/// A GraphQL file on a host that a REST file in a later root paces is
/// unloaded, and the file it was unloaded for is not recorded as served: the
/// findings and the rug-pull record read the served files only.
/// Mutant: the pacing pass drops the definition from the admitted list and
/// leaves its path with the trusted names (the record then holds `gq.yaml`).
#[tokio::test]
async fn a_graphql_file_on_a_host_a_later_root_paces_is_neither_served_nor_recorded() {
    let fx = Fx::new(2);
    fx.write(0, "gq.yaml", &graphql_yaml("gq", "http://pace.test:9/g"));
    fx.write(1, "pacer.yaml", &paced_yaml("pacer", "http://pace.test:9"));
    let dirs = vec![fx.root(0), fx.root(1)];
    let backend = backend_for(&fx);

    let StartupLoad::Installed(_) = backend.load_startup(&dirs).await else {
        panic!("a stable lock installs");
    };

    assert_eq!(served_names(&backend), ["pacer"], "gq is unloaded");
    let recorded = backend.served_names_recorded();
    assert!(
        !recorded.contains_key(&format!("{}/gq.yaml", fx.root(0))),
        "the unloaded file is not a served file"
    );
    assert!(
        recorded.contains_key(&format!("{}/pacer.yaml", fx.root(1))),
        "the served one is"
    );
}

/// A host paced only by a file that a later root shadows is not paced: the
/// shadowed file is not served, so it declares no interval and an earlier
/// root's GraphQL file on that host stays.
/// Mutant: the pacing pass reads the intervals of every admitted file, not the
/// served ones (gq is then unloaded).
#[tokio::test]
async fn a_host_paced_only_by_a_shadowed_file_leaves_an_earlier_root_alone() {
    let fx = Fx::new(3);
    fx.write(0, "gq.yaml", &graphql_yaml("gq", "http://shadow.test:9/g"));
    fx.write(1, "p.yaml", &paced_yaml("p", "http://shadow.test:9"));
    fx.write(2, "p.yaml", &cap_yaml("p", "unpaced"));
    let dirs: Vec<String> = (0..3).map(|index| fx.root(index)).collect();
    let backend = backend_for(&fx);

    let StartupLoad::Installed(_) = backend.load_startup(&dirs).await else {
        panic!("a stable lock installs");
    };

    assert_eq!(
        served_names(&backend),
        ["gq", "p"],
        "the later `p` is served and paces nothing, so gq stays"
    );
}

/// An attempt's unreadable set is its own: a discarded attempt leaves the
/// coverage of the catalogue it did not replace, and a clean retry installs a
/// catalogue with none of the earlier attempt's.
/// Mutant: the load records on the set the previous attempt stored (the clean
/// retry then reads partial) or on the live set (the discard then clears it).
#[tokio::test]
async fn an_attempts_unreadable_set_is_its_own() {
    use crate::config_reload::revision::CapabilityPart;

    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &cap_yaml("one", "d1"));
    fx.write(0, "broken.yaml", &text(None));
    fx.lock(&[(0, "other.yaml", &cap_yaml("other", "d"), "other")]);
    let dirs = vec![fx.root(0)];
    let backend = Arc::new(backend_for(&fx));
    let StartupLoad::Installed(_) = backend.load_startup(&dirs).await else {
        panic!("the first attempt installs");
    };
    assert!(
        matches!(backend.capability_snapshot(), CapabilityPart::Partial(_)),
        "premise: the unparseable file leaves the catalogue partial"
    );

    // The file is mended; the next attempt reads every file, then loses the
    // lock race.
    fx.write(0, "broken.yaml", &cap_yaml("two", "d2"));
    let discarded = startup_holding(&backend, &dirs, || {
        fx.lock(&[(0, "elsewhere.yaml", &cap_yaml("two", "d"), "two")]);
    });
    assert!(discarded, "the lock changed while the root was read");
    assert!(
        matches!(backend.capability_snapshot(), CapabilityPart::Partial(_)),
        "a discarded attempt leaves the served catalogue's coverage as it was"
    );

    let StartupLoad::Installed(_) = backend.load_startup(&dirs).await else {
        panic!("the retry, with the lock stable, installs");
    };
    assert!(
        matches!(backend.capability_snapshot(), CapabilityPart::Loaded(_)),
        "the retry read every file: nothing of the first attempt's coverage remains"
    );
}

/// The converse: a discarded attempt that met an unreadable file does not mark
/// the complete catalogue it did not replace as partial.
/// Mutant: the load records its notes on the live set.
#[tokio::test]
async fn a_discarded_attempt_that_met_an_unreadable_file_leaves_a_complete_catalogue_complete() {
    use crate::config_reload::revision::CapabilityPart;

    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &cap_yaml("one", "d1"));
    fx.lock(&[(0, "other.yaml", &cap_yaml("other", "d"), "other")]);
    let dirs = vec![fx.root(0)];
    let backend = Arc::new(backend_for(&fx));
    let StartupLoad::Installed(_) = backend.load_startup(&dirs).await else {
        panic!("the first attempt installs");
    };
    assert!(
        matches!(backend.capability_snapshot(), CapabilityPart::Loaded(_)),
        "premise: nothing was unreadable"
    );

    fx.write(0, "broken.yaml", &text(None));
    let discarded = startup_holding(&backend, &dirs, || {
        fx.lock(&[(0, "elsewhere.yaml", &cap_yaml("two", "d"), "two")]);
    });
    assert!(discarded, "the lock changed while the root was read");
    assert!(
        matches!(backend.capability_snapshot(), CapabilityPart::Loaded(_)),
        "the unreadable file belongs to the attempt that was thrown away"
    );
}
