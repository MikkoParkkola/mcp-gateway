// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The secret step of the plan-then-apply design: rows D12, D14, D15, D16 and D18. A plan never opens the store;
//! `apply` opens it once, stores each planned field, and leaves no entry behind when it returns an error.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::Opened;
use super::SecretPlan;
use super::plan::plan_backend_literals;
use crate::config::Config;
use crate::config_persistence::{CommentLoss, ConfigPlan, plan_config};
use crate::secret_store::{FilesStore, SecretStore, StoreError, StoreKind, Vault};

pub(super) const LITERAL: &str = "sk-plan-0123456789";

/// A call made inside the store's `create` or `delete`, given `"create"`, `"delete"` (before the call runs) or
/// `"deleted"` (after a delete returned).
pub(super) type Hook = Arc<dyn Fn(&str) + Send + Sync>;

/// A files store that logs each create and delete, and each reference a create returned, with a limit the row sets.
/// The rows take their expected references from this record, never from what `apply` reports. Two switches, both off
/// unless a row sets them: `fail_delete` makes the delete of every entry whose name contains its text fail (after
/// logging it), and `hook` runs inside each create and delete.
struct Recording {
    inner: FilesStore,
    log: Arc<Mutex<Vec<String>>>,
    refs: Arc<Mutex<Vec<String>>>,
    limit: usize,
    fail_delete: Arc<Mutex<Option<String>>>,
    hook: Arc<Mutex<Option<Hook>>>,
}

impl Recording {
    /// Runs the row's hook, if it set one, outside the hook slot's lock so the hook may set another.
    fn run_hook(&self, call: &str) {
        let hook = self.hook.lock().expect("hook").clone();
        if let Some(hook) = hook {
            hook(call);
        }
    }
}

impl SecretStore for Recording {
    fn kind(&self) -> StoreKind {
        self.inner.kind()
    }
    fn limit(&self) -> usize {
        self.limit
    }
    fn probe(&self) -> Result<(), StoreError> {
        self.inner.probe()
    }
    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        self.inner.exists(name)
    }
    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        self.log.lock().expect("log").push(format!("create {name}"));
        self.run_hook("create");
        let created = self.inner.create(name, value);
        if let Ok(reference) = &created {
            self.refs.lock().expect("refs").push(reference.clone());
        }
        created
    }
    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.log.lock().expect("log").push(format!("delete {name}"));
        self.run_hook("delete");
        let fails = self
            .fail_delete
            .lock()
            .expect("fail_delete")
            .as_ref()
            .is_some_and(|part| name.contains(part.as_str()));
        let result = if fails {
            Err(StoreError::Failed(
                "the row made this delete fail".to_owned(),
            ))
        } else {
            self.inner.delete(name)
        };
        self.run_hook("deleted");
        result
    }
    crate::secret_store::sync_delete_holding!();
}

/// A folder with a gateway.yaml naming backend `a`, and a recording store over it.
pub(super) struct Home {
    _dir: tempfile::TempDir,
    pub(super) config: PathBuf,
    log: Arc<Mutex<Vec<String>>>,
    refs: Arc<Mutex<Vec<String>>>,
    /// The fake store's own folder, outside the config folder the rows watch.
    store_dir: tempfile::TempDir,
    /// Makes the delete of every entry whose name contains this text fail; none unless a row sets it.
    pub(super) fail_delete: Arc<Mutex<Option<String>>>,
    /// What the store runs inside each create and delete; none unless a row sets it.
    pub(super) hook: Arc<Mutex<Option<Hook>>>,
}

impl Home {
    pub(super) fn new(text: &str) -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let config = dir.path().join("gateway.yaml");
        crate::gateway::test_helpers::write_owner_only(&config, text).expect("the config");
        Self {
            _dir: dir,
            config,
            log: Arc::default(),
            refs: Arc::default(),
            store_dir: tempfile::tempdir().expect("a store folder"),
            fail_delete: Arc::default(),
            hook: Arc::default(),
        }
    }
    fn folder(&self) -> &Path {
        self.config.parent().expect("a parent")
    }
    /// The store `apply_with` opens: the recording fake, with `limit`, kept in its own folder.
    pub(super) fn store(&self, limit: usize) -> impl FnOnce() -> Result<Opened, String> + use<'_> {
        move || {
            let at = self.store_dir.path();
            let store = Recording {
                inner: FilesStore::new(at),
                log: Arc::clone(&self.log),
                refs: Arc::clone(&self.refs),
                limit,
                fail_delete: Arc::clone(&self.fail_delete),
                hook: Arc::clone(&self.hook),
            };
            Ok((Vault::with_lock(at, at.join("vault.lock")), Arc::new(store)))
        }
    }
    /// Whether the store still holds the entry a logged `create <name>` made.
    pub(super) fn holds(&self, created: &str) -> bool {
        let name = created.strip_prefix("create ").expect("a create");
        FilesStore::new(self.store_dir.path())
            .exists(name)
            .expect("asks the store")
    }
    /// From now on, the delete of an entry whose name contains `part` fails.
    pub(super) fn fail_deletes_of(&self, part: &str) {
        *self.fail_delete.lock().expect("fail_delete") = Some(part.to_owned());
    }
    /// Every file in the config folder with its bytes, but the config lock a plan creates.
    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(self.folder())
            .expect("read the folder")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name != ".gateway.yaml.lock")
            })
            .map(|path| {
                let name = path
                    .file_name()
                    .expect("a name")
                    .to_string_lossy()
                    .into_owned();
                let bytes = std::fs::read(&path).unwrap_or_default();
                (name, bytes)
            })
            .collect();
        found.sort();
        found
    }
    pub(super) fn calls(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }
    /// Every reference the fake's creates returned, in order: the rows' independent oracle for references.
    pub(super) fn references(&self) -> Vec<String> {
        self.refs.lock().expect("refs").clone()
    }
    pub(super) fn text(&self) -> String {
        std::fs::read_to_string(&self.config).expect("the config")
    }
}

/// `a` with one literal the shared rule stores. The files store is chosen so a store a planner opened and used (its
/// probe makes `secrets/`, a create writes in it) shows in the config folder the rows watch; the vault lock lives in
/// the home folder (`Vault::for_config_dir`), so it is no observable.
pub(super) const WITH_KEY: &str = "secrets:\n  store: files\nbackends:\n  a:\n    command: echo a\n    env:\n      API_KEY: sk-plan-0123456789\n";

/// An empty config choosing the files store, for the adoption rows.
const NO_BACKENDS: &str = "secrets:\n  store: files\nbackends: {}\n";

/// Plan the store step for backend `a`, as `add` does.
pub(super) fn plan_a(home: &Home) -> ConfigPlan {
    plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        plan_backend_literals(config, &["a"], &[])
    })
    .expect("a plan")
}

/// D16: `{:?}` of a secret plan and of a config plan names the field, never the literal.
#[test]
fn d16_debug_never_prints_a_literal() {
    let config: Config = crate::yaml::from_str(WITH_KEY).expect("a config");
    let plan = plan_backend_literals(&config, &["a"], &[]).expect("a plan");
    let shown = format!("{plan:?}");
    assert!(shown.contains("backends.a.env.API_KEY"), "{shown}");
    assert!(
        !shown.contains(LITERAL),
        "the literal is never printed: {shown}"
    );
    let home = Home::new(WITH_KEY);
    let shown = format!("{:?}", plan_a(&home));
    assert!(
        shown.contains("backends.a.env.API_KEY"),
        "the field is named: {shown}"
    );
    assert!(
        !shown.contains(LITERAL) && !shown.contains("echo a"),
        "{shown}"
    );
    let reached = Home::new("backends:\n  u:\n    url: https://canary-16.test/mcp\n");
    let shown = format!(
        "{:?}",
        plan_config(&reached.config, CommentLoss::Refuse, |_: &mut Config| Ok(
            SecretPlan::none()
        ))
        .expect("a plan")
    );
    assert!(
        !shown.contains("canary-16.test"),
        "a backend's URL is never printed: {shown}"
    );
}

/// D12: a plan opens no store; `apply` creates one entry per planned field and writes only its reference; a value
/// that moves to the store changes the file even when nothing else does.
#[test]
fn d12_a_plan_opens_no_store_and_apply_stores_each_field() {
    let home = Home::new(WITH_KEY);
    let folder = home.snapshot();
    let plan = plan_a(&home);
    // A planner that probed or used the production store would leave `secrets/` in the config folder (WITH_KEY
    // chooses the files store). A bare store choice that neither probes nor creates leaves no trace; the planners take
    // no path and no opener, so they have nothing to open one with. The fake is reachable only through apply.
    assert_eq!(
        home.snapshot(),
        folder,
        "planning opened no store and wrote nothing"
    );
    assert!(
        plan.view().changes,
        "a value moving to the store changes the file: {:?}",
        plan.view()
    );
    assert_eq!(plan.view().stored_fields, ["backends.a.env.API_KEY"]);
    let applied = plan.apply_with(home.store(4096)).expect("applied");
    assert_eq!(
        home.calls().len(),
        1,
        "one create per field: {:?}",
        home.calls()
    );
    assert!(home.calls()[0].starts_with("create "), "{:?}", home.calls());
    // The expected reference is the one the fake's create returned, never what apply reports (gpt red review r5).
    let created = home.references();
    assert_eq!(created.len(), 1, "the fake returned one reference");
    assert_eq!(
        applied.stored,
        [("backends.a.env.API_KEY".to_owned(), created[0].clone())],
        "apply reports the field with the reference the store returned"
    );
    assert!(
        !home.text().contains(LITERAL),
        "only the reference is written:\n{}",
        home.text()
    );
    let written: Config = crate::yaml::from_str(&home.text()).expect("the written config");
    assert_eq!(
        written.backends["a"].env.get("API_KEY"),
        Some(&created[0]),
        "the saved field holds the store's reference:\n{}",
        home.text()
    );
}

/// D12: a value over the store's limit refuses the backend at apply, though its plan succeeded, and creates nothing.
#[test]
fn d12_a_value_over_the_limit_refuses_at_apply() {
    let home = Home::new(WITH_KEY);
    let before = home.text();
    let plan = plan_a(&home);
    assert_eq!(
        plan.view().stored_fields,
        ["backends.a.env.API_KEY"],
        "the plan succeeded and lists the field"
    );
    let refused = plan
        .apply_with(home.store(4))
        .expect_err("the store keeps 4 bytes; the value is longer");
    assert!(
        refused.contains("backends.a.env.API_KEY")
            && refused.contains("larger than the secret store keeps"),
        "the refusal is the size refusal, by field: {refused}"
    );
    assert!(
        home.calls().iter().all(|call| !call.starts_with("create")),
        "{:?}",
        home.calls()
    );
    assert_eq!(home.text(), before, "nothing is written");
}

/// D12: when the write fails after the entries exist (a folder that refuses the atomic write's new file), apply removes
/// them: a create, then a delete for the same field, in that order. A config deleted under the plan is refused before
/// the store is opened, so it makes no entry.
#[cfg(unix)]
#[test]
fn d12_a_failed_write_removes_the_entries_it_made() {
    use std::os::unix::fs::PermissionsExt;
    // The atomic write itself fails in a folder that refuses new files: the entry made is removed, a create then a
    // delete.
    let removed = |home: &Home, why: &str| {
        let calls = home.calls();
        assert_eq!(calls.len(), 2, "{why}: {calls:?}");
        assert!(
            calls[0].starts_with("create ") && calls[1].starts_with("delete "),
            "{why}: {calls:?}"
        );
        assert_eq!(
            calls[0]["create ".len()..],
            calls[1]["delete ".len()..],
            "{why}: {calls:?}"
        );
    };

    // A config deleted under the plan is refused before the store is opened (the plan's snapshot no longer matches),
    // so no entry exists to remove.
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    std::fs::remove_file(&home.config).expect("the config deleted under the plan");
    assert!(
        plan.apply_with(home.store(4096)).is_err(),
        "the stale plan is refused"
    );
    assert!(home.calls().is_empty(), "{:?}", home.calls());

    let home = Home::new(WITH_KEY);
    let before = home.text();
    let plan = plan_a(&home);
    let mode = std::fs::metadata(home.folder())
        .expect("meta")
        .permissions();
    std::fs::set_permissions(home.folder(), std::fs::Permissions::from_mode(0o555))
        .expect("read-only");
    // Root ignores the folder's mode: then this case cannot be made here and is skipped, said on stderr; the removal
    // after the store step is also proven by the stale-plan rows (an edit during the store step).
    let probe = home.folder().join("probe");
    if std::fs::write(&probe, "").is_ok() {
        let _ = std::fs::remove_file(&probe);
        std::fs::set_permissions(home.folder(), mode).expect("writable again");
        crate::test_wait::skip_or_fail("a user that cannot write a 0o555 folder");
        return;
    }
    let failed = plan.apply_with(home.store(4096));
    std::fs::set_permissions(home.folder(), mode).expect("writable again");
    assert!(
        failed.is_err(),
        "the write itself fails in a read-only folder"
    );
    removed(&home, "a failed write");
    assert_eq!(home.text(), before, "the config is unchanged");
}

/// A discovered stdio server named `name` with one env pair.
fn offered(name: &str, key: &str, value: &str) -> crate::discovery::DiscoveredServer {
    let mut found = crate::discovery::DiscoveredServer::new(
        name.to_owned(),
        String::new(),
        crate::discovery::DiscoverySource::ClaudeDesktop,
        crate::config::TransportConfig::Stdio {
            command: "npx".to_owned(),
            cwd: None,
            protocol_version: None,
        },
        crate::discovery::ServerMetadata::default(),
    );
    found.env = [(key.to_owned(), value.to_owned())].into_iter().collect();
    found
}

/// D12, all over the limit: when every offered server holds a value the store cannot keep, apply fails as today's
/// adoption fails, creates no entry, and leaves the file as it was.
#[test]
fn d12_an_adoption_with_every_value_over_the_limit_fails_as_today() {
    let home = Home::new(NO_BACKENDS);
    let before = home.text();
    let folder = home.snapshot();
    let servers = [
        offered("one", "API_KEY", LITERAL),
        offered("two", "API_KEY", LITERAL),
    ];
    let plan = plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_adopt_literals(config, &servers)
    })
    .expect("a plan: the size is known only to the store");
    assert_eq!(home.snapshot(), folder, "adoption planning opened no store");
    let refused = plan
        .apply_with(home.store(4))
        .expect_err("nothing can be adopted");
    assert!(
        refused.starts_with("no discovered server could be adopted; nothing was written"),
        "{refused}"
    );
    assert!(home.calls().is_empty(), "{:?}", home.calls());
    assert_eq!(home.text(), before, "the file is unchanged");
}

/// D12, the mixed skip (gpt red review M2): a skipped server whose small `API_KEY` comes before an oversized `TOKEN`,
/// beside an accepted server. The skipped server is absent from the written file and no entry is created for any of
/// its fields (only the kept server's one field is stored); the outcomes name its `value_too_large`; the written file
/// is the original plus the kept server, checked by structure (`assert_kept_only`), never against rendered text.
#[test]
fn d12_a_server_skipped_at_apply_leaves_no_entry_and_no_text() {
    let home = Home::new(NO_BACKENDS);
    let folder = home.snapshot();
    let oversized = "x".repeat(64);
    let mut skipped = offered("skipped", "API_KEY", LITERAL);
    skipped.env = [
        ("API_KEY".to_owned(), LITERAL.to_owned()),
        ("TOKEN".to_owned(), oversized.clone()),
    ]
    .into_iter()
    .collect();
    let servers = [offered("kept", "API_KEY", LITERAL), skipped];
    let plan = plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        let secrets = super::plan::plan_adopt_literals(config, &servers)?;
        // The plan lists every storable field and has both servers adopted: the size is known only to the store
        // (gpt red review r4 MEDIUM; frozen D12, "the plan's outcomes had it adopted").
        let mut fields = secrets.fields().to_vec();
        fields.sort();
        assert_eq!(
            fields,
            [
                "backends.kept.env.API_KEY",
                "backends.skipped.env.API_KEY",
                "backends.skipped.env.TOKEN"
            ],
            "the plan's fields"
        );
        let adopted: Vec<&str> = secrets
            .outcomes()
            .iter()
            .filter_map(|outcome| match outcome {
                super::Outcome::Adopted { name } => Some(name.as_str()),
                super::Outcome::Skipped { .. } => None,
            })
            .collect();
        assert_eq!(
            (adopted, secrets.outcomes().len()),
            (vec!["kept", "skipped"], 2),
            "the plan has both adopted, by name and in input order: {:?}",
            secrets.outcomes()
        );
        Ok(secrets)
    })
    .expect("a plan");
    assert_eq!(home.snapshot(), folder, "adoption planning opened no store");
    let applied = plan
        .apply_with(home.store(30))
        .expect("the kept server is adopted");
    let written = home.text();
    assert!(written.contains("kept"), "{written}");
    assert!(
        !written.contains("skipped"),
        "the skipped server is not written:\n{written}"
    );
    assert!(
        !written.contains(LITERAL) && !written.contains(&oversized),
        "no literal is written:\n{written}"
    );
    let creates: Vec<String> = home
        .calls()
        .into_iter()
        .filter(|call| call.starts_with("create "))
        .collect();
    assert_eq!(
        creates.len(),
        1,
        "only the kept server's field is stored: {creates:?}"
    );
    assert!(
        applied.outcomes.iter().any(|outcome| matches!(
            outcome,
            super::Outcome::Skipped { name, reasons, .. }
                if name == "skipped" && reasons.iter().any(|(code, _)| *code == "value_too_large")
        )),
        "the outcome names the size: {:?}",
        applied.outcomes
    );
    assert_eq!(
        applied.stored,
        [(
            "backends.kept.env.API_KEY".to_owned(),
            home.references()[0].clone()
        )],
        "apply reports the kept field with the reference the store returned"
    );
    assert_kept_only(NO_BACKENDS, &written, &home.references()[0]);
}

/// D12, a layout refusal that only the skipped server causes (seat review r1): the file holds `skipped` as one
/// flow-style line, which the splice cannot replace, so a render with the offered `skipped` is refused. The server is
/// skipped at apply for size, so the plan defers that refusal and the final render (only `kept` added) succeeds.
#[test]
fn d12_a_refusal_only_a_skipped_server_causes_waits_for_the_final_render() {
    let original = "secrets:\n  store: files\nbackends:\n  skipped: {command: npx}\n";
    let home = Home::new(original);
    let mut skipped = offered("skipped", "API_KEY", LITERAL);
    skipped.env = [("TOKEN".to_owned(), "x".repeat(64))].into_iter().collect();
    let servers = [offered("kept", "API_KEY", LITERAL), skipped];
    let plan = plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_adopt_literals(config, &servers)
    })
    .expect("the refusal waits for apply's final render");
    assert!(
        plan.view().changes && plan.view().decided_at_apply,
        "the view says the preview is settled only at apply: {:?}",
        plan.view()
    );
    plan.apply_with(home.store(30))
        .expect("skipped is left out at apply, and kept splices in");
    let written = home.text();
    let mut lines = written.lines();
    for line in original.lines() {
        assert!(
            lines.any(|kept| kept == line),
            "the original line {line:?} is kept, in order:\n{written}"
        );
    }
    assert_kept_only(original, &written, &home.references()[0]);
}

/// D12, a value shaped like a reference (seat review r1): discovery stores a `file:` value as bytes, so planning must
/// not try to resolve it; apply stores it and writes only the store's reference.
#[test]
fn d12_a_value_shaped_like_a_reference_is_stored_not_resolved() {
    let home = Home::new(NO_BACKENDS);
    let shaped = "file:/nowhere/at/all/token";
    let servers = [offered("kept", "API_KEY", shaped)];
    let plan = plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_adopt_literals(config, &servers)
    })
    .expect("a value bound for the store is not resolved at plan");
    assert_eq!(plan.view().stored_fields, ["backends.kept.env.API_KEY"]);
    plan.apply_with(home.store(4096)).expect("applied");
    let written = home.text();
    assert!(
        !written.contains(shaped),
        "only the reference is written:\n{written}"
    );
    assert_kept_only(NO_BACKENDS, &written, &home.references()[0]);
}

/// The file a skip at apply must leave, checked by structure and never against a renderer's text: loaded, it is the
/// `original` config plus a `kept` backend whose `API_KEY` holds `reference` (the fake store's own record), with
/// nothing else changed; the offered secret is nowhere in the text; every comment line of `original` is still there,
/// in order.
fn assert_kept_only(original: &str, written: &str, reference: &str) {
    let before: Config = crate::yaml::from_str(original).expect("the original loads");
    let mut after: Config = crate::yaml::from_str(written).expect("the written file loads");
    let kept = after
        .backends
        .remove("kept")
        .unwrap_or_else(|| panic!("the kept server is written:\n{written}"));
    // The whole backend, not one field (seat review r1): what discovery offers for `kept`, with the store's reference
    // where the literal was. Built from the offer, never from what apply wrote.
    let expected = offered("kept", "API_KEY", reference).to_backend_config();
    assert_eq!(
        serde_json::to_value(&kept).expect("the kept backend as a tree"),
        serde_json::to_value(&expected).expect("the expected backend as a tree"),
        "the kept backend is the offer with the store's reference:\n{written}"
    );
    assert_eq!(
        serde_json::to_value(&after).expect("the written config as a tree"),
        serde_json::to_value(&before).expect("the original config as a tree"),
        "but for the kept server, the written config is the original:\n{written}"
    );
    assert!(
        !written.contains(LITERAL) && written.contains(reference),
        "the offered secret is nowhere in the text, only its reference:\n{written}"
    );
    let mut lines = written.lines();
    for comment in original.lines().filter(|line| line.contains('#')) {
        assert!(
            lines.any(|line| line == comment),
            "the comment line {comment:?} is kept, in order:\n{written}"
        );
    }
}

/// A file whose backend `skipped` has an `owner` line with an inline comment, under a standalone header comment.
const COMMENTED_OWNER: &str = "# adopted servers land below\nsecrets:\n  store: files\nbackends:\n  skipped:\n    command: npx\n    owner: ops # the old note\n";

/// D12, the dropped lines (`m-dropped-from-plan`): the skipped server's name is an existing backend whose `owner` line
/// carries an inline comment. The offered server has no owner, and an unset owner is omitted when serialized (unlike
/// `cwd`, written as `cwd: null`, whose line the splice would replace and keep its comment: gpt and grok r2 confirms),
/// so the plan's in-place replace removes that line with its comment and the plan's view names it (a removed key takes
/// its own line's comment, `config_persistence_splice.rs:372`; a standalone comment line would be kept, gpt and grok
/// red reviews r6). The server is skipped at apply, so the final render keeps the old backend and its comment, and
/// `Applied.dropped` is the final render's (empty) list, not the plan's. The written file is the original plus the
/// kept server: every original line, in order, and the structure `assert_kept_only` checks.
#[test]
fn d12_a_skip_at_apply_reports_the_final_renders_dropped_lines() {
    let original = COMMENTED_OWNER;
    let owner_line = original
        .lines()
        .position(|line| line.contains("# the old note"))
        .expect("the fixture's commented owner line")
        + 1;
    let home = Home::new(original);
    let mut skipped = offered("skipped", "API_KEY", LITERAL);
    skipped.env = [
        ("API_KEY".to_owned(), LITERAL.to_owned()),
        ("TOKEN".to_owned(), "x".repeat(64)),
    ]
    .into_iter()
    .collect();
    let servers = [offered("kept", "API_KEY", LITERAL), skipped];
    let plan = plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_adopt_literals(config, &servers)
    })
    .expect("a plan");
    assert_eq!(
        plan.view().dropped_comments,
        [format!("line {owner_line}")],
        "the plan's replace removes the commented owner line: {:?}",
        plan.view()
    );
    assert!(
        !plan.view().decided_at_apply,
        "a preview that rendered is not deferred"
    );
    let applied = plan
        .apply_with(home.store(30))
        .expect("the kept server is adopted");
    assert!(
        applied.dropped.is_empty(),
        "the final render drops nothing, whatever the plan showed: {:?}",
        applied.dropped
    );
    let written = home.text();
    let mut lines = written.lines();
    for line in original.lines() {
        assert!(
            lines.any(|kept| kept == line),
            "the original line {line:?} is kept, in order:\n{written}"
        );
    }
    assert_kept_only(original, &written, &home.references()[0]);
}

/// D18 (the frozen row, staged by its erratum's fixture route): an adoption whose plan splices but whose final render cannot. The
/// file already holds the kept server as ONE flow-style line, value-equal to what discovery offers, so the plan has no
/// step for it and only adds the skipped server (`splice` appends after the mapping's last indented line). At apply
/// the skipped server is taken out for size and kept's literal becomes a reference: a REPLACE, which the splice
/// refuses for a flow entry (`edit_block` finds no content line under its key, `config_persistence_splice.rs:332`), so
/// the final render refuses under `CommentLoss::Refuse` with the "Not saved" text (`not_in_place`). Apply returns that
/// text, the file is unchanged, and the fake shows kept's field created and then deleted.
#[test]
fn d18_a_skip_at_apply_whose_final_render_cannot_be_made_in_place_is_refused() {
    let original = format!(
        "secrets:\n  store: files\nbackends:\n  kept: {{command: npx, env: {{API_KEY: {LITERAL}}}}}\n"
    );
    let home = Home::new(&original);
    let before = home.text();
    let mut skipped = offered("skipped", "API_KEY", LITERAL);
    skipped.env = [("TOKEN".to_owned(), "x".repeat(64))].into_iter().collect();
    let servers = [offered("kept", "API_KEY", LITERAL), skipped];
    let plan = plan_config(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_adopt_literals(config, &servers)
    });
    // PREMISE (erratum r2 step 2): the plan is Ok and changes the file, or the row proves nothing (a file that does
    // not load, or a `kept` that is not value-equal, would be refused here, at plan).
    let plan = plan.expect("the plan splices: kept is no step, skipped is one add");
    assert!(
        plan.view().changes,
        "the plan adds the skipped server: {:?}",
        plan.view()
    );
    let refused = plan
        .apply_with(home.store(30))
        .expect_err("the final render cannot replace a flow entry in place");
    assert!(
        refused.starts_with("Not saved: the change cannot be made in place in"),
        "the final render's own refusal: {refused}"
    );
    assert_eq!(home.text(), before, "the file is unchanged");
    let calls = home.calls();
    assert!(
        calls.len() == 2
            && calls[0].starts_with("create ")
            && calls[1].starts_with("delete ")
            && calls[0]["create ".len()..] == calls[1]["delete ".len()..],
        "kept's field is created, then deleted after the refusal: {calls:?}"
    );
    assert!(
        !home.holds(&calls[0]),
        "no entry is left in the store: {calls:?}"
    );
}

/// D14: an unwind after the entries exist keeps them (a saved file may name them); a returned error removes them
/// (the D12 failed-write row).
#[test]
fn d14_an_unwind_keeps_the_entries() {
    let home = Home::new(WITH_KEY);
    let before = home.text();
    let plan = plan_a(&home);
    let open = home.store(4096);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        plan.apply_with_panic_before_write(open)
    }));
    assert!(unwound.is_err(), "the seam panics after the entries exist");
    assert_eq!(home.text(), before, "the unwind came before the write");
    let calls = home.calls();
    let created: Vec<&String> = calls
        .iter()
        .filter(|call| call.starts_with("create "))
        .collect();
    assert!(
        !created.is_empty(),
        "entries were created before the unwind: {calls:?}"
    );
    assert!(
        created.iter().all(|call| home.holds(call)),
        "each entry still exists after the unwind (a saved file may name it): {calls:?}"
    );
}

/// D15: a planned field the substitution skipped is caught by apply, by field: the file is not written. The same text
/// kept as text in another backend's field is no reason to refuse.
#[test]
fn d15_a_literal_left_in_its_planned_field_is_refused() {
    let both = format!("{WITH_KEY}  b:\n    command: echo b\n    env:\n      NOTE: {LITERAL}\n");
    let home = Home::new(&both);
    let folder = home.snapshot();
    let skipping = crate::config_persistence::plan_skipping_substitution(
        &home.config,
        CommentLoss::Refuse,
        |config: &mut Config| plan_backend_literals(config, &["a"], &[]),
    )
    .expect("a plan");
    let refused = skipping.apply_with(home.store(4096)).expect_err("refused");
    assert_eq!(
        refused,
        "Not saved: a value bound for the secret store is still in the config"
    );
    assert_eq!(
        home.snapshot(),
        folder,
        "no file in the config folder is written"
    );
    // The store's side too (grok red review r6 MEDIUM): no entry the refused apply created is left in the store.
    assert!(
        home.calls()
            .iter()
            .filter(|call| call.starts_with("create "))
            .all(|call| !home.holds(call)),
        "the refused apply leaves no entry behind: {:?}",
        home.calls()
    );

    let before = home.references().len();
    let kept = plan_a(&home).apply_with(home.store(4096)).expect("applied");
    let created = home.references()[before..].to_vec();
    assert_eq!(created.len(), 1, "the store returned one reference");
    assert_eq!(
        kept.stored,
        [("backends.a.env.API_KEY".to_owned(), created[0].clone())],
        "only a's field is stored, with the store's reference"
    );
    let written = home.text();
    assert!(
        written.contains(&format!("NOTE: {LITERAL}")),
        "b's text is kept:\n{written}"
    );
}
