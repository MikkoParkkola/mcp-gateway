// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A config write in two steps: `plan_config` works out the change under the config lock and writes nothing;
//! `ConfigPlan::apply` writes exactly that plan under the same hold. A dry run is a plan plus a print; a real run is a
//! plan plus `apply`.

use std::path::{Path, PathBuf};

use crate::cli_support::{Opened, Outcome, SecretPlan};
use crate::config::Config;

use super::{CommentLoss, Splice, Unwritten, cli_lock, journal, lock, read_config, render};

/// What a plan would do. Never holds a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanView {
    /// The config file does not exist yet, and `apply` would create it.
    pub creates: bool,
    /// The file would change: new text, or a value moving to the secret store.
    pub changes: bool,
    /// The comment lines the preview render dropped, as `line N`. `Applied::dropped` is the authority once `apply`
    /// has run: its final render can differ.
    pub dropped_comments: Vec<String>,
    /// The fields bound for the secret store, never their values.
    pub stored_fields: Vec<String>,
    /// This preview could not render the write: an adoption whose layout only `apply` can settle, once the store has
    /// said which servers it keeps. `dropped_comments` is then empty without meaning "nothing dropped", and `apply`'s
    /// final render may still refuse; `Applied::dropped` reports what it dropped.
    pub decided_at_apply: bool,
    /// Backends the write would add, by name.
    pub added: Vec<String>,
    /// Backends the write would remove, by name.
    pub removed: Vec<String>,
    /// Adopted candidates named like a backend the file already holds, which the write replaces, by name.
    pub replaced: Vec<String>,
    /// Adoption candidates with values bound for the store, by name: written unless the store skips them for size when
    /// the plan is applied. A candidate with none is in `added` or `replaced`.
    pub adopting: Vec<String>,
    /// Servers left out at plan time, with their reason codes and fields, never a value.
    pub skipped: Vec<Outcome>,
    /// Paths besides the config the real run would create (the wizard's first run).
    pub also_creates: Vec<PathBuf>,
}

/// What an applied plan did.
#[derive(Debug, Default)]
pub struct Applied {
    /// The comment lines the final write dropped, as `line N`.
    pub dropped: Vec<String>,
    /// Each stored field with its reference, never a value.
    pub stored: Vec<(String, String)>,
    /// The final adoption outcomes.
    pub outcomes: Vec<Outcome>,
}

/// One planned write of the config file. It holds the config lock until it is applied or dropped, so what `apply`
/// writes is exactly what was planned. Its fields are private, and its `Debug` prints the path and the view only.
pub struct ConfigPlan {
    path: PathBuf,
    locked: lock::Locked,
    /// The file as read under this lock hold, `None` when there is none: the final render's source.
    current: Option<(Config, crate::wiped_bytes::WipedText)>,
    /// The edited config, literals still in place.
    config: Config,
    mode: CommentLoss,
    view: PlanView,
    secrets: SecretPlan,
    /// Row D15's seam: the substitution leaves the planned fields as they are.
    #[cfg(test)]
    skip_substitution: bool,
}

impl std::fmt::Debug for ConfigPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigPlan")
            .field("path", &self.path)
            .field("view", &self.view)
            .finish_non_exhaustive()
    }
}

/// The edited config, its secret plan and its view, from the file's config and text (`None` for no file): `edit`
/// run once, the render, and the proof that the rendered text parses. Writes nothing.
fn core<F>(
    path: &Path,
    current: Option<(&Config, &str)>,
    mode: CommentLoss,
    edit: F,
) -> Result<(Config, SecretPlan, PlanView), String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    // No file: the default config, each switch decided by the environment alone, as a load of no file decides it.
    let mut config = match current {
        Some((config, _)) => config.clone(),
        None => crate::config::presence::unwritten()
            .map_err(|e| format!("Failed to load {}: {e}", path.display()))?,
    };
    let secrets = edit(&mut config)?;
    // The backend names before the edit, for the view's added and removed lists.
    let before_names: std::collections::BTreeSet<String> = match current {
        Some((before, _)) => before.backends.keys().cloned().collect(),
        None => std::collections::BTreeSet::new(),
    };
    // An adoption's size skips are known only to the store, at apply, and its final render decides for itself
    // (seat review r1): a layout refusal here may come from a server apply leaves out, so it waits for that render.
    let adopting = !secrets.outcomes().is_empty() && !secrets.fields().is_empty();
    let (before, text) = current.unzip();
    let (rendered, deferred) = match render(path, before, text, &config, mode, Splice::NoRemoval) {
        Ok(rendered) => (rendered, false),
        Err(Unwritten::CommentLoss(_)) if adopting => (None, true),
        Err(e) => return Err(cli_message(path, e)),
    };
    if let Some((text, _)) = &rendered {
        parses(path, text)?;
    }
    let after_names: std::collections::BTreeSet<String> = config.backends.keys().cloned().collect();
    let adopted: Vec<&String> = secrets
        .outcomes()
        .iter()
        .filter_map(|outcome| match outcome {
            Outcome::Adopted { name } => Some(name),
            Outcome::Skipped { .. } => None,
        })
        .collect();
    // Only a candidate with a value for the store can be skipped for size at apply.
    let adopting: Vec<String> = adopted
        .iter()
        .filter(|name| {
            secrets
                .backends()
                .iter()
                .any(|b| b.name == ***name && !b.literals.is_empty())
        })
        .map(|name| (*name).clone())
        .collect();
    let view = PlanView {
        creates: current.is_none(),
        changes: rendered.is_some() || deferred || !secrets.fields().is_empty(),
        dropped_comments: rendered.map(|(_, lines)| lines).unwrap_or_default(),
        stored_fields: secrets.fields().to_vec(),
        decided_at_apply: deferred,
        added: after_names
            .iter()
            .filter(|name| !before_names.contains(*name) && !adopting.contains(*name))
            .cloned()
            .collect(),
        removed: before_names
            .iter()
            .filter(|name| !after_names.contains(*name))
            .cloned()
            .collect(),
        // From the backends the file held before the edit: an adoption under a name already there replaces it.
        replaced: adopted
            .iter()
            .filter(|name| before_names.contains(**name))
            .map(|name| (*name).clone())
            .collect(),
        adopting,
        skipped: secrets
            .outcomes()
            .iter()
            .filter(|outcome| matches!(outcome, Outcome::Skipped { .. }))
            .cloned()
            .collect(),
        also_creates: Vec::new(),
    };
    Ok((config, secrets, view))
}

/// Whether any of backend `name`'s planned `literals` (header flag, key, value) still sits in `config` as that literal.
fn still_holds(config: &Config, name: &str, literals: &[(bool, String, String)]) -> bool {
    literals.iter().any(|(header, key, value)| {
        config.backends.get(name).is_some_and(|target| {
            let map = if *header {
                &target.headers
            } else {
                &target.env
            };
            map.get(key) == Some(value)
        })
    })
}

/// Fail closed on a lost update: the config file must still be what the plan read. The plan holds the config lock, but
/// an editor that ignores it (a text editor, another tool) can change the file meanwhile, and `apply` would overwrite
/// that change. First the target check `apply` always made (`may_write`): a config deleted or re-pointed since the plan
/// keeps its own refusal, in its own words. Then existence and the file's text, read through the guard every loader
/// uses (a read that wipes its buffer), never timestamps. A file that appeared where the plan saw none, one whose text
/// differs, and one that can no longer be inspected or read (the existence test, the read, the guard, text that is not
/// UTF-8) are the one refusal "changed since it was planned", with nothing written. The text names the path and never
/// any file content, and those first words are a contract: callers and rows match on them.
///
/// This narrows the window, it does not close it: the write is a rename with no compare-and-swap, so a change made
/// between the last call of this check and the rename is still overwritten.
fn check_unchanged(
    path: &Path,
    locked: &lock::Locked,
    planned: Option<&crate::wiped_bytes::WipedText>,
) -> Result<(), String> {
    locked.may_write(path)?;
    let stale = |why: &str| {
        format!(
            "Not saved: {} changed since it was planned{why}; nothing was written. Run the command again.",
            path.display()
        )
    };
    let unreadable =
        |e: &dyn std::fmt::Display| stale(&format!(" (it can no longer be checked: {e})"));
    // One spelling for both questions: the resolved target the lock was taken for, never the configured path again.
    let absent = match std::fs::symlink_metadata(&locked.target) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(unreadable(&e)),
    };
    match (planned, absent) {
        (None, true) => Ok(()),
        (None, false) | (Some(_), true) => Err(stale("")),
        (Some(planned), false) => {
            match crate::config::read_checked_text(
                &locked.target,
                crate::config::CheckedFile::Config,
            ) {
                Ok(now) if now.expose_str() == planned.expose_str() => Ok(()),
                Ok(_) => Err(stale("")),
                // The guard's reason names the file and the fix, never its content.
                Err(e) => Err(unreadable(&e)),
            }
        }
    }
}

/// A render refusal as a message ready to print.
fn cli_message(path: &Path, e: Unwritten) -> String {
    match e {
        Unwritten::CommentLoss(message) => message,
        Unwritten::Failed(message) => format!("Failed to write {}: {message}", path.display()),
    }
}

/// `render` for a CLI write, its refusal as a message ready to print.
fn render_for_cli(
    path: &Path,
    current: Option<(&Config, &str)>,
    config: &Config,
    mode: CommentLoss,
) -> Result<Option<(String, Vec<String>)>, String> {
    let (before, text) = current.unzip();
    render(path, before, text, config, mode, Splice::NoRemoval).map_err(|e| cli_message(path, e))
}

/// Fail closed (GH462): text that does not parse as a config is never written.
fn parses(path: &Path, text: &str) -> Result<Config, String> {
    let parsed = Config::from_file_text(text).map_err(|e| {
        format!(
            "Not saved: the new {} does not parse as a config: {e}",
            path.display()
        )
    })?;
    // Test seam: a row's outside edit lands here, right after the text parsed, so the row moves with the validation:
    // it fails if the final stale check is ever moved above it. Absent from release builds.
    #[cfg(test)]
    run_hook_at(HookAt::AfterValidation);
    Ok(parsed)
}

/// Why an apply did not save.
#[derive(Debug)]
pub(crate) enum ApplyError {
    /// Nothing was saved and every entry the apply created is gone: the message is ready to print.
    Failed(String),
    /// Nothing was saved, but removing the entries the apply created failed for some, which stay in the secret store.
    /// `left` names them, never a value. Its message is a contract (the binary prints it, and a row pins it): the
    /// cause, then "rollback incomplete", then the entry names.
    RollbackIncomplete { cause: String, left: Vec<String> },
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(message) => f.write_str(message),
            Self::RollbackIncomplete { cause, left } => write!(
                f,
                "{cause}; rollback incomplete: these secret store entries the write created could not be removed and \
                 were left in the store: {}",
                left.join(", ")
            ),
        }
    }
}

/// Entries the store step created, undecided, and the config lock the apply holds until they are decided. Dropped
/// while still holding entries (an unwind) it keeps them: a file already renamed into place may name them. Every
/// returned error settles them explicitly first. The lock is released only after that, so no second planner runs
/// while the batch is still being kept or removed.
#[derive(Default)]
struct Unsettled {
    pending: Option<crate::secret_store::PendingSecrets>,
    /// Declared after `pending`, so it drops after it.
    held: Option<lock::Locked>,
}

impl Unsettled {
    /// The write failed and the old file is still in place, so nothing names the entries: remove them. Returns the
    /// names that could not be removed; they stay indexed, so the unused listing shows them.
    fn discard(&mut self) -> Vec<String> {
        let Some(pending) = self.pending.take() else {
            return Vec::new();
        };
        let kept = pending.discard();
        if !kept.is_empty() {
            tracing::warn!(
                not_removed = kept.len(),
                "secret entries of a config write that was not saved could not be removed"
            );
        }
        kept
    }

    /// The write landed: keep them.
    fn keep(&mut self) {
        if let Some(pending) = self.pending.take() {
            pending.keep();
        }
    }
}

impl Drop for Unsettled {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            pending.abandon();
        }
    }
}

impl ConfigPlan {
    /// What the plan would do.
    #[must_use]
    pub fn view(&self) -> &PlanView {
        &self.view
    }

    /// The edited config as a preview may use it: every value bound for the secret store replaced by a placeholder,
    /// so nothing worked out from it (the wizard's client export) can carry a literal the real write would store.
    #[must_use]
    pub fn config_for_preview(&self) -> Config {
        without_stored_values(&self.config, &self.secrets)
    }

    /// The target check `apply` makes before it writes, made without writing: a dry run reports the refusal the
    /// real run would meet even when nothing would change.
    ///
    /// # Errors
    ///
    /// The refusal `apply` would give, ready to print.
    pub fn check_target(&self) -> Result<(), String> {
        self.locked.may_write(&self.path)
    }

    /// Write exactly this plan, under the lock it holds: open the secret store when the plan moves a value to it,
    /// store each value and put its reference in place, then write the file (nothing when its text would not change).
    ///
    /// # Errors
    ///
    /// A message ready to print: the file changed since the plan read it (see `check_unchanged`), the store's
    /// refusal, a value larger than it keeps, the final render's refusal, or a write that failed. Nothing is written,
    /// and each entry this call created is removed. One that cannot be removed is left in the store, and the message
    /// names it ("rollback incomplete").
    pub fn apply(self) -> Result<Applied, String> {
        let dir = self
            .path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let choice = self.config.secrets.store;
        self.apply_with(move || {
            let refused =
                |e: crate::secret_store::StoreError| crate::cli_support::store_refused(choice, &e);
            let chosen = crate::secret_store::choose_store(choice, &dir).map_err(refused)?;
            let vault = crate::secret_store::Vault::for_config_dir(&dir).map_err(refused)?;
            Ok((vault, chosen.store))
        })
    }

    /// `apply` over a secret store that `open` provides, once, and only when there is a value to store.
    pub(crate) fn apply_with(
        self,
        open: impl FnOnce() -> Result<Opened, String>,
    ) -> Result<Applied, String> {
        self.apply_typed(open).map_err(|e| e.to_string())
    }

    /// [`Self::apply_with`] with its failure kept apart: a plain refusal, or a rollback that left entries behind.
    pub(crate) fn apply_typed(
        self,
        open: impl FnOnce() -> Result<Opened, String>,
    ) -> Result<Applied, ApplyError> {
        let mut entries = Unsettled::default();
        match self.store_and_write(open, &mut entries) {
            Ok(applied) => {
                entries.keep();
                Ok(applied)
            }
            Err(cause) => {
                let left = entries.discard();
                Err(if left.is_empty() {
                    ApplyError::Failed(cause)
                } else {
                    ApplyError::RollbackIncomplete { cause, left }
                })
            }
        }
    }

    /// The body of `apply_with`; `entries` receives the store step's entries as soon as they exist.
    fn store_and_write(
        self,
        open: impl FnOnce() -> Result<Opened, String>,
        entries: &mut Unsettled,
    ) -> Result<Applied, String> {
        // Read before the destructure: the test-parts gate's grammar cannot parse an attribute inside a pattern.
        #[cfg(test)]
        let skip_substitution = self.skip_substitution;
        let Self {
            path,
            locked,
            current,
            mut config,
            mode,
            secrets,
            ..
        } = self;
        // The lock moves into `entries`, which outlives this call: `apply_typed` settles the batch before it drops.
        let locked = &*entries.held.insert(locked);
        let snapshot = current.as_ref().map(|(_, text)| text);
        // Before the store is opened, so a refusal creates no entry.
        check_unchanged(&path, locked, snapshot)?;
        let stored = crate::cli_support::store_planned(config.secrets.store, &secrets, open)?;
        entries.pending = stored.pending;
        // A server skipped for size goes back to what the file held under its name, or out.
        for name in &stored.skipped {
            match current.as_ref().and_then(|(c, _)| c.backends.get(name)) {
                Some(original) => config.backends.insert(name.clone(), original.clone()),
                None => config.backends.remove(name),
            };
        }
        let references: Vec<String> = entries
            .pending
            .as_ref()
            .map_or_else(Vec::new, |p| p.refs().to_vec());
        let mut references = references.into_iter();
        let mut stored_fields = Vec::new();
        for backend in &stored.kept {
            for (header, key, _) in &backend.literals {
                let Some(reference) = references.next() else {
                    break;
                };
                #[cfg(test)]
                let substitute = !skip_substitution;
                #[cfg(not(test))]
                let substitute = true;
                if substitute && let Some(target) = config.backends.get_mut(&backend.name) {
                    let map = if *header {
                        &mut target.headers
                    } else {
                        &mut target.env
                    };
                    map.insert(key.clone(), reference.clone());
                }
                let place = if *header { "headers" } else { "env" };
                stored_fields.push((
                    format!("backends.{}.{place}.{key}", backend.name),
                    reference,
                ));
            }
        }
        // The check that cannot be skipped, by planned field: a kept field still holding its literal is refused.
        let leaked = stored
            .kept
            .iter()
            .any(|backend| still_holds(&config, &backend.name, &backend.literals));
        if leaked {
            return Err(
                "Not saved: a value bound for the secret store is still in the config".to_owned(),
            );
        }
        // Row D14's panic point: after the entries exist, before the write.
        #[cfg(test)]
        assert!(
            !PANIC_BEFORE_WRITE.with(std::cell::Cell::get),
            "the seam unwinds after the entries exist, before the write"
        );
        // Rendered again from the file's original text: the references are only known now, and a skip changes the
        // edit, so this render decides for itself.
        let rendered = render_for_cli(
            &path,
            current.as_ref().map(|(c, t)| (c, t.expose_str())),
            &config,
            mode,
        )?;
        let mut dropped = Vec::new();
        if let Some((text, lines)) = rendered {
            let parsed = parses(&path, &text)?;
            // The final check, immediately before the write with nothing between: an editor that ignores the lock may
            // have landed during the store step or the validation above. It also runs the target check, so a config
            // the path no longer names is refused here as it always was.
            check_unchanged(&path, locked, snapshot)?;
            super::write_yaml_at(&locked.target, &text)?;
            dropped = lines;
            // A rule the firewall-on load refuses stays as it was, and warns.
            #[cfg(feature = "firewall")]
            crate::security::firewall::warn_refused_rules(&parsed);
            #[cfg(not(feature = "firewall"))]
            let _ = parsed;
        } else {
            // Nothing is written: the same final check before success, so no apply reports on a config the path no
            // longer names or on a file that changed since the plan.
            #[cfg(test)]
            run_hook_at(HookAt::BeforeNoWriteCheck);
            check_unchanged(&path, locked, snapshot)?;
        }
        Ok(Applied {
            dropped,
            stored: stored_fields,
            outcomes: stored.outcomes,
        })
    }

    /// Test seam: `apply_typed` with `hook` run once at `at` (see [`HookAt`]), so a row can land an outside edit at
    /// exactly that point. The hook is disarmed however the call ends, an unwind included.
    #[cfg(test)]
    pub(crate) fn apply_typed_with_hook(
        self,
        open: impl FnOnce() -> Result<Opened, String>,
        at: HookAt,
        hook: impl FnOnce() + 'static,
    ) -> Result<Applied, ApplyError> {
        /// Clears the armed hook when dropped.
        struct Disarm;
        impl Drop for Disarm {
            fn drop(&mut self) {
                HOOK.with(|slot| *slot.borrow_mut() = None);
            }
        }
        HOOK.with(|slot| *slot.borrow_mut() = Some((at, Box::new(hook))));
        let _disarm = Disarm;
        self.apply_typed(open)
    }

    /// Test seam (row D14): `apply_with` with its panic point armed, so it unwinds inside `apply_with`, after the
    /// store step and before the write.
    #[cfg(test)]
    pub(crate) fn apply_with_panic_before_write(
        self,
        open: impl FnOnce() -> Result<Opened, String>,
    ) -> Result<Applied, String> {
        /// Disarms the panic point however the call ends.
        struct Disarm;
        impl Drop for Disarm {
            fn drop(&mut self) {
                PANIC_BEFORE_WRITE.with(|armed| armed.set(false));
            }
        }
        PANIC_BEFORE_WRITE.with(|armed| armed.set(true));
        let _disarm = Disarm;
        self.apply_with(open)
    }
}

#[cfg(test)]
thread_local! {
    /// Row D14's panic point inside `apply_with`, armed only by `apply_with_panic_before_write`.
    static PANIC_BEFORE_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What runs once at its [`HookAt`] point, armed only by `apply_typed_with_hook`.
    static HOOK: std::cell::RefCell<Option<ArmedHook>> = const { std::cell::RefCell::new(None) };
}

/// A row's hook and the point it runs at.
#[cfg(test)]
type ArmedHook = (HookAt, Box<dyn FnOnce()>);

/// Where a row's hook runs inside `apply`.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookAt {
    /// Right after the new text validated, on the write path, before the final check.
    AfterValidation,
    /// On the path that writes nothing, before its final check.
    BeforeNoWriteCheck,
}

/// Runs the armed hook, once, when it was armed for `at`.
#[cfg(test)]
fn run_hook_at(at: HookAt) {
    let armed = HOOK.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.as_ref().is_some_and(|(point, _)| *point == at) {
            slot.take()
        } else {
            None
        }
    });
    if let Some((_, hook)) = armed {
        hook();
    }
}

/// Plan an edit of the config at `path`: take the lock, load, run `edit` on a copy, and work out the write it would
/// make, writing nothing and opening no secret store. The plan holds the lock until it is applied or dropped, so a
/// second plan of the same file waits for it. A missing file is planned as a create.
///
/// `edit` must change the `Config` it is given. Replacing it with a copy loaded earlier writes that old copy back and
/// loses what other writers saved since, which is exactly what the lock exists to prevent.
///
/// Takes the lock blocking, waiting up to 30 seconds; an async caller uses the reload module's write API instead.
///
/// A full rewrite the plan makes adds no presence key (`control_plane.export.sink_path`, `cost_governance.budgets` or
/// `tool_costs`, `events.store_dir` or `sources`, `playbooks`) at its default value unless the file already held it,
/// so a feature on only through the environment is off once the variable is gone. A presence key the file holds is
/// written, and so is one `edit` sets to another value; one `edit` sets to its default is not.
///
/// # Errors
///
/// `edit`'s own error; the refusal, which starts with `Not saved:`; a lock that cannot be taken; an existing file
/// that does not load; or a validation or serialisation failure. Each is a message ready to print.
pub fn plan_config<F>(path: &Path, mode: CommentLoss, edit: F) -> Result<ConfigPlan, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    // Advisory only: a file that does not load is refused before the lock file is made. The load under the lock is
    // the authoritative one. Skipped while a replace journal is pending: `cli_lock` refuses that write.
    if !journal::exists(path) {
        super::load_existing_or_default(path)
            .map_err(|e| format!("Failed to load {}: {e}", path.display()))?;
    }
    let locked = cli_lock(path)?;
    let current = read_config(path, &locked)?;
    let (config, secrets, view) = core(
        path,
        current.as_ref().map(|(c, t)| (c, t.expose_str())),
        mode,
        edit,
    )?;
    Ok(ConfigPlan {
        path: path.to_path_buf(),
        locked,
        current,
        config,
        mode,
        view,
        secrets,
        #[cfg(test)]
        skip_substitution: false,
    })
}

/// Stands in for a value the secret store would keep, in a config only a preview uses.
pub(crate) const STORED_PLACEHOLDER: &str = "<stored when written>";

/// `config` with every literal `secrets` would move to the store replaced by [`STORED_PLACEHOLDER`].
fn without_stored_values(config: &Config, secrets: &SecretPlan) -> Config {
    let mut config = config.clone();
    for planned in secrets.backends() {
        let Some(backend) = config.backends.get_mut(&planned.name) else {
            continue;
        };
        for (header, key, _) in &planned.literals {
            let map = if *header {
                &mut backend.headers
            } else {
                &mut backend.env
            };
            if let Some(value) = map.get_mut(key) {
                STORED_PLACEHOLDER.clone_into(value);
            }
        }
    }
    config
}

/// Plan `edit` against `current` (the config file's text; `None` when there is none) with no lock and without reading
/// the config file (the load may still read the env files a load reads): what a plan needs that no file can tell.
/// `path` names the file in messages only. Returns the edited config with every value bound for the store replaced
/// by a placeholder (as [`ConfigPlan::config_for_preview`]), and the view.
pub(crate) fn plan_text<F>(
    path: &Path,
    current: Option<&str>,
    mode: CommentLoss,
    edit: F,
) -> Result<(Config, PlanView), String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    let loaded = current
        .map(|text| {
            Config::load_literal_from_text(path, text)
                .map(|config| (config, text))
                .map_err(|e| format!("Failed to load {}: {e}", path.display()))
        })
        .transpose()?;
    core(path, loaded.as_ref().map(|(c, t)| (c, *t)), mode, edit)
        .map(|(config, secrets, view)| (without_stored_values(&config, &secrets), view))
}

/// Row D15's seam: a plan whose substitution step skips its planned fields, so `apply` must catch a literal still in
/// the config by its planned field.
#[cfg(test)]
pub(crate) fn plan_skipping_substitution<F>(
    path: &Path,
    mode: CommentLoss,
    edit: F,
) -> Result<ConfigPlan, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    plan_config(path, mode, edit).map(|plan| ConfigPlan {
        skip_substitution: true,
        ..plan
    })
}
