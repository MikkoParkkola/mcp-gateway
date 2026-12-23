// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The migration writer's own rows: names, files that do not parse, and the
//! temporary file.

use super::*;

/// A minimal capability file of this name.
fn capability(name: &str) -> String {
    [
        format!("name: {name}"),
        "description: d".to_owned(),
        "providers:".to_owned(),
        "  primary:".to_owned(),
        "    service: rest".to_owned(),
        "    config:".to_owned(),
        "      base_url: https://api.invalid".to_owned(),
        "      path: /k".to_owned(),
    ]
    .join("\n")
        + "\n"
}

/// A config folder with no lock, and two roots holding the files given.
struct Bench {
    cfg: tempfile::TempDir,
    roots: Vec<tempfile::TempDir>,
}

impl Bench {
    fn new(files: &[(usize, &str, String)]) -> Self {
        let cfg = tempfile::tempdir().unwrap();
        std::fs::write(cfg.path().join("gateway.yaml"), "x: 1\n").unwrap();
        let roots: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        for (root, path, text) in files {
            std::fs::write(roots[*root].path().join(path), text).unwrap();
        }
        Self { cfg, roots }
    }

    fn root_names(&self) -> Vec<String> {
        self.roots
            .iter()
            .map(|root| root.path().to_string_lossy().into_owned())
            .collect()
    }

    /// Migrate the files `(root index, path)`, as shown by the current snapshot.
    fn migrate(&self, chosen: &[(usize, &str)]) -> Result<Written, Refusal> {
        let roots = self.root_names();
        let snapshot = take(&roots);
        let picks: Vec<Chosen<'_>> = chosen
            .iter()
            .map(|(root, path)| Chosen {
                root: &roots[*root],
                path,
                digest: snapshot
                    .find(&roots[*root], path)
                    .map_or("absent", |file| file.digest.as_str()),
            })
            .collect();
        let plan = Migration {
            shown: Shown::Missing,
            chosen: &picks,
            is_shown: &|_| true,
            operation: "op",
            confirmed: None,
        };
        let config = self.cfg.path().join("gateway.yaml");
        migrate(&config, &roots, &plan, &mut |_, _| true)
    }

    fn lock_exists(&self) -> bool {
        self.cfg.path().join(LOCK_NAME).exists()
    }
}

/// Two roots may each hold a file of one name; choosing both is refused and
/// writes nothing.
#[test]
fn one_name_chosen_twice_is_refused_and_writes_nothing() {
    let bench = Bench::new(&[
        (0, "a.yaml", capability("same")),
        (1, "b.yaml", capability("same")),
    ]);
    let both = bench.migrate(&[(0, "a.yaml"), (1, "b.yaml")]);
    assert!(matches!(both, Err(Refusal::NameTaken)), "{:?}", both.err());
    assert!(!bench.lock_exists());
    let one = bench.migrate(&[(1, "b.yaml")]);
    assert!(one.is_ok(), "{:?}", one.err());
    assert!(bench.lock_exists());
}

/// A file that does not parse cannot be chosen, and nothing is written.
#[test]
fn a_file_that_does_not_parse_cannot_be_chosen() {
    let bench = Bench::new(&[(0, "bad.yaml", "name: [unclosed".to_owned())]);
    let chosen = bench.migrate(&[(0, "bad.yaml")]);
    assert!(
        matches!(chosen, Err(Refusal::NotSelectable)),
        "{:?}",
        chosen.err()
    );
    assert!(!bench.lock_exists());
}

/// A lock made by the migration leaves no temporary name beside it.
#[test]
fn a_migration_leaves_no_temporary_file() {
    let bench = Bench::new(&[(0, "a.yaml", capability("one"))]);
    let done = bench.migrate(&[(0, "a.yaml")]);
    assert!(done.is_ok(), "{:?}", done.err());
    drop(done);
    let mut names: Vec<_> = std::fs::read_dir(bench.cfg.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains("tmp"))
        .collect();
    names.sort();
    assert!(names.is_empty(), "{names:?}");
}
