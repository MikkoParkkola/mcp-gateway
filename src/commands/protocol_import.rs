// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Safe protocol import preview and draft-apply command handlers.

use crate::cli::stdout::{print, println};

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use mcp_gateway::{
    capability::{NotImported, ServerAndKey},
    cli::{ProtocolImportCommand, ProtocolImportKind, output::OutputFormat},
    protocol_imports::{
        CapabilityDraft, GraphqlImportSpec, ImportPlan, ImportRiskLevel, ImportSourceKind,
        OciMcpPackageImport, ProtocolImportPlanner,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::capability::{
    Access, Folder, GeneratedCapability, Import, held_by, refusal, some_names,
};

/// Run a safe protocol import subcommand.
pub async fn run_protocol_import_command(cmd: ProtocolImportCommand) -> ExitCode {
    match cmd {
        ProtocolImportCommand::Preview {
            kind,
            file,
            source_name,
            format,
            context_integrity_profile,
        } => {
            match preview_plan_from_file(kind, &file, source_name, context_integrity_profile).await
            {
                Ok(plan) => print_import_plan(&plan, format),
                Err(e) => super::fail(
                    super::CliExit::LocalFailure,
                    &e,
                    &format!(
                        "Check that {} exists, that you can read it, and that it holds the kind of source --kind names.",
                        file.display()
                    ),
                ),
            }
        }
        ProtocolImportCommand::Apply {
            kind,
            file,
            output,
            source_name,
            format,
            context_integrity_profile,
            force,
            access,
        } => {
            match apply_plan_from_file(
                kind,
                &file,
                &output,
                source_name,
                context_integrity_profile,
                force,
                access,
            )
            .await
            {
                Ok(report) => print_apply_report(&report, format),
                Err(e) => super::fail(
                    super::CliExit::LocalFailure,
                    &e,
                    &format!(
                        "Take the step the error names (--force, or import preview), else check that {} holds the kind of source --kind names and that you can write to {}.",
                        file.display(),
                        output.display()
                    ),
                ),
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct ImportApplyReport {
    schema_version: &'static str,
    source_name: String,
    source_kind: &'static str,
    source_digest_sha256: String,
    plan_digest_sha256: String,
    output_dir: String,
    manifest_path: String,
    activation_state: &'static str,
    review_gate_count: usize,
    access: Access,
    /// The written tools that can change data, when the setting has them off.
    off: Vec<String>,
    /// The same for a reader, with the commands that change it.
    #[serde(skip)]
    setting: String,
    written: Vec<AppliedDraft>,
    skipped: Vec<SkippedDraft>,
    #[serde(flatten)]
    called: ServerAndKey,
    #[serde(skip_serializing_if = "NotImported::is_empty")]
    not_imported: NotImported,
    rollback: ImportApplyRollback,
    next_steps: Vec<String>,
}

#[derive(Debug, Serialize)]
struct AppliedDraft {
    draft_id: String,
    name: String,
    path: String,
    draft_digest_sha256: String,
    enabled: bool,
    risk_count: usize,
    review_gate_count: usize,
}

#[derive(Debug, Serialize)]
struct SkippedDraft {
    draft_id: String,
    name: String,
    reason: String,
}

#[derive(Debug, Serialize)]
struct ImportApplyRollback {
    command: String,
    files: Vec<String>,
}

async fn preview_plan_from_file(
    kind: ProtocolImportKind,
    file: &Path,
    source_name: Option<String>,
    context_integrity_profile: String,
) -> Result<ImportPlan, String> {
    let content = tokio::fs::read_to_string(file)
        .await
        .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
    let source_name = source_name.unwrap_or_else(|| default_source_name(file));
    let planner =
        ProtocolImportPlanner::new().with_context_integrity_profile(context_integrity_profile);

    match kind {
        ProtocolImportKind::OpenApi => planner
            .plan_openapi(&source_name, &content)
            .map_err(|e| format!("failed to plan OpenAPI import for {}: {e}", file.display())),
        ProtocolImportKind::Graphql => {
            let spec = parse_document::<GraphqlImportSpec>("GraphQL import spec", file, &content)?;
            planner
                .plan_graphql(&source_name, &spec)
                .map_err(|e| format!("failed to plan GraphQL import for {}: {e}", file.display()))
        }
        ProtocolImportKind::Postman => planner
            .plan_postman(&content)
            .map_err(|e| format!("failed to plan Postman import for {}: {e}", file.display())),
        ProtocolImportKind::OciMcpPackage => {
            let package =
                parse_document::<OciMcpPackageImport>("OCI MCP package metadata", file, &content)?;
            planner.plan_oci_package(&package).map_err(|e| {
                format!(
                    "failed to plan OCI MCP package import for {}: {e}",
                    file.display()
                )
            })
        }
    }
}

async fn apply_plan_from_file(
    kind: ProtocolImportKind,
    file: &Path,
    output: &Path,
    source_name: Option<String>,
    context_integrity_profile: String,
    force: bool,
    access: Access,
) -> Result<ImportApplyReport, String> {
    let named = source_name.clone();
    let plan = preview_plan_from_file(kind, file, source_name, context_integrity_profile).await?;
    let import = Import::new(
        Folder::held_to_write(&[output], output),
        named.as_deref(),
        access,
    );
    apply_plan_to_directory(&plan, output, force, import).await
}

/// A draft that gets a file, its tool, and the file's name when it is on.
type Writable<'a> = (&'a CapabilityDraft, GeneratedCapability);

/// What the undo looks for: a switch gives the file its second name.
struct WrittenFile {
    names: [String; 2],
    sha256: String,
}

/// The drafts that can be written into `output`, why the others cannot, and
/// the first of those that the gateway would not load.
fn writable_drafts<'a>(
    plan: &'a ImportPlan,
    output: &Path,
) -> (Vec<Writable<'a>>, Vec<SkippedDraft>, Option<String>) {
    let mut refused = None;
    let mut writable = Vec::new();
    let mut skipped = Vec::new();
    let mut claimed_paths = std::collections::HashSet::new();

    for draft in &plan.drafts {
        let Some(generated_yaml) = draft.generated_yaml.as_deref() else {
            skipped.push(SkippedDraft {
                draft_id: draft.id.clone(),
                name: draft.name.clone(),
                reason: format!(
                    "{} drafts do not yet have a reversible capability YAML projection",
                    source_kind_label(draft.source_kind)
                ),
            });
            continue;
        };

        let tool = GeneratedCapability {
            name: draft.name.clone(),
            yaml: generated_yaml.to_string(),
        };
        let path = output.join(format!("{}.yaml", draft.name));
        // In-batch collision: two source operations whose names slugify to the
        // same file (e.g. "Delete User" in two Postman folders) would otherwise
        // silently overwrite each other. Skip the later one with an explicit
        // reason instead of clobbering the earlier write.
        if !claimed_paths.insert(path.clone()) {
            skipped.push(SkippedDraft {
                draft_id: draft.id.clone(),
                name: draft.name.clone(),
                reason: format!(
                    "output path {} already claimed by an earlier draft in this import (slug collision); rename the source operation to disambiguate",
                    path.display()
                ),
            });
            continue;
        }
        if let Some(why) = refusal(&tool) {
            refused.get_or_insert_with(|| format!("{}: {why}", draft.name));
            skipped.push(SkippedDraft {
                draft_id: draft.id.clone(),
                name: draft.name.clone(),
                reason: why.to_string(),
            });
            continue;
        }
        writable.push((draft, tool));
    }

    (writable, skipped, refused)
}

/// Refuses when a file that [`write_draft`] would remove has only the name of
/// its tool: it may be the user's own, or a folder that cannot be removed.
fn may_replace(
    writable: &[Writable<'_>],
    output: &Path,
    import: &mut Import,
) -> Result<(), String> {
    let mut strangers = Vec::new();
    for (_, tool) in writable {
        let placed = import.place(tool);
        let others = placed.others(&tool.name).map(|file| output.join(file));
        let others = others.filter(|file| !is_free_or_holds(file, &tool.name));
        strangers.extend(others.map(|file| file.display().to_string()));
    }
    if strangers.is_empty() {
        return Ok(());
    }
    Err(format!(
        "nothing was imported: --force would remove {}, which does not hold the tool of its name; move or rename it, then import again",
        some_names(&strangers, strangers.len())
    ))
}

/// Whether nothing is at `path`, or a plain file of the tool `name`.
fn is_free_or_holds(path: &Path, name: &str) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.is_file() => std::fs::read_to_string(path)
            .ok()
            .and_then(|text| crate::yaml::from_str::<Value>(&text).ok())
            .is_some_and(|tool| tool["name"] == name),
        Ok(_) => false,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Writes one tool. With `force` it replaces what is there, so every file with
/// another name of the tool goes too. That goes last: stopped in between, the
/// older tool is still on, and never the new one unasked.
async fn write_draft(
    plan: &ImportPlan,
    (draft, tool): &Writable<'_>,
    output: &Path,
    force: bool,
    import: &mut Import,
) -> Result<WrittenFile, String> {
    let placed = import.place(tool);
    let path = output.join(&placed.file);
    let content = render_applied_draft_yaml(plan, draft, &placed.yaml);
    write_atomic(&path, &content).await?;
    for old in placed.others(&tool.name).filter(|_| force) {
        let old = output.join(old);
        if let Err(e) = tokio::fs::remove_file(&old).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("failed to remove {}: {e}", old.display()));
        }
    }
    import.wrote(&tool.name, &placed, output);
    let other = output.join(placed.other());
    Ok(WrittenFile {
        names: [path, other].map(|path| path.display().to_string()),
        sha256: crate::hashing::sha256_hex(content.as_bytes()),
    })
}

async fn apply_plan_to_directory(
    plan: &ImportPlan,
    output: &Path,
    force: bool,
    mut import: Import,
) -> Result<ImportApplyReport, String> {
    let manifest_path = output.join(manifest_file_name(plan));
    let (writable, skipped, refused) = writable_drafts(plan, output);

    if plan.drafts.is_empty() && !plan.not_imported.is_empty() {
        eprint!("{}", plan.not_imported);
        return Err("no operation of this document gave a tool".to_string());
    }
    if writable.is_empty()
        && let Some(first) = refused
    {
        return Err(format!("no draft can be applied; {first}"));
    }
    if writable.is_empty() {
        return Err(
            "import plan has no reversible capability YAML drafts to apply yet; use preview output for review evidence"
                .to_string(),
        );
    }

    import.may_write()?;
    // The write itself always replaces atomically, so this refusal is the only guard.
    if !force {
        if manifest_path.exists() {
            return Err(format!(
                "refusing to overwrite existing manifest {}; pass --force to replace it",
                manifest_path.display()
            ));
        }
        let taken = writable
            .iter()
            .filter_map(|(_, tool)| held_by(output, &tool.name));
        let taken: Vec<_> = taken
            .map(|file| output.join(file).display().to_string())
            .collect();
        if !taken.is_empty() {
            return Err(format!(
                "refusing to overwrite existing draft {}; pass --force to replace it",
                some_names(&taken, taken.len())
            ));
        }
    }

    may_replace(&writable, output, &mut import)?;

    tokio::fs::create_dir_all(output).await.map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            output.display()
        )
    })?;

    let (mut written, mut files) = (Vec::new(), Vec::new());
    for writable in writable {
        let file = write_draft(plan, &writable, output, force, &mut import).await?;
        let draft = writable.0;
        written.push(AppliedDraft {
            draft_id: draft.id.clone(),
            name: draft.name.clone(),
            path: file.names[0].clone(),
            draft_digest_sha256: draft.trust_card.draft_digest_sha256.clone(),
            enabled: draft.enabled,
            risk_count: draft.risks.len(),
            review_gate_count: draft.review_gates.len(),
        });
        files.push(file);
    }

    let rollback = rollback(&files, &manifest_path.display().to_string());
    let paths = (output, manifest_path.as_path());
    let report = build_apply_report(plan, paths, rollback, written, skipped, &import);
    let manifest_body = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize apply manifest: {e}"))?;
    write_atomic(&manifest_path, &format!("{manifest_body}\n")).await?;

    Ok(report)
}

fn build_apply_report(
    plan: &ImportPlan,
    (output, manifest_path): (&Path, &Path),
    rollback: ImportApplyRollback,
    written: Vec<AppliedDraft>,
    skipped: Vec<SkippedDraft>,
    import: &Import,
) -> ImportApplyReport {
    ImportApplyReport {
        schema_version: "protocol_import.apply_report.v1",
        source_name: plan.source.name.clone(),
        source_kind: source_kind_label(plan.source.kind),
        source_digest_sha256: plan.source_digest_sha256.clone(),
        plan_digest_sha256: plan.plan_digest_sha256.clone(),
        output_dir: output.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        activation_state: "inactive_draft_directory",
        review_gate_count: plan.review_gates.len(),
        access: import.access,
        off: import.off().to_vec(),
        setting: import.text(&super::cap_access::folder_option(output)),
        written,
        skipped,
        called: plan.called.clone(),
        not_imported: plan.not_imported.clone(),
        rollback,
        next_steps: vec![
            "Review each draft YAML and the risk gates in this manifest.".to_string(),
            "Run mcp-gateway cap validate <draft-file> after any manual edits.".to_string(),
            "Move reviewed files into a configured capability directory only after human approval."
                .to_string(),
            "Reload capabilities only after review; import apply never changes active routing."
                .to_string(),
        ],
    }
}

fn render_applied_draft_yaml(
    plan: &ImportPlan,
    draft: &CapabilityDraft,
    generated_yaml: &str,
) -> String {
    format!(
        "# mcp-gateway protocol import draft\n\
         # inactive until this file is reviewed and moved into a configured capability directory\n\
         # source: {} ({})\n\
         # plan_digest_sha256: {}\n\
         # draft_digest_sha256: {}\n\
         # review_gates: {}\n\
         # risks: {}\n\n{}",
        // The document's own text: a line break in it would end the comment.
        crate::yaml::double_quoted(&plan.source.name),
        source_kind_label(plan.source.kind),
        plan.plan_digest_sha256,
        draft.trust_card.draft_digest_sha256,
        draft.review_gates.len(),
        draft.risks.len(),
        generated_yaml
    )
}

async fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;

    mcp_gateway::config_persistence::write_atomic(
        path,
        content.as_bytes(),
        mcp_gateway::config_persistence::FileMode::Inherit,
        mcp_gateway::config_persistence::Symlink::Replace,
    )
    .map_err(|e| format!("failed to replace {}: {e}", path.display()))
}

fn manifest_file_name(plan: &ImportPlan) -> String {
    let digest = plan.plan_digest_sha256.chars().take(12).collect::<String>();
    format!("import-plan-{digest}.manifest.json")
}

/// Removes a file only while it holds what this import wrote: since then it may
/// have been edited, or a later import may have put its own there.
fn rollback(written: &[WrittenFile], manifest: &str) -> ImportApplyRollback {
    // Linux has the first program, macOS the second.
    let mut command =
        "sum() { { sha256sum || shasum -a 256; } 2>/dev/null <\"$1\" | cut -c1-64; }; \
         undo() { [ -e \"$2\" ] || return 0; now=$(sum \"$2\"); \
         if [ \"$now\" = \"$1\" ]; then rm -f -- \"$2\"; \
         elif [ -n \"$now\" ]; then echo \"kept $2: it changed after this import\"; \
         else echo \"kept $2: it cannot be read, or sha256sum and shasum are missing\"; fi; }; "
            .to_string();
    for file in written {
        for name in &file.names {
            let _ = write!(command, "undo {} {}; ", file.sha256, shell_quote(name));
        }
    }
    let _ = write!(command, "rm -f -- {}", shell_quote(manifest));
    let names = written.iter().flat_map(|file| file.names.iter().cloned());
    ImportApplyRollback {
        command,
        files: names.chain([manifest.to_string()]).collect(),
    }
}

pub(super) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn parse_document<T: DeserializeOwned>(
    label: &str,
    file: &Path,
    content: &str,
) -> Result<T, String> {
    // The YAML seam guards every caller (MIK-8639): size, depth, aliases,
    // directives, expansion, names, syntax and the memory either format would
    // take are refused before parsing.
    match crate::yaml::from_json_or_yaml(content) {
        Ok((document, _)) => Ok(document),
        Err(e) => Err(match e.json {
            Some(json_err) => format!(
                "failed to parse {label} {} as JSON or YAML: {json_err}; {}",
                file.display(),
                e.yaml
            ),
            None => format!("failed to parse {label} {}: {}", file.display(), e.yaml),
        }),
    }
}

fn default_source_name(file: &Path) -> String {
    file.file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or("import-source")
        .to_string()
}

fn print_import_plan(plan: &ImportPlan, format: OutputFormat) -> ExitCode {
    match format {
        OutputFormat::Json => return print_json(plan),
        OutputFormat::Plain => print_plain(plan),
        OutputFormat::Table => print_table(plan),
    }
    ExitCode::SUCCESS
}

fn print_apply_report(report: &ImportApplyReport, format: OutputFormat) -> ExitCode {
    match format {
        OutputFormat::Json => return print_json(report),
        OutputFormat::Plain => print_apply_plain(report),
        OutputFormat::Table => print_apply_table(report),
    }
    ExitCode::SUCCESS
}

fn print_apply_plain(report: &ImportApplyReport) {
    println!("source={}", report.source_name);
    println!("kind={}", report.source_kind);
    println!("written={}", report.written.len());
    println!("skipped={}", report.skipped.len());
    println!("activation_state={}", report.activation_state);
    println!("output_dir={}", report.output_dir);
    println!("manifest={}", report.manifest_path);
    println!("rollback={}", report.rollback.command);
    println!("access={}", report.access.value());
    println!("off={}", report.off.join(","));
    print!("{}{}", report.called, report.not_imported);
}

fn print_apply_table(report: &ImportApplyReport) {
    println!(
        "APPLIED: {} ({})  WRITTEN: {}  SKIPPED: {}  ACTIVE: no",
        report.source_name,
        report.source_kind,
        report.written.len(),
        report.skipped.len()
    );
    println!("MANIFEST: {}", report.manifest_path);
    println!("ROLLBACK: {}", report.rollback.command);
    print!("{}", report.setting);

    if !report.written.is_empty() {
        println!();
        println!("{:<28}  {:<8}  {:<5}  FILE", "DRAFT", "ENABLED", "GATES");
        println!("{}", "-".repeat(82));
        for draft in &report.written {
            println!(
                "{:<28}  {:<8}  {:<5}  {}",
                truncate(&draft.name, 28),
                draft.enabled,
                draft.review_gate_count,
                draft.path
            );
        }
    }

    if !report.skipped.is_empty() {
        println!();
        println!("Skipped drafts:");
        for draft in &report.skipped {
            println!("  {}: {}", draft.name, draft.reason);
        }
    }
    print!("{}{}", report.called, report.not_imported);
}

fn print_plain(plan: &ImportPlan) {
    println!("source={}", plan.source.name);
    println!("kind={}", source_kind_label(plan.source.kind));
    println!("drafts={}", plan.drafts.len());
    println!("review_gates={}", plan.review_gates.len());
    println!("reversible={}", plan.reversible);
    println!("plan_digest_sha256={}", plan.plan_digest_sha256);
    for draft in &plan.drafts {
        println!(
            "draft={} enabled={} risks={} gates={}",
            draft.name,
            draft.enabled,
            draft.risks.len(),
            draft.review_gates.len()
        );
    }
    print!("{}{}", plan.called, plan.not_imported);
}

fn print_table(plan: &ImportPlan) {
    println!(
        "SOURCE: {} ({})  DRAFTS: {}  GATES: {}  REVERSIBLE: {}",
        plan.source.name,
        source_kind_label(plan.source.kind),
        plan.drafts.len(),
        plan.review_gates.len(),
        plan.reversible
    );
    println!("PLAN DIGEST: {}", plan.plan_digest_sha256);
    print!("{}{}", plan.called, plan.not_imported);

    if plan.drafts.is_empty() {
        println!("No import drafts generated.");
        return;
    }

    println!();
    println!(
        "{:<28}  {:<8}  {:<10}  {:<7}  {:<5}  GATES",
        "DRAFT", "ENABLED", "PROTOCOL", "RISK", "RISKS"
    );
    println!("{}", "-".repeat(78));
    for draft in &plan.drafts {
        println!(
            "{:<28}  {:<8}  {:<10}  {:<7}  {:<5}  {}",
            truncate(&draft.name, 28),
            draft.enabled,
            truncate(&draft.route.protocol, 10),
            highest_risk_label(draft.risks.iter().map(|risk| risk.level)),
            draft.risks.len(),
            draft.review_gates.len()
        );
    }
}

fn highest_risk_label(levels: impl Iterator<Item = ImportRiskLevel>) -> String {
    levels.max().map_or_else(
        || "none".to_string(),
        |level| format!("{level:?}").to_ascii_lowercase(),
    )
}

fn source_kind_label(kind: ImportSourceKind) -> &'static str {
    match kind {
        ImportSourceKind::OpenApi => "openapi",
        ImportSourceKind::Graphql => "graphql",
        ImportSourceKind::Postman => "postman",
        ImportSourceKind::OciMcpPackage => "oci-mcp-package",
    }
}

fn print_json<T: Serialize + ?Sized>(value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => super::fail(
            super::CliExit::LocalFailure,
            &format!("failed to serialize JSON: {e}"),
            "Rerun with --format table, and report this as a bug.",
        ),
    }
}

fn truncate(value: &str, max_len: usize) -> String {
    crate::truncate::truncate(
        value,
        crate::truncate::Budget::Chars(max_len),
        "...",
        crate::truncate::Suffix::Within,
    )
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "protocol_import_tests.rs"]
mod tests;
#[cfg(tp2)]
#[cfg(all(test, windows))]
#[path = "protocol_import_winacl_tests.rs"]
mod winacl_tests;
