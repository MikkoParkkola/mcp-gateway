// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap access`: which imported APIs may change data, and the switch.

use std::path::Path;
use std::process::ExitCode;

use super::{CliExit, fail};
use crate::capability::{Access, Folder, NoSwitch, several};
use crate::cli::stdout::println;
use crate::cli_support::shown;

/// The option that names `folder` in a printed command, if it needs one.
pub(super) fn folder_option(folder: &Path) -> String {
    if folder == Path::new("capabilities") {
        return String::new();
    }
    let folder = super::protocol_import::shell_quote(&folder.display().to_string());
    format!(" --directory {folder}")
}

/// Lists the imports in `directory`, or gives one of them another setting.
pub(super) fn cap_access(change: Option<(String, Access)>, directory: &Path) -> ExitCode {
    if !directory.is_dir() {
        let place = shown(&directory.display().to_string()).to_string();
        return fail(
            CliExit::LocalFailure,
            &format!("there is no folder {place}"),
            &format!(
                "Create {place}, or name the folder of your capability files with --directory."
            ),
        );
    }
    let folder = Folder::read(&[directory]);
    match change {
        Some((name, access)) => switch(&folder, &name, access),
        None => {
            list(&folder);
            ExitCode::SUCCESS
        }
    }
}

fn list(folder: &Folder) {
    let imports = folder.imports();
    let widest = |text: fn(&crate::capability::Listed) -> &str| {
        let widths = imports.iter().map(|import| text(import).chars().count());
        widths.max().unwrap_or_default()
    };
    let name = widest(|import| &import.entry.name);
    let address = widest(|import| &import.entry.address);
    for import in &imports {
        // The file is the user's to edit, so its text is shown with care.
        let row = format!(
            "{:<name$}  {:<address$}  {:<14}  {} on, {} off",
            import.entry.name,
            import.entry.address,
            import.access.words(),
            import.on,
            import.off
        );
        println!("{}", shown(&row));
    }
    if imports.is_empty() {
        println!("No file here names an import.");
    }
    for note in folder.notes() {
        println!("{}", shown(&note));
    }
}

fn unknown(folder: &Folder, name: &str) -> ExitCode {
    let known: Vec<_> = folder.imports().into_iter().map(|i| i.entry.name).collect();
    let known = if known.is_empty() {
        "No file here names an import.".to_string()
    } else {
        format!("The imports here: {}", known.join(", "))
    };
    fail(
        CliExit::LocalFailure,
        &format!("no import here is named {}", shown(name)),
        &shown(&known).to_string(),
    )
}

fn switch(folder: &Folder, name: &str, access: Access) -> ExitCode {
    let switched = match folder.switch(name, access) {
        Ok(switched) => switched,
        Err(NoSwitch::Unknown) => return unknown(folder, name),
        Err(NoSwitch::Several(places)) => {
            for place in &places {
                println!("{}", shown(place));
            }
            let [what, remedy] = several(&shown(name).to_string(), places.len(), access);
            return fail(CliExit::LocalFailure, &what, &remedy);
        }
    };
    for line in switched.text(name, access).lines() {
        println!("{}", shown(line));
    }
    if access == Access::ReadOnly
        && let Some(line) = folder.without_a_name()
    {
        println!("{line}");
    }
    if let Some(line) = folder.unread() {
        println!("{}", shown(&line));
    }
    if switched.complete(access) {
        return ExitCode::SUCCESS;
    }
    fail(
        CliExit::LocalFailure,
        "not every tool is known to be switched",
        "The files and folders this is about are listed above.",
    )
}
