// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The client config's backup, the check that the written entry is the planned one, and the rollback that restores
//! a backup. Moved from `mod.rs` for the file-size ceiling.

use std::path::{Path, PathBuf};

use serde_json::Value;

pub(super) const BACKUP_MARKER: &str = ".mcp-gateway.bak.";

pub(super) fn create_backup(path: &Path) -> Result<Option<PathBuf>, String> {
    if !path.exists() {
        return Ok(None);
    }

    let parent = path.parent().unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("Cannot determine file name for {}", path.display()))?
        .to_string_lossy();
    let timestamp = crate::clock::utc_now()
        .map_err(|e| format!("System clock error while creating backup: {e}"))?
        .timestamp_nanos_opt()
        .ok_or_else(|| "System clock is past 2262: cannot stamp the backup".to_owned())?;
    let backup_path = parent.join(format!("{file_name}{BACKUP_MARKER}{timestamp}"));

    // Keeps the config's access: a plain copy on Windows takes the folder's.
    mcp_gateway::config_persistence::copy_keeping_access(path, &backup_path).map_err(|e| {
        format!(
            "Cannot create backup {} from {}: {e}",
            backup_path.display(),
            path.display()
        )
    })?;

    Ok(Some(backup_path))
}

pub(super) fn verify_gateway_entry(
    path: &Path,
    servers_key: &str,
    entry_name: &str,
    entry: &Value,
) -> Result<(), String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Cannot verify {}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&content)
        .map_err(|e| format!("Cannot parse {} after write: {e}", path.display()))?;
    let actual = doc
        .get(servers_key)
        .and_then(|servers| servers.get(entry_name))
        .ok_or_else(|| {
            format!(
                "Verification failed: '{}.{}' missing from {}",
                servers_key,
                entry_name,
                path.display()
            )
        })?;

    if actual == entry {
        Ok(())
    } else {
        Err(format!(
            "Verification failed: '{}.{}' in {} does not match planned entry",
            servers_key,
            entry_name,
            path.display()
        ))
    }
}

pub fn rollback_client_config(backup_path: &Path) -> Result<PathBuf, String> {
    let original_path = original_path_from_backup(backup_path)?;
    let bytes = std::fs::read(backup_path)
        .map_err(|e| format!("Cannot read backup {}: {e}", backup_path.display()))?;

    if let Some(parent) = original_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }

    // 0600 from creation, then rename, as the merge writes it (F18 W4).
    let text = String::from_utf8(bytes).map_err(|_| {
        format!(
            "Backup {} is not UTF-8; refusing to restore it",
            backup_path.display()
        )
    })?;
    mcp_gateway::config_persistence::write_text_atomic(&original_path, &text)?;

    Ok(original_path)
}

pub(super) fn original_path_from_backup(backup_path: &Path) -> Result<PathBuf, String> {
    let file_name = backup_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("Invalid backup file name: {}", backup_path.display()))?;
    let (original_name, _) = file_name.rsplit_once(BACKUP_MARKER).ok_or_else(|| {
        format!(
            "Backup file name must contain '{BACKUP_MARKER}': {}",
            backup_path.display()
        )
    })?;

    if original_name.is_empty() {
        return Err(format!(
            "Backup file name has empty original path: {}",
            backup_path.display()
        ));
    }

    Ok(backup_path.with_file_name(original_name))
}
