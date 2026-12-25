// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Counts what is carried from many configurations, one line of JSON for each:
//!
//! `cargo run -p gateway-migrate --example carried -- litellm FILE_OR_FOLDER...`
//!
//! Every argument is one old gateway. Variables the files name are taken as set, each to its own made-up value, so
//! the numbers say what the move can carry and not what this machine has set. `leaks` counts those values, and the
//! text `SECRET-MARKER` a collector puts in place of a secret, wherever they show up in the report or the new config.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use gateway_migrate::model::Product;
use gateway_migrate::plan::{Given, plan};
use gateway_migrate::read::{File, Source, read};
use gateway_migrate::values::Secret;
use gateway_migrate::{report, yaml_edit};
use serde_json::{Value, json};

#[path = "../../../src/yaml/mod.rs"]
#[allow(warnings, clippy::all, clippy::pedantic)]
mod yaml;

const MARKER: &str = "SECRET-MARKER";

fn parse(text: &str) -> Result<Value, String> {
    yaml::from_str(text).map_err(|e| e.to_string())
}

fn files(path: &Path, top: &Path, out: &mut Vec<File>) -> std::io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            files(&entry?.path(), top, out)?;
        }
    } else {
        let name = path.strip_prefix(top).unwrap_or(path).display().to_string();
        out.push(File {
            name,
            text: std::fs::read_to_string(path)?,
        });
    }
    Ok(())
}

fn one(product: Product, path: &Path, out_dir: Option<&str>) -> Result<Value, String> {
    let mut texts = Vec::new();
    let top = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    files(path, top, &mut texts).map_err(|e| e.to_string())?;
    texts.sort_by(|a, b| a.name.cmp(&b.name));
    let made_up = RefCell::new(BTreeSet::new());
    let env = |name: &str| {
        // What this process does have is used, and must not show up either.
        if let Ok(value) = std::env::var(name) {
            made_up.borrow_mut().insert(value.clone());
            return Some(Secret::new(value));
        }
        let digest = Secret::new(name).digest();
        let value = if name.starts_with("MCP_KEY_") {
            format!("sha256:{digest}")
        } else {
            format!("madeup{}", &digest[..24])
        };
        made_up.borrow_mut().insert(value.clone());
        Some(Secret::new(value))
    };
    let old = read(
        product,
        &Source {
            files: &texts,
            parse: &parse,
            env: &env,
            now: "2026-12-25T00:00:00Z",
        },
    )?;
    let plan = plan(
        &old,
        &Value::Null,
        &Given {
            env: &env,
            provider: Some(("https://id.example.com".to_owned(), "mcp".to_owned())),
            existing_reach_all: false,
            env_files: Vec::new(),
        },
    );
    let yaml = yaml_edit::edit("", &plan.delta, &parse)?;
    let mut shown = report::text(&old, &plan);
    let data = report::json(&old, &plan);
    shown += &data.to_string();
    shown += &yaml;
    let leaks = usize::from(shown.contains(MARKER))
        + made_up
            .borrow()
            .iter()
            .filter(|v| shown.contains(v.as_str()) && !v.starts_with("sha256:"))
            .count();
    if let Some(dir) = out_dir {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        std::fs::write(format!("{dir}/{name}.gateway.yaml"), &yaml).map_err(|e| e.to_string())?;
        std::fs::write(
            format!("{dir}/{name}.report.txt"),
            report::text(&old, &plan),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(json!({
        "config": path.display().to_string(), "servers": data["servers"], "rules": data["rules"],
        "people": old.people.len(), "gained": plan.gained.len(), "leaks": leaks,
        "notes": data["notes"],
    }))
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(product) = args.next().and_then(|p| Product::from_id(&p)) else {
        eprintln!("name a gateway and its configurations");
        return ExitCode::from(2);
    };
    let out_dir = std::env::var("CARRIED_OUT").ok();
    for path in args {
        let line = one(product, Path::new(&path), out_dir.as_deref())
            .unwrap_or_else(|e| json!({ "config": path, "stopped": e }));
        println!("{line}");
    }
    ExitCode::SUCCESS
}
