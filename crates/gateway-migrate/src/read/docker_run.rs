// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `docker run` command Docker MCP Gateway starts a server with, and its
//! `{{name|filter}}` expressions (`pkg/gateway/clientpool.go` `argsAndEnv`
//! and `baseArgs`, `pkg/eval`).

use serde_json::Value;

use crate::model::{Fate, OldGateway, Server, Transport};
use crate::obj::Obj;
use crate::values::{Refs, Template, literal, read as value};

/// The value of `text` with its `{{...}}` parts looked up in `config`.
/// `Err` names a filter this crate does not know.
pub fn evaluate(text: &str, config: &Value) -> Result<Vec<String>, String> {
    if !text.contains("{{") {
        return Ok(vec![text.to_owned()]);
    }
    if let Some(inner) = text.strip_prefix("{{").and_then(|t| t.strip_suffix("}}"))
        && !inner.contains("{{")
    {
        return term(inner, config);
    }
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, tail)) = rest.split_once("{{") {
        out.push_str(before);
        let (inner, after) = tail
            .split_once("}}")
            .ok_or_else(|| "an unfinished {{".to_owned())?;
        out.push_str(&term(inner, config)?.join(" "));
        rest = after;
    }
    out.push_str(rest);
    Ok(vec![out])
}

fn term(inner: &str, config: &Value) -> Result<Vec<String>, String> {
    let mut parts = inner.split('|');
    let path = parts.next().unwrap_or_default();
    let found = path
        .split('.')
        .try_fold(config, |at, key| at.get(key.trim()));
    let mut values = match found {
        None | Some(Value::Null) => vec![String::new()],
        Some(Value::Array(items)) => items.iter().map(plain).collect(),
        Some(other) => vec![plain(other)],
    };
    for filter in parts {
        match filter.trim() {
            "volume" => values = values.iter().map(|v| format!("{v}:{v}")).collect(),
            "volume-target" | "into" => {}
            "first" => values.truncate(1),
            "last" => values = values.pop().into_iter().collect(),
            other => return Err(format!("the filter {other:?}")),
        }
    }
    values.retain(|v| !v.is_empty() && v != ":");
    Ok(values)
}

fn plain(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_owned)
}

/// The server a catalog entry stands for, as the gateway would start it.
/// `Err` is why it cannot stand here.
pub fn server(
    old: &mut OldGateway,
    name: &str,
    spec: &Obj<'_>,
    config: &Value,
    at: &str,
) -> Result<Server, String> {
    spec.skip(&[
        "name",
        "title",
        "icon",
        "readme",
        "longLived",
        "metadata",
        "config",
        "prefix",
        "ref",
        "dateAdded",
        "toolsUrl",
        "source",
        "upstream",
        "prompts",
        "resources",
        "policy",
        "about",
    ]);
    let kind = spec.str("type").unwrap_or("server");
    if kind == "poci" {
        return Err(
            "its tools are single container runs, not an MCP server; the old gateway played the server"
                .to_owned(),
        );
    }
    let remote = spec.get("remote").and_then(Obj::new);
    let url = remote
        .as_ref()
        .and_then(|r| r.first(&["url"]))
        .or_else(|| spec.get("sseEndpoint"))
        .and_then(Value::as_str);
    let mut server = if let Some(url) = url {
        let sse = remote
            .as_ref()
            .is_none_or(|r| r.str("transport_type") == Some("sse"));
        let mut s = Server::new(
            name,
            name,
            Transport::Http {
                url: value("url", url, Refs::Shell),
                streamable: Some(!sse),
            },
        );
        if let Some(Value::Object(headers)) = remote.as_ref().and_then(|r| r.get("headers")) {
            for (k, v) in headers {
                s.headers.insert(
                    k.clone(),
                    value(k, v.as_str().unwrap_or_default(), Refs::Shell),
                );
            }
        }
        spec.skip(&["image", "command", "volumes", "user"]);
        s.oauth = spec.get("oauth").map(|_| crate::model::OAuth::default());
        spec.skip(&[
            "secrets",
            "env",
            "disableNetwork",
            "allowHosts",
            "extraHosts",
        ]);
        s
    } else {
        container(old, name, spec, config, at)?
    };
    spec.str("description")
        .unwrap_or_default()
        .clone_into(&mut server.description);
    server.tools = spec
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("name").and_then(Value::as_str).or_else(|| t.as_str()))
        .map(str::to_owned)
        .collect();
    let unread = spec.unread();
    if !unread.is_empty() {
        server.keep_off.push(format!(
            "its entry has settings this version does not know: {}",
            unread.join(", ")
        ));
    }
    Ok(server)
}

/// Name and variable of each secret of an entry.
fn secrets(spec: &Obj<'_>) -> Vec<(String, String)> {
    spec.get("secrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| {
            Some((
                s.get("name")?.as_str()?.to_owned(),
                s.get("env")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

fn container(
    old: &mut OldGateway,
    name: &str,
    spec: &Obj<'_>,
    config: &Value,
    at: &str,
) -> Result<Server, String> {
    let image = spec
        .str("image")
        .filter(|i| !i.is_empty())
        .ok_or("its entry names neither an image nor an address")?;
    let known = |r: Result<Vec<String>, String>| {
        r.map_err(|f| format!("its entry uses {f}, which this version does not know"))
    };
    let mut argv: Vec<Template> = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--init",
        "--security-opt",
        "no-new-privileges",
        "--cpus",
        "1",
        "--memory",
        "2Gb",
    ]
    .into_iter()
    .map(Template::text)
    .collect();
    if spec.bool("disableNetwork") == Some(true) {
        argv.extend(["--network", "none"].map(Template::text));
    }
    let hosts =
        crate::obj::texts(spec.get("allowHosts").unwrap_or(&Value::Null)).unwrap_or_default();
    let mut server = Server::new(
        name,
        name,
        Transport::Stdio {
            argv: Vec::new(),
            cwd: None,
        },
    );
    for (_, env) in secrets(spec) {
        argv.extend(["-e", &env].map(Template::text));
        server.env.insert(env.clone(), Template::var(env));
    }
    for entry in spec
        .get("env")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(key), Some(raw)) = (
            entry.get("name").and_then(Value::as_str),
            entry.get("value").map(plain),
        ) else {
            continue;
        };
        let text = known(evaluate(&raw, config))?.join(" ");
        if text.is_empty() {
            continue;
        }
        let refs = if raw.contains("{{") {
            Refs::Literal
        } else {
            Refs::Shell
        };
        argv.extend(["-e", key].map(Template::text));
        server.env.insert(key.to_owned(), value(key, &text, refs));
    }
    let listed =
        |key: &str| crate::obj::texts(spec.get(key).unwrap_or(&Value::Null)).unwrap_or_default();
    for volume in listed("volumes") {
        for mount in known(evaluate(&volume, config))? {
            if !mount.is_empty() && !mount.starts_with('-') {
                argv.extend([Template::text("-v"), Template::text(mount)]);
            }
        }
    }
    if let Some(user) = spec.str("user") {
        for user in known(evaluate(user, config))? {
            argv.extend([Template::text("-u"), Template::text(user)]);
        }
    }
    for host in listed("extraHosts") {
        argv.extend([Template::text("--add-host"), Template::text(host)]);
    }
    argv.push(Template::text(image));
    for word in listed("command") {
        for word in known(evaluate(&word, config))? {
            argv.push(literal("argument", &word));
        }
    }
    if !hosts.is_empty() {
        old.note(
            Fate::NeedsYou,
            format!("server {name:?} ({at})"),
            format!(
                "the old gateway could hold it to these hosts: {}",
                hosts.join(", ")
            ),
            "if you relied on --block-network, give the container a network that allows only these",
        );
    }
    server.transport = Transport::Stdio { argv, cwd: None };
    Ok(server)
}
