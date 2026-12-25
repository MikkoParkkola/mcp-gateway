// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Keys and teams of `LiteLLM`, out of a database dump.
//!
//! `LiteLLM_VerificationToken.token` is the SHA-256 of the key, so a person
//! keeps the key they have. Which servers a key reaches
//! (`get_allowed_mcp_servers`): the key's set and the team's set, both when
//! both are set, else the one that is; plus servers open to every key. A set
//! is the servers, access groups and tool permissions of an object
//! permission; `no-mcp-servers` empties it, and a team's
//! `all-proxy-mcpservers` fills it. Tools (`mcp_tool_permissions`): a list of
//! names for a server, `*` for all, an empty list for none, no entry for no
//! limit; key and team lists both hold.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::dump::{self, Tables};
use super::litellm::Known;
use super::{Source, floor_u32, per_day, rfc3339};
use crate::expr::Expr;
use crate::model::{Fate, OldGateway, Person, Proof};
use crate::obj::{empty, number, truth};

/// The servers and tools one object permission grants.
#[derive(Clone, Default)]
struct Grant {
    servers: BTreeSet<String>,
    tools: BTreeMap<String, Expr>,
    /// `no-mcp-servers`: nothing, whatever else is said.
    nothing: bool,
    /// Something in it this crate does not know: trust none of it.
    unknown: Option<String>,
}

/// Columns of a key that limit it in a way tool rules here cannot.
const LIMITS: &[&str] = &["allowed_ips", "policies"];

pub fn read(
    source: &Source<'_>,
    old: &mut OldGateway,
    known: &Known,
    tables: &Tables,
    general: &Value,
) -> Result<bool, String> {
    let Some(keys) = tables.get("LiteLLM_VerificationToken") else {
        return Ok(false);
    };
    let by = |table: &str, id: &str| -> BTreeMap<String, Value> {
        tables
            .get(table)
            .into_iter()
            .flatten()
            .filter_map(|r| Some((r.get(id)?.as_str()?.to_owned(), r.clone())))
            .collect()
    };
    let mut sizes = BTreeMap::new();
    for team in keys.iter().filter_map(|k| text(k, "team_id")) {
        *sizes.entry(team.to_owned()).or_insert(0) += 1;
    }
    let ctx = Ctx {
        known,
        permissions: by("LiteLLM_ObjectPermissionTable", "object_permission_id"),
        teams: by("LiteLLM_TeamTable", "team_id"),
        budgets: by("LiteLLM_BudgetTable", "budget_id"),
        need_key: general
            .get("require_key_mcp_access_defined")
            .and_then(truth)
            == Some(true),
        sizes,
    };
    for (i, row) in keys.iter().enumerate() {
        ctx.key(source, old, row, i)?;
    }
    Ok(true)
}

struct Ctx<'a> {
    known: &'a Known,
    permissions: BTreeMap<String, Value>,
    teams: BTreeMap<String, Value>,
    budgets: BTreeMap<String, Value>,
    need_key: bool,
    /// How many keys each team has.
    sizes: BTreeMap<String, u32>,
}

fn text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

impl Ctx<'_> {
    #[allow(
        clippy::too_many_lines,
        reason = "one entry of the old file, field by field"
    )]
    fn key(
        &self,
        source: &Source<'_>,
        old: &mut OldGateway,
        row: &Value,
        i: usize,
    ) -> Result<(), String> {
        let name =
            text(row, "key_alias").map_or_else(|| format!("litellm-key-{}", i + 1), str::to_owned);
        let at = format!("LiteLLM_VerificationToken, row {}", i + 1);
        let gone = |old: &mut OldGateway, why: &str| {
            old.note(
                Fate::NotCarried,
                format!("key {name:?} ({at})"),
                why,
                "nothing, or give the person a new key",
            );
        };
        // The dashboard makes itself keys; they are nobody's.
        if text(row, "team_id") == Some("litellm-dashboard") {
            return Ok(());
        }
        if row.get("blocked").and_then(truth) == Some(true) {
            gone(old, "it was blocked");
            return Ok(());
        }
        if text(row, "expires").is_some_and(|e| source.ended(e)) {
            gone(old, "it has ended");
            return Ok(());
        }
        let team = text(row, "team_id");
        let team_row = team.and_then(|t| self.teams.get(t));
        if team.is_some() && team_row.is_none() {
            old.rules_left += 1;
            gone(
                old,
                "its team is not in the dump, so its limits are unknown",
            );
            return Ok(());
        }
        if team_row.is_some_and(|t| t.get("blocked").and_then(truth) == Some(true)) {
            gone(old, "its team was blocked");
            return Ok(());
        }
        let token = text(row, "token").unwrap_or_default();
        let proof = if token.len() == 64
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Proof::KeyDigest(token.to_owned())
        } else {
            Proof::NeedsNewKey("the dump does not hold the digest of its key".to_owned())
        };
        let mut person = Person::new(name.clone(), proof);
        person.at.clone_from(&at);
        let mut blocked_by = Vec::new();
        for limit in LIMITS {
            if !dump::list(row.get(*limit))?.is_empty() {
                blocked_by.push(*limit);
            }
        }
        let routes = dump::list(row.get("allowed_routes"))?;
        if !routes.is_empty()
            && !routes
                .iter()
                .any(|r| r.contains("mcp") || r == "*" || r == "llm_api_routes")
        {
            blocked_by.push("allowed_routes");
        }
        if !dump::list(row.get("access_group_ids"))?.is_empty() {
            old.note(
                Fate::Stricter,
                format!("key {name:?} ({at}), access_group_ids"),
                "servers it reached only through these groups are left out",
                "add the servers to its `backends`",
            );
        }
        for who in ["agent_id", "organization_id", "project_id", "end_user_id"] {
            if text(row, who).is_some() {
                blocked_by.push(who);
            }
        }
        let own = self.grant(row, false)?;
        let shared = team_row
            .map(|t| self.grant(t, true))
            .transpose()?
            .unwrap_or_default();
        for grant in [&own, &shared] {
            if grant.unknown.is_some() {
                blocked_by.push("an object permission this version does not know");
            }
        }
        if !blocked_by.is_empty() {
            old.rules_left += 1;
            old.note(
                Fate::NotCarried,
                format!("key {name:?} ({at})"),
                format!(
                    "it is limited by {}, which rules here cannot say, so it gets no server",
                    blocked_by.join(", ")
                ),
                "add it under auth.api_keys yourself with the servers it may use",
            );
            return Ok(());
        }
        for (server, rule) in self.reach(&own, &shared) {
            person.grant(&server, rule);
        }
        limits(
            old,
            row,
            team_row.map(|t| {
                (
                    t,
                    self.sizes
                        .get(team.unwrap_or_default())
                        .copied()
                        .unwrap_or(1),
                )
            }),
            &self.budgets,
            &mut person,
        );
        old.people.push(person);
        Ok(())
    }

    fn reach(&self, own: &Grant, team: &Grant) -> BTreeMap<String, Expr> {
        let mut servers = if own.nothing || team.nothing {
            BTreeSet::new()
        } else if team.servers.is_empty() {
            own.servers.clone()
        } else if own.servers.is_empty() {
            if self.need_key {
                BTreeSet::new()
            } else {
                team.servers.clone()
            }
        } else {
            own.servers.intersection(&team.servers).cloned().collect()
        };
        if !own.nothing {
            servers.extend(self.known.every_key.iter().cloned());
        }
        servers
            .into_iter()
            .map(|s| {
                let of = |g: &Grant| g.tools.get(&s).cloned().unwrap_or(Expr::Always);
                let rule = Expr::all([of(own), of(team)]);
                (s, rule)
            })
            .collect()
    }

    /// What the object permission of `row` grants.
    fn grant(&self, row: &Value, team: bool) -> Result<Grant, String> {
        let mut out = Grant::default();
        let inline = dump::json(row.get("object_permission"))?;
        let permission = match text(row, "object_permission_id") {
            Some(id) => {
                let Some(p) = self.permissions.get(id) else {
                    out.unknown = Some(id.to_owned());
                    return Ok(out);
                };
                p.clone()
            }
            None => inline,
        };
        if permission.is_null() {
            return Ok(out);
        }
        for name in dump::list(permission.get("mcp_servers"))? {
            match name.as_str() {
                "no-mcp-servers" => out.nothing = true,
                "all-proxy-mcpservers" if team => {
                    out.servers.extend(self.known.all.iter().cloned());
                }
                _ => out
                    .servers
                    .extend(self.known.names.get(&name).into_iter().flatten().cloned()),
            }
        }
        for group in dump::list(permission.get("mcp_access_groups"))? {
            out.servers
                .extend(self.known.groups.get(&group).into_iter().flatten().cloned());
        }
        if !dump::list(permission.get("mcp_toolsets"))?.is_empty() {
            out.unknown = Some("mcp_toolsets".to_owned());
        }
        for (name, tools) in dump::json(permission.get("mcp_tool_permissions"))?
            .as_object()
            .into_iter()
            .flatten()
        {
            let list = dump::list(Some(tools))?;
            let rule = if list.iter().any(|t| t == "*") {
                Expr::Always
            } else {
                Expr::names(list.iter().flat_map(|t| {
                    [
                        Some(t.clone()),
                        t.strip_prefix(&format!("{name}-")).map(str::to_owned),
                    ]
                    .into_iter()
                    .flatten()
                }))
            };
            for id in self.known.names.get(name).into_iter().flatten() {
                out.servers.insert(id.clone());
                let had = out.tools.remove(id).unwrap_or(Expr::Always);
                out.tools.insert(id.clone(), Expr::all([had, rule.clone()]));
            }
        }
        Ok(out)
    }
}

fn limits(
    old: &mut OldGateway,
    row: &Value,
    team: Option<(&Value, u32)>,
    budgets: &BTreeMap<String, Value>,
    person: &mut Person,
) {
    if let Some(end) = text(row, "expires") {
        person.expires_at = rfc3339(end);
    }
    let budget_row = text(row, "budget_id").and_then(|id| budgets.get(id));
    let rpm = |r: &Value| r.get("rpm_limit").and_then(number);
    // A team shares its limit; an equal part each keeps the sum.
    let (team, size) = team.map_or((None, 1), |(t, n)| (Some(t), n.max(1)));
    let share = team.and_then(rpm).map(|all| all / f64::from(size));
    let slowest = [rpm(row), budget_row.and_then(rpm), share]
        .into_iter()
        .flatten()
        .reduce(f64::min);
    person.per_minute = slowest.map(floor_u32);
    if share.is_some_and(|s| s >= 1.0) && size > 1 {
        old.note(
            Fate::Stricter,
            format!("the team limit of calls a minute on key {:?}", person.name),
            format!("the team shared it; here each of its {size} keys gets an equal part"),
            "raise rate_limit on the keys that need more",
        );
    }
    for r in [Some(row), budget_row, team].into_iter().flatten() {
        if let Some(max) = r.get("max_budget").and_then(number) {
            let daily = text(r, "budget_duration").and_then(|p| per_day(max, p));
            match daily {
                Some(d) if !old.prices.is_empty() => {
                    person.per_day_usd = Some(person.per_day_usd.map_or(d, |had| had.min(d)));
                }
                _ => old.note(
                    Fate::ByDesign,
                    format!("the budget of key {:?}", person.name),
                    "it limits what the key spends on models, which mcp-gateway neither calls nor pays",
                    "keep it in LiteLLM; for tools that cost money, set cost_governance here",
                ),
            }
        }
    }
    for (column, what) in [
        ("tpm_limit", "tokens a minute"),
        ("max_parallel_requests", "calls at once"),
        ("model_max_budget", "budgets per model"),
        ("tpd_limit", "tokens a day"),
    ] {
        if row
            .get(column)
            .is_some_and(|v| !empty(v) && v.as_str() != Some("{}"))
        {
            old.note(
                if column == "max_parallel_requests" {
                    Fate::NotCarried
                } else {
                    Fate::ByDesign
                },
                format!("{what} of key {:?}", person.name),
                "a limit on model calls",
                "keep it in LiteLLM",
            );
        }
    }
}
