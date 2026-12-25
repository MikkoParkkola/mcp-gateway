// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `gateway_execute` with a `program`, a `kit` or a `job` (ADR-031).

use serde_json::{Value, json};

use super::scoped_backends::Unscoped;
use super::search::asking;
use super::{MetaMcp, MetaMcpCallerContext};
use crate::error::rpc_codes::INVALID_PARAMS;
use crate::gateway::meta_mcp_helpers::parse_tool_arguments;
use crate::gateway::programs::{Ask, Kit, Programs, kit_shape};
use crate::gateway::search_disclosure::{SearchDetail, SearchDisclosure, schema_signature};
use crate::protocol::Tool;
use crate::{Error, Result};

/// The `gateway_execute` members that run a program.
const MEMBERS: [&str; 3] = ["program", "kit", "job"];

fn refuse(message: impl Into<String>) -> Error {
    Error::json_rpc(INVALID_PARAMS, message.into())
}

/// Whether `arguments` ask for a program rather than one call or a chain.
pub(super) fn asks_for_program(arguments: &Value) -> bool {
    MEMBERS.iter().any(|name| arguments.get(name).is_some())
}

impl MetaMcp {
    pub(crate) fn programs(&self) -> Option<&Programs> {
        self.programs.as_deref()
    }

    /// Run what `args` ask for. Every call it makes is judged on its own, as
    /// this caller's; here only the shape of the request is.
    pub(super) async fn run_program(
        &self,
        args: &Value,
        session_id: Option<&str>,
        caller: &MetaMcpCallerContext<'_>,
    ) -> Result<Value> {
        let programs = asking(
            caller,
            self.programs().ok_or_else(|| {
                refuse(
                    "Programs are off on this gateway (code_mode.programs); use `tool` or `chain`",
                )
            }),
        )?;
        let given: Vec<&str> = MEMBERS
            .into_iter()
            .chain(["tool", "chain"])
            .filter(|name| args.get(name).is_some())
            .collect();
        if given.len() > 1 {
            let message = format!("Give only one of: {}", given.join(", "));
            return asking(caller, Err(refuse(message)));
        }
        // A signed caller vouches for each call with a nonce of its own, and
        // the gateway mints none on its behalf.
        if self.requires_call_nonce() {
            let message = "This gateway requires each call to be signed; a program cannot sign";
            return asking(caller, Err(refuse(message)));
        }
        let text = |name: &str| args.get(name).and_then(Value::as_str);
        let (kit, arguments) = if let Some(job) = text("job") {
            let found = programs
                .kits
                .for_job(job)
                .filter(|(kit, _)| self.kit_fits(kit, session_id, caller));
            let (kit, arguments) = asking(
                caller,
                found.ok_or_else(|| refuse("No kit does this whole job")),
            )?;
            (Some(kit), arguments)
        } else {
            let arguments = asking(caller, parse_tool_arguments(args))?;
            let kit = match text("kit") {
                Some(name) => {
                    let found = programs.kits.get(name);
                    let found = found.filter(|kit| self.kit_fits(kit, session_id, caller));
                    let missing = || refuse(format!("No kit '{name}' for you here"));
                    Some(asking(caller, found.ok_or_else(missing))?)
                }
                None => None,
            };
            (kit, arguments)
        };
        let program = kit
            .map(|kit| kit.program.as_str())
            .or_else(|| text("program"));
        let program = asking(
            caller,
            program.ok_or_else(|| refuse("`program` must be the program's text")),
        )?;
        let anonymous = String::new();
        let caller_key = caller.caller_key.unwrap_or(&anonymous);
        programs
            .run(Ask {
                program,
                arguments,
                meta: args.get("_meta"),
                caller: caller_key,
                idempotency_key: caller.retry.idempotency_key.as_deref(),
                input_responses: caller.retry.input_responses.clone(),
                request_state: caller.retry.request_state.as_deref(),
                kit: kit.map(|kit| kit.name.as_str()),
            })
            .await
    }

    /// Whether this caller can see every tool `kit` uses, each still in the
    /// shape the kit was tested on. A tool whose shape is not known yet is
    /// let through: its call is judged anyway.
    fn kit_fits(
        &self,
        kit: &Kit,
        session_id: Option<&str>,
        caller: &MetaMcpCallerContext<'_>,
    ) -> bool {
        use super::visible::Visibility;
        kit.tools.iter().all(|used| {
            let Some((server, tool)) = used.tool.split_once(':') else {
                return false;
            };
            if self.tool_visible_to(server, tool, caller.scope(), session_id) != Visibility::Visible
            {
                return false;
            }
            let Some(tested) = &used.shape else {
                return true;
            };
            self.known_tool(server, tool)
                .is_none_or(|now| kit_shape(&now) == *tested)
        })
    }

    fn known_tool(&self, server: &str, tool: &str) -> Option<Tool> {
        if let Some(capabilities) = self.get_capabilities()
            && capabilities.name == server
        {
            return capabilities.get(tool).map(|c| c.to_mcp_tool());
        }
        self.registry()
            .get_for(Unscoped::Visibility, server)?
            .get_cached_tool(tool)
    }

    /// With programs on, a search that names no `detail` answers with what a
    /// program needs: each tool's arguments and, where declared, its result.
    pub(super) fn lists_signatures(&self, args: &Value, disclosure: &mut SearchDisclosure) -> bool {
        let named = ["detail", "include_schema"]
            .iter()
            .any(|name| args.get(name).is_some_and(|v| !v.is_null()));
        if named || self.programs.is_none() {
            return false;
        }
        disclosure.detail = SearchDetail::L1;
        true
    }

    /// Leave each match its name, purpose, signature and declared result.
    pub(super) fn trim_to_signatures(&self, matches: &mut Vec<Value>) {
        // As the shortest tier does: a tool that cannot be called is not shown.
        matches.retain(|m| m.get("status").is_none());
        for one in matches {
            let declared = one["tool"]
                .as_str()
                .and_then(|name| name.split_once(':'))
                .and_then(|(server, tool)| self.known_tool(server, tool))
                .and_then(|tool| tool.output_schema);
            let Some(one) = one.as_object_mut() else {
                continue;
            };
            for extra in ["when_to_use", "required", "score"] {
                one.remove(extra);
            }
            if let Some(schema) = declared {
                one.insert("returns".to_owned(), json!(schema_signature(&schema)));
            }
        }
    }

    /// Put the kits that fit `query` and this caller at the front of a
    /// `gateway_search` answer.
    pub(super) fn add_kits_to(
        &self,
        out: &mut Value,
        query: &str,
        session_id: Option<&str>,
        caller: &MetaMcpCallerContext<'_>,
    ) {
        let Some(programs) = self.programs() else {
            return;
        };
        let kits: Vec<Value> = programs
            .kits
            .matching(query)
            .into_iter()
            .filter(|kit| self.kit_fits(kit, session_id, caller))
            .map(|kit| kit.listing(query))
            .collect();
        if !kits.is_empty() {
            out["kits"] = json!(kits);
            out["kits_use"] =
                "A kit does the whole job: gateway_execute {\"kit\": name, \"arguments\": {...}}"
                    .into();
        }
    }
}
