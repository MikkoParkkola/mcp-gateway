// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway auth status`: ask the gateway whether it accepts the key this CLI would send.
//!
//! One GET of `/ui/api/status` with the key `dashboard-link` would send. The verdict comes from the answer's
//! `auth.enabled` and `auth.signed_in`, never from a 200 alone: the route answers 200 to callers it did not check. A
//! client certificate never signs a caller in, so `accepted` proves the bearer.

use std::process::ExitCode;

use mcp_gateway::cli::auth::AuthStatusArgs;
use serde_json::Value;

use super::cli_exit::{
    CliError, CliExit, CliOutcome, CredentialSource, PipeClose, Request, emit, emit_to,
    status_kind, token_remedy,
};
use super::dashboard_link::{
    AdminCallError, AdminFailureKind, AdminResponse, Remedies, TOKEN_ENV, TokenError,
    admin_call_url, origin_of, read_token, resolved, transport,
};

/// The route the probe reads.
const ROUTE: &str = "/ui/api/status";

/// The fixed part of the masked key.
const MASK: &str = "****";

/// The reason a 401 prints: the key itself was refused (a 403 lacks permission instead).
const KEY_REFUSED: &str = "the gateway refused this key";

/// What the probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Rejected,
    Unchecked,
}

impl Verdict {
    const fn word(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unchecked => "unchecked",
        }
    }
}

/// Where the key came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Env,
    SavedLogin,
}

/// A verdict, its exit and the fixed reason printed beside it.
struct Judged {
    verdict: Verdict,
    exit: CliExit,
    reason: String,
}

fn judged(verdict: Verdict, exit: CliExit, reason: impl Into<String>) -> Judged {
    Judged {
        verdict,
        exit,
        reason: reason.into(),
    }
}

fn unreachable() -> Judged {
    judged(
        Verdict::Unchecked,
        CliExit::Network,
        "the gateway could not be reached",
    )
}

/// 401 and 403 are a rejection whatever the body says: the table is asked with an empty body, so no marker in it
/// can turn the refusal into another exit.
fn refused(status: reqwest::StatusCode) -> Option<Judged> {
    let reason = match status {
        reqwest::StatusCode::UNAUTHORIZED => KEY_REFUSED,
        reqwest::StatusCode::FORBIDDEN => "this key lacks permission on this gateway",
        _ => return None,
    };
    let exit = status_kind(status, &Value::Null, Request::Read).unwrap_or(CliExit::AuthRefused);
    Some(judged(Verdict::Rejected, exit, reason))
}

/// Any other answer but a 200: the shared table's exit, or 6 for a success it passes, and the number only (the
/// gateway's own text is never printed).
fn answered(status: reqwest::StatusCode, body: &Value) -> Judged {
    judged(
        Verdict::Unchecked,
        status_kind(status, body, Request::Read).unwrap_or(CliExit::Gateway),
        format!("the gateway answered HTTP {}", status.as_u16()),
    )
}

/// A 200, by its auth facts: both must be JSON booleans.
fn facts(body: &[u8]) -> Judged {
    let value: Value = serde_json::from_slice(body).unwrap_or_default();
    let auth = &value["auth"];
    match (auth["enabled"].as_bool(), auth["signed_in"].as_bool()) {
        (Some(false), Some(_)) => judged(
            Verdict::Unchecked,
            CliExit::Gateway,
            "authentication is off on this gateway",
        ),
        (Some(true), Some(true)) => judged(
            Verdict::Accepted,
            CliExit::Ok,
            "the gateway signed this key in",
        ),
        // Only when no bearer was evaluated.
        (Some(true), Some(false)) => judged(
            Verdict::Unchecked,
            CliExit::Gateway,
            "the gateway did not check the key",
        ),
        _ => judged(
            Verdict::Unchecked,
            CliExit::Gateway,
            "the gateway's answer has no usable auth facts",
        ),
    }
}

/// The verdict for the probe's answer; a settings, target or local failure is returned for the shared error.
fn judge(answer: Result<AdminResponse, AdminCallError>) -> Result<Judged, AdminCallError> {
    match answer {
        Ok(response) if response.status == reqwest::StatusCode::OK => Ok(facts(&response.body)),
        Ok(response) => Ok(refused(response.status).unwrap_or_else(|| {
            let body = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            answered(response.status, &body)
        })),
        Err(error) => match (error.kind, error.status) {
            (
                AdminFailureKind::Target | AdminFailureKind::Settings | AdminFailureKind::LocalIo,
                _,
            ) => Err(error),
            // The body failed after the headers: the status they carried decides, except a success, which says
            // nothing without its body.
            (AdminFailureKind::ResponseLost | AdminFailureKind::ResponseTooLarge, Some(status))
                if !status.is_success() =>
            {
                Ok(refused(status).unwrap_or_else(|| answered(status, &Value::Null)))
            }
            _ => Ok(unreachable()),
        },
    }
}

/// The verdict document: four lines, or one JSON document under `--json` (design2's shape).
fn document(source: Source, gateway: &str, key: &str, judged: &Judged, json: bool) -> Vec<u8> {
    let (label, name) = match source {
        Source::Env => (TOKEN_ENV, "env"),
        Source::SavedLogin => ("saved login (default)", "saved_login"),
    };
    let masked = mask(key);
    let verdict = judged.verdict.word();
    // An accepted key needs no reason.
    let reason = (judged.verdict != Verdict::Accepted).then_some(judged.reason.as_str());
    if json {
        let document = serde_json::json!({
            "schema_version": 1,
            "gateway": gateway,
            "credential": {"source": name, "masked": masked},
            "verdict": verdict,
            "reason": reason,
        });
        format!("{document}\n").into_bytes()
    } else {
        let verdict = reason.map_or_else(|| verdict.to_owned(), |why| format!("{verdict} ({why})"));
        format!("credential: {label}\nkey: {masked}\ngateway: {gateway}\nverdict: {verdict}\n")
            .into_bytes()
    }
}

/// The key as shown: its last 4 characters when it has at least 16, so a user can tell keys apart, else nothing of
/// it.
pub(super) fn mask(key: &str) -> String {
    let count = key.chars().count();
    if count < 16 {
        return MASK.to_owned();
    }
    let tail: String = key.chars().skip(count - 4).collect();
    format!("{MASK}{tail}")
}

/// What probing `key` at a gateway found, for `login`: the same judgement `auth status` makes, with the reason.
pub(super) enum Probed {
    Accepted,
    Rejected(String),
    Unchecked(String),
}

/// One GET of the status route at `origin` with exactly `key`, judged as `auth status` judges it. A settings,
/// target or local failure is returned for the shared error.
pub(super) async fn probe_key(
    origin: &str,
    tls: &super::dashboard_link::LinkTls,
    key: &str,
) -> Result<Probed, CliError> {
    let endpoint = reqwest::Url::parse(&format!("{origin}{ROUTE}")).map_err(|_| {
        CliError::new(
            CliExit::Usage,
            "Gateway URL could not be parsed.",
            "Check the gateway settings, then retry.",
        )
    })?;
    let answer = admin_call_url(reqwest::Method::GET, endpoint, key, tls, None, None).await;
    match judge(answer) {
        Ok(judged) => Ok(match judged.verdict {
            Verdict::Accepted => Probed::Accepted,
            Verdict::Rejected => Probed::Rejected(judged.reason),
            Verdict::Unchecked => Probed::Unchecked(judged.reason),
        }),
        Err(error) => Err(transport(
            error,
            Request::Read,
            key,
            &Remedies::read(origin),
            tls,
        )),
    }
}

/// `mcp-gateway auth status`.
pub(crate) async fn run_auth_status_command(
    args: AuthStatusArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
) -> ExitCode {
    let env = match super::cli_exit::saved_login::env_token() {
        Ok(env) => env,
        Err(refused) => return emit(&refused.outcome(args.json, &[]), args.json, &[]),
    };
    let token = read_token(|name| (name == TOKEN_ENV).then(|| env.clone()).flatten());
    // Stderr unlocked: the probe awaits before anything prints.
    let exit = print_auth_status(
        args,
        load,
        port_override,
        host_override,
        token,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
    .await;
    // The verdict is already printed; its exit is the answer.
    super::cli_exit::verdict(exit.code())
}

/// `auth status` once its token is read, printed through the shared emitter; a reader that closes stdout early
/// leaves the verdict's exit in place.
pub(crate) async fn print_auth_status(
    args: AuthStatusArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
    token: Result<String, TokenError>,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
) -> CliExit {
    let json = args.json;
    let (out, key) = status_run(args, load, port_override, host_override, token).await;
    // The key the run sent, the saved login's too, so the emitter's own write-failure report is gated on it.
    emit_to(&out, json, &[&key], PipeClose::KeepOutcome, stdout, stderr)
}

/// What `auth status` prints and exits with for `token`: the verdict document on stdout, or, for a refusal before
/// the probe, the shared error.
// Rows only: production enters through `status_run`, which also returns the key for the emitter.
#[cfg(test)]
pub(crate) async fn status_outcome(
    args: AuthStatusArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
    token: Result<String, TokenError>,
) -> CliOutcome {
    status_run(args, load, port_override, host_override, token)
        .await
        .0
}

/// What `auth status` prints and exits with for `token`, and the key the run resolved (the set token, or the saved
/// login's once it was read) for the emitter's own gate.
async fn status_run(
    args: AuthStatusArgs,
    load: impl FnOnce() -> Result<mcp_gateway::config::Config, String>,
    port_override: Option<u16>,
    host_override: Option<&str>,
    token: Result<String, TokenError>,
) -> (CliOutcome, String) {
    let json = args.json;
    let source = if matches!(token, Err(TokenError::Missing)) {
        Source::SavedLogin
    } else {
        Source::Env
    };
    let set = token.as_deref().unwrap_or_default().to_owned();
    let (base, tls, token, _) = match resolved(
        args.gateway.url,
        args.tls,
        load,
        port_override,
        host_override,
        token,
        crate::cli::output::Render::from_json_flag(json),
    ) {
        Ok(resolved) => resolved,
        Err(out) => return (out, set),
    };
    // The request keeps the shared join of the base and the route; the gateway line is read back from that request,
    // the route taken off, so it names the prefix the probe used. As parsed, it holds no line break or raw control
    // character.
    let parsed =
        reqwest::Url::parse(&format!("{}{ROUTE}", base.trim_end_matches('/'))).map(|endpoint| {
            let shown = endpoint.as_str();
            (
                shown.strip_suffix(ROUTE).unwrap_or(shown).to_owned(),
                endpoint,
            )
        });
    let Ok((shown, endpoint)) = parsed else {
        let out = CliError::new(
            CliExit::Usage,
            "Gateway URL could not be parsed.",
            "Check the gateway settings, then retry.",
        )
        .outcome(json, &[&token]);
        return (out, token);
    };
    let answer = admin_call_url(reqwest::Method::GET, endpoint, &token, &tls, None, None).await;
    let judged = match judge(answer) {
        Ok(judged) => judged,
        Err(error) => {
            let out = transport(error, Request::Read, &token, &Remedies::read(&base), &tls)
                .outcome(json, &[&token]);
            return (out, token);
        }
    };
    let stdout = document(source, &shown, &token, &judged, json);
    let out = CliOutcome::probed(stdout, judged.exit, json, &[&token]);
    // A saved key the gateway refused (401) names the fix `api` and `dashboard-link` name; a 403 is about
    // permission, and a rejected token needs none: its credential line names the variable.
    let out = if source == Source::SavedLogin && judged.reason == KEY_REFUSED {
        let remedy = token_remedy(&origin_of(&base), CredentialSource::Saved);
        out.with_remedy(&remedy, &[&token])
    } else {
        out
    };
    (out, token)
}
