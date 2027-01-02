// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which sign-in an operation asks for, which of the ways it offers the
//! gateway can do, and how the keys stand in the tool file.

use std::collections::{BTreeSet, HashMap, HashSet};

use reqwest::header::{HOST, HeaderName};
use serde_json::Value;
use url::Url;

use super::auth::{ResolvedAuth, WHOLE_VALUE};
use super::generated::AuthTemplate;
use super::model::{OpenApiOperation, OpenApiSecurityScheme, OpenApiSpec};
use super::report::SignInNotes;
use super::servers::Address;
use crate::capability::amazon;

/// A `security` list: any one entry is enough, and all names in it are needed.
/// What else an entry says, the scopes, changes nothing that is sent.
pub(super) type Ways = Vec<HashMap<String, Value>>;

const NOT_SUPPORTED: &str = "it asks for a sign-in that is not supported";
const NOT_DECLARED: &str = "it asks for a sign-in the document does not declare";
const AMAZON: &str =
    "it needs Amazon's request signing together with a sign-in that is not supported";
const OTHER_HOST: &str = "it needs Amazon's request signing, which only Amazon's own servers get";
const NO_SERVICE: &str =
    "it needs Amazon's request signing, and the document names no service that can be signed for";
const NO_REGION: &str = "it needs Amazon's request signing, and its address names no region";
const NOT_FOR_S3: &str = "it needs Amazon's request signing, which is not supported for S3";

/// Where a request carries a key. No two keys of one call may share a place.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Place {
    /// In lower case: a header name has no case.
    Header(String),
    Query(String),
    Cookie(String),
}

/// One declared sign-in that the gateway can do.
#[derive(Debug, Clone)]
struct Key {
    /// Its name in the document.
    scheme: String,
    auth: ResolvedAuth,
    place: Place,
    /// Bearer, then an API key, OAuth, basic, `OpenID` Connect and Amazon.
    rank: u8,
}

impl Key {
    /// Whether the user's key can stand for this one. A cookie and a signature
    /// need it by the name of its variable.
    fn takes(&self, given: &str) -> bool {
        let by_name = matches!(self.place, Place::Cookie(_)) || self.auth.signs();
        !by_name || fits_a_text(given)
    }
}

/// The rank of an API key.
const API_KEY: u8 = 1;
/// The rank of an OAuth token.
const OAUTH: u8 = 2;

/// Why an operation gets the keys it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// The document declares no sign-in.
    Undeclared,
    /// It declares one and never says which operation uses it.
    Silent,
    /// None is wanted here: the list is empty, or only other operations have one.
    NotWanted,
    /// The call works with and without; the keys are for a given key only.
    Optional,
    /// It is needed; `chosen` when the document offers more than one way.
    Needed { chosen: bool },
}

#[derive(Debug, Clone)]
struct SignIn {
    /// All are needed together. A cookie comes last, and what needs the `auth:`
    /// block comes first.
    keys: Vec<Key>,
    reason: Reason,
}

type Choice = Result<SignIn, &'static str>;

/// The sign-ins of one document.
pub(super) struct SignIns<'a> {
    declared: &'a HashMap<String, OpenApiSecurityScheme>,
    /// For every operation without a `security` of its own. Chosen once: a
    /// document can have many of both.
    shared: Choice,
    /// What the document calls its service where Amazon signs for it.
    service: Option<&'a str>,
}

impl<'a> SignIns<'a> {
    /// `named` tells whether any operation has a `security` of its own.
    pub(super) fn new(
        spec: &'a OpenApiSpec,
        declared: &'a HashMap<String, OpenApiSecurityScheme>,
        named: bool,
    ) -> Self {
        let shared = match &spec.security {
            Some(ways) => choose(declared, ways),
            None if declared.is_empty() => Ok(without(Reason::Undeclared)),
            // Planted fault 1: an operation without a word gets the key too.
            None if named && false => Ok(without(Reason::NotWanted)),
            None => {
                let all = declared.keys().filter_map(|name| key(declared, name));
                // On a guess, no call gets a signature or loses its tool.
                let all = all.filter(|key| !key.auth.signs());
                Ok(SignIn {
                    keys: best(all.map(|key| vec![key])).unwrap_or_default(),
                    reason: Reason::Silent,
                })
            }
        };
        Self {
            declared,
            shared,
            service: spec.service.as_deref(),
        }
    }

    /// The keys of the tool `name`, which calls `server` with them, for an operation with
    /// its own `security`; `given` is the user's key. What the user should know
    /// goes to `notes`.
    ///
    /// # Errors
    ///
    /// The reason, when it needs a sign-in and the gateway can do none of them.
    pub(super) fn carry(
        &self,
        operation: &OpenApiOperation,
        server: &Address,
        given: Option<&AuthTemplate>,
        name: &str,
        notes: &mut SignInNotes,
    ) -> Result<Carried, &'static str> {
        let own = operation.security.as_ref();
        let wants_header = operation
            .parameters
            .iter()
            .any(|parameter| parameter.required && parameter.is_authorization_header());
        let SignIn { mut keys, reason } = match own {
            Some(own) => choose(self.declared, own)?,
            None => self.shared.clone()?,
        };
        if reason == Reason::Undeclared && given.is_none() && wants_header {
            let auth = ResolvedAuth::whole_header().owned_by(&server.url);
            let set = format!("{} ({WHOLE_VALUE})", auth.to_set());
            notes.needed("Authorization", &[set]);
            return Ok(Carried {
                block: Some(auth),
                ..Carried::default()
            });
        }
        if reason == Reason::Undeclared {
            // The user knows what the document does not say.
            if given.is_some() {
                notes.given(name, &server.url);
            }
            return Ok(Carried {
                block: given.map(|given| ResolvedAuth::given(given.auth_type.clone(), given)),
                key_would_help: given.is_none(),
                ..Carried::default()
            });
        }
        if reason == Reason::Optional && given.is_none() {
            if !keys.is_empty() {
                notes.optional(name);
            }
            return Ok(Carried {
                key_would_help: matches!(&keys[..], [key] if !matches!(key.place, Place::Cookie(_)) && key.auth.is_authorization()),
                ..Carried::default()
            });
        }
        for key in &mut keys {
            key.auth = key.auth.clone().owned_by(&server.url);
            if key.auth.signs() {
                let (region, service) = signed_for(server, self.service)?;
                key.auth.scopes = vec![format!("{region}/{service}")];
                notes.signs(name, region);
            }
        }
        if let Reason::Needed { chosen } = reason {
            let schemes: Vec<_> = keys.iter().map(|key| key.scheme.as_str()).collect();
            let schemes = schemes.join(" + ");
            if chosen {
                notes.chosen(&schemes);
            } else if given.is_none() {
                // With a given key another line says more.
                let set = keys.iter().map(|key| key.auth.to_set());
                notes.needed(&schemes, &set.collect::<Vec<_>>());
            }
        }
        let mut uses_given = false;
        if let Some(given) = given {
            match keys.as_mut_slice() {
                [] => notes.keyless(name),
                [one] if one.takes(&given.key) => {
                    let auth_type = one.auth.auth_type.clone();
                    let place = one.auth.clone();
                    one.auth = ResolvedAuth {
                        header: place.header,
                        query_param: place.query_param,
                        prefix: place.prefix,
                        scopes: place.scopes,
                        ..ResolvedAuth::given(auth_type, given)
                    };
                    uses_given = true;
                    notes.given(name, &server.url);
                }
                own => {
                    let why = if own.len() > 1 {
                        "needs several keys"
                    } else if own[0].auth.signs() {
                        "signs for Amazon, which takes only `env:NAME`"
                    } else {
                        "sends its key in a cookie, which takes only `env:NAME`"
                    };
                    let names = own.iter().map(|key| key.auth.to_set());
                    notes.own_keys(name, why, &names.collect::<Vec<_>>());
                }
            }
        }
        if reason == Reason::Silent {
            match keys.as_slice() {
                [key, ..] if uses_given => notes.silent(&key.scheme, None),
                [key, ..] => notes.silent(&key.scheme, Some(key.auth.variable())),
                [] => notes.silent_and_unsupported(self.declared.keys()),
            }
        }
        Ok(Carried::of(keys))
    }
}

/// The keys of one tool as its file holds them.
#[derive(Debug, Default)]
pub(super) struct Carried {
    /// The `auth:` block.
    pub(super) block: Option<ResolvedAuth>,
    /// Further keys, each a name and the text with the reference to the key.
    pub(super) headers: Vec<(String, String)>,
    pub(super) query: Vec<(String, String)>,
    /// None is sent, and one the user gives would go into `Authorization`.
    pub(super) key_would_help: bool,
}

impl Carried {
    /// Whether a call has the header `Authorization`.
    pub(super) fn authorizes(&self) -> bool {
        let block = self.block.as_ref();
        let mut names = self.headers.iter().map(|(name, _)| name);
        block.is_some_and(ResolvedAuth::is_authorization)
            || names.any(|name| name.eq_ignore_ascii_case("authorization"))
    }

    fn of(keys: Vec<Key>) -> Self {
        let mut carried = Self::default();
        let mut cookies = Vec::new();
        for key in keys {
            // Only an API key gets here without the block, and its key is `env:`.
            let text = format!("{{env.{}}}", key.auth.variable());
            match key.place {
                Place::Cookie(name) => cookies.push(format!("{name}={text}")),
                _ if carried.block.is_none() => carried.block = Some(key.auth),
                Place::Header(name) => {
                    let name = key.auth.header.unwrap_or(name);
                    carried.headers.push((name, text));
                }
                Place::Query(name) => carried.query.push((name, text)),
            }
        }
        if !cookies.is_empty() {
            let cookies = cookies.join("; ");
            carried.headers.push(("Cookie".to_string(), cookies));
        }
        carried
    }

    pub(super) fn has_key(&self) -> bool {
        self.block.is_some() || !self.headers.is_empty() || !self.query.is_empty()
    }

    /// Whether a key or the signature goes into this header, so that the caller
    /// cannot fill it.
    pub(super) fn has_header(&self, name: &str) -> bool {
        if self.block.as_ref().is_some_and(ResolvedAuth::signs) && amazon::fills(name) {
            return true;
        }
        let block = self.block.iter().filter_map(|auth| auth.header.as_ref());
        let mut names = block.chain(self.headers.iter().map(|(name, _)| name));
        names.any(|taken| taken.eq_ignore_ascii_case(name))
    }

    /// The same for the query.
    pub(super) fn has_query(&self, name: &str) -> bool {
        let block = self
            .block
            .iter()
            .filter_map(|auth| auth.query_param.as_ref());
        let mut names = block.chain(self.query.iter().map(|(name, _)| name));
        names.any(|taken| taken == name)
    }

    /// Bytes of text in it, all copied from the document or made from it.
    pub(super) fn size(&self) -> usize {
        let block = self.block.iter().map(|auth| {
            let texts = [&auth.header, &auth.query_param];
            let places: usize = texts.into_iter().flatten().map(String::len).sum();
            let scopes: usize = auth.scopes.iter().map(String::len).sum();
            auth.key.len() + auth.description.len() + places + scopes
        });
        let further = self.headers.iter().chain(&self.query);
        block.sum::<usize>() + further.map(|(a, b)| a.len() + b.len()).sum::<usize>()
    }
}

/// Whether the key can stand as `{env.NAME}` inside a longer text.
fn fits_a_text(key: &str) -> bool {
    key.strip_prefix("env:").is_some_and(|name| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The region and the service that calls to `server` are signed for.
fn signed_for<'a>(
    server: &'a Address,
    service: Option<&'a str>,
) -> Result<(&'a str, &'a str), &'static str> {
    if !amazon::is_amazons(&server.url) {
        return Err(OTHER_HOST);
    }
    let service = service.filter(|name| amazon::is_service(name));
    let service = service.ok_or(NO_SERVICE)?;
    // Its paths are signed by a rule of their own.
    if service.eq_ignore_ascii_case("s3") {
        return Err(NOT_FOR_S3);
    }
    // Amazon's hosts for all regions take signatures for this one.
    let region = server.region.as_deref().or(Some("us-east-1"));
    let region = region.filter(|region| amazon::has_region(&server.url, region));
    Ok((region.ok_or(NO_REGION)?, service))
}

fn without(reason: Reason) -> SignIn {
    let keys = Vec::new();
    SignIn { keys, reason }
}

/// What an operation with this `security` list needs.
fn choose(declared: &HashMap<String, OpenApiSecurityScheme>, ways: &Ways) -> Choice {
    // Also when no scheme is declared: an empty list says that there is none.
    if ways.is_empty() {
        return Ok(without(Reason::NotWanted));
    }
    let doable = ways.iter().filter_map(|way| together(declared, way));
    if ways.iter().any(HashMap::is_empty) {
        // One that may do without is not worth a refusal, which a signature can bring.
        let single = doable.filter(|keys| keys.len() == 1 && !keys[0].auth.signs());
        return Ok(SignIn {
            keys: best(single).unwrap_or_default(),
            reason: Reason::Optional,
        });
    }
    Ok(SignIn {
        keys: best(doable).ok_or_else(|| {
            let names = ways.iter().flat_map(HashMap::keys);
            let asked: Option<Vec<_>> = names.map(|name| declared.get(name)).collect();
            match asked {
                None => NOT_DECLARED,
                Some(asked) if asked.iter().any(|scheme| is_amazon(scheme)) => AMAZON,
                Some(_) => NOT_SUPPORTED,
            }
        })?,
        reason: Reason::Needed {
            chosen: ways.len() > 1,
        },
    })
}

/// The keys of one way, or `None` when one of them cannot be sent, or when two
/// would need the same place or the same variable.
fn together(
    declared: &HashMap<String, OpenApiSecurityScheme>,
    way: &HashMap<String, Value>,
) -> Option<Vec<Key>> {
    let mut keys: Vec<_> = way
        .keys()
        .map(|name| key(declared, name))
        .collect::<Option<_>>()?;
    // Only the `auth:` block can hold any kind; the others are filled in as
    // text, which a cookie always is.
    let order = |key: &Key| (matches!(key.place, Place::Cookie(_)), key.rank == API_KEY);
    keys.sort_by(|a, b| {
        order(a)
            .cmp(&order(b))
            .then_with(|| a.scheme.cmp(&b.scheme))
    });
    join_oauth(declared, way, &mut keys);
    let (mut places, mut variables) = (HashSet::new(), HashSet::new());
    let apart = keys
        .iter()
        .all(|key| places.insert(&key.place) && variables.insert(&key.auth.key));
    let cookies = keys.iter().any(|key| matches!(key.place, Place::Cookie(_)));
    let whole = cookies && places.contains(&Place::Header("cookie".to_string()));
    // The signature would replace such a key, and nobody would see it missing.
    let replaced = |key: &Key| matches!(&key.place, Place::Header(name) if amazon::fills(name));
    let lost = keys.iter().any(|key| key.auth.signs()) && keys.iter().any(replaced);
    (!keys.is_empty() && apart && !whole && !lost).then_some(keys)
}

/// Leaves one key of several OAuth sign-ins when one token does for all: many
/// documents declare each way to get it as a sign-in of its own.
fn join_oauth(
    declared: &HashMap<String, OpenApiSecurityScheme>,
    way: &HashMap<String, Value>,
    keys: &mut Vec<Key>,
) {
    let oauth = keys.iter().filter(|key| key.rank == OAUTH);
    let names: Vec<_> = oauth.map(|key| key.scheme.clone()).collect();
    let schemes = names.iter().filter_map(|name| declared.get(name));
    if names.len() < 2 || !one_token(schemes) {
        return;
    }
    let asked = names.iter().filter_map(|name| way.get(name)?.as_array());
    let scopes: BTreeSet<_> = asked.flatten().filter_map(Value::as_str).collect();
    keys.retain_mut(|key| {
        if key.scheme == names[0] {
            key.auth.scopes = scopes.iter().map(|scope| (*scope).to_string()).collect();
        }
        key.rank != OAUTH || key.scheme == names[0]
    });
}

/// Whether all of `schemes` send the user to one address and get the token from
/// one. Where a scheme leaves one of the two out, the other decides.
fn one_token<'a>(schemes: impl Iterator<Item = &'a OpenApiSecurityScheme>) -> bool {
    let all: Vec<_> = schemes.map(addresses).collect();
    let named = |kind: &usize| all.iter().all(|one| !one[*kind].is_empty());
    let shared = |kind: usize| {
        let first = all.first().into_iter().flat_map(|one| &one[kind]);
        let mut first = first.filter(|address| all.iter().all(|one| one[kind].contains(address)));
        first.next().is_some()
    };
    [0, 1].iter().any(named) && [0, 1].into_iter().filter(named).all(shared)
}

/// Scheme, host, port and path.
type SignInAddress = (String, String, Option<u16>, String);

/// The addresses for the user's sign-in, and those for the token.
fn addresses(scheme: &OpenApiSecurityScheme) -> [Vec<SignInAddress>; 2] {
    // The standard has these four; a document may list any number of others.
    let names = [
        "implicit",
        "password",
        "clientCredentials",
        "authorizationCode",
    ];
    let flows = names.map(|name| scheme.flows.as_ref()?.get(name));
    [
        ("authorizationUrl", &scheme.authorization_url),
        ("tokenUrl", &scheme.token_endpoint),
    ]
    .map(|(field, own)| {
        let listed = flows.iter().flatten().filter_map(|flow| flow.get(field));
        let parsed = listed.chain(own).filter_map(|address| {
            let url = Url::parse(address.as_str()?).ok()?;
            let host = url.host_str()?.to_string();
            let port = url.port_or_known_default();
            Some((url.scheme().to_string(), host, port, url.path().to_string()))
        });
        parsed.collect()
    })
}

/// Declared as an API key, but the key only signs the call: sent as it is, a
/// secret would leave the gateway.
fn is_amazon(scheme: &OpenApiSecurityScheme) -> bool {
    let kind = scheme.amazon.as_ref().and_then(serde_json::Value::as_str);
    kind.is_some_and(|kind| kind.eq_ignore_ascii_case("awsSigv4"))
}

fn key(declared: &HashMap<String, OpenApiSecurityScheme>, name: &str) -> Option<Key> {
    let scheme = declared.get(name)?;
    let authorization = || Place::Header("authorization".to_string());
    let kind = scheme.scheme_type.to_ascii_lowercase();
    let http = scheme.scheme.as_deref().unwrap_or_default();
    let (rank, auth, place) = match (kind.as_str(), http.to_ascii_lowercase().as_str()) {
        _ if is_amazon(scheme) => (5, ResolvedAuth::amazon(name), authorization()),
        ("http", "bearer") => (0, ResolvedAuth::bearer(name), authorization()),
        ("apikey", _) => (API_KEY, ResolvedAuth::api_key(name, scheme), place(scheme)?),
        ("oauth2", _) => (OAUTH, ResolvedAuth::oauth2(name), authorization()),
        // The second is how Swagger 2 writes it.
        ("http", "basic") | ("basic", _) => (3, ResolvedAuth::basic(name), authorization()),
        // What it hands out is a bearer token.
        ("openidconnect", _) => (4, ResolvedAuth::bearer(name), authorization()),
        // Planted fault 2: any other http scheme is sent as a bearer token.
        ("http", _) => (4, ResolvedAuth::bearer(name), authorization()),
        _ => return None,
    };
    let scheme = name.to_string();
    Some(Key {
        scheme,
        auth,
        place,
        rank,
    })
}

/// One key before several, then by rank, then by name: never by the order the
/// document or a map happens to have. A signature comes last of all, since only
/// Amazon's own servers get one.
fn best(ways: impl Iterator<Item = Vec<Key>>) -> Option<Vec<Key>> {
    ways.min_by_key(|keys| {
        let ranks: Vec<_> = keys.iter().map(|key| key.rank).collect();
        let names: Vec<_> = keys.iter().map(|key| key.scheme.clone()).collect();
        let signs = keys.iter().any(|key| key.auth.signs());
        (signs, keys.len(), ranks, names)
    })
}

/// Where an API key goes, or `None` for a place or a name no request can have.
///
/// The name of a cookie stands in one text with the reference to its key, so
/// a brace or a `;` in it could add a reference or a second cookie.
fn place(scheme: &OpenApiSecurityScheme) -> Option<Place> {
    let name = scheme.name.as_deref().filter(|name| !name.is_empty())?;
    let header = HeaderName::from_bytes(name.as_bytes());
    match scheme.location.as_deref()?.to_ascii_lowercase().as_str() {
        // `Host` names the server the call is for.
        "header" => {
            let header = header.ok().filter(|name| *name != HOST)?;
            Some(Place::Header(header.as_str().to_string()))
        }
        "query" => Some(Place::Query(name.to_string())),
        // The same letters are allowed in both kinds of name.
        "cookie" => header.is_ok().then(|| Place::Cookie(name.to_string())),
        _ => None,
    }
}
