// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `accounts.descriptors` STATIC configuration contract. Tests only.
//!
//! RED TODAY BY DESIGN: `AccountsConfig` is `deny_unknown_fields` and has no
//! `descriptors` field, so every fixture carrying one is refused right now.
//! That behavioural gap is what these tests pin. The unknown-field rejection
//! itself stays -- nothing here asks for it to be relaxed, and the malformed
//! cases are anchored by a full valid fixture in the SAME test so the current
//! universal-rejection stub cannot satisfy acceptance.
//!
//! STATIC ONLY. Authenticated issuer-metadata retrieval, endpoint equality
//! against that metadata, and SSRF/DNS policy are async bootstrap concerns and
//! are NOT claimed here (NOTES.md). `Config` evaluation performs no network I/O
//! and this module never asks it to: descriptor endpoint strings are carried
//! verbatim until authenticated metadata validates them before serving.

use super::Config;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

const KEY_B64: &str = "UVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVE=";
const KEY_VAR: &str = "ACCOUNT_CURRENT_KEY";
const SECRET_VAR: &str = "GOOGLE_OAUTH_CLIENT_SECRET";
/// Synthetic. Never a real credential, never written to the process environment.
const SECRET_VALUE: &str = "synthetic-client-secret-value";

struct Fixture {
    config: PathBuf,
    store_dir: PathBuf,
    authority_dir: PathBuf,
}

/// Descriptors are emitted as a JSON flow mapping inline in the YAML body: a
/// JSON mapping is valid YAML, and keeping the rest of the document in the
/// established `write_yaml` shape keeps the blast radius to one line.
///
/// Each call owns its own directory, so no case can read a previous case's
/// dotenv or config through any caching in the loader.
fn fixture(root: &Path, enabled: bool, descriptors: Option<&Value>) -> Fixture {
    fs::create_dir_all(root).unwrap();
    let env_path = root.join("keys.env");
    crate::gateway::test_helpers::write_owner_only(
        &env_path,
        format!("{KEY_VAR}={KEY_B64}\n{SECRET_VAR}={SECRET_VALUE}\n"),
    )
    .unwrap();
    let store_dir = root.join("store");
    let authority_dir = root.join("authority");
    let descriptors_line = descriptors
        .map(|d| format!("  descriptors: {}\n", serde_json::to_string(d).unwrap()))
        .unwrap_or_default();
    let config = root.join("config.yaml");
    crate::gateway::test_helpers::write_owner_only(
        &config,
        format!(
            "env_files:\n  - {}\nserver:\n  port: 18493\naccounts:\n  schema_version: accounts.v1\n  enabled: {enabled}\n  deployment: single_process\n  instance_id: gateway-a\n  store_dir: {}\n  authority_dir: {}\n  current_key_id: current\n  keys:\n    current: env:{KEY_VAR}\n{descriptors_line}",
            env_path.display(),
            store_dir.display(),
            authority_dir.display(),
        ),
    )
    .unwrap();
    Fixture {
        config,
        store_dir,
        authority_dir,
    }
}

/// The fixture's config text with `rest` (more top-level YAML) appended,
/// parsed but not validated: for rows that call one validation step.
pub(super) fn parsed_with(root: &Path, enabled: bool, descriptors: &Value, rest: &str) -> Config {
    let text = fs::read_to_string(fixture(root, enabled, Some(descriptors)).config).unwrap();
    crate::yaml::from_str(&format!("{text}{rest}")).expect("config parses")
}

/// Google REST personal account. `send_resource_parameter` is explicitly false:
/// Google's REST APIs take no RFC 8707 resource parameter, and false must
/// survive as a present value, never collapse into "absent".
pub(super) fn google_descriptor(client_id: &str, scope: &str) -> Value {
    json!({
        "mode": "personal_managed",
        "provider": "google",
        "resource": "https://www.googleapis.com/",
        "issuer": "https://accounts.google.com",
        "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_endpoint": "https://oauth2.googleapis.com/token",
        "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
        "client_id": client_id,
        "client_secret_ref": format!("env:{SECRET_VAR}"),
        "redirect_uri": "https://gateway.example.com/oauth/callback",
        "scopes": [scope],
        "send_resource_parameter": false
    })
}

/// The same descriptor pointed at a non-Google issuer and endpoints. The
/// `provider` label stays `google`: the label alone never makes a descriptor
/// Google's, the issuer does.
fn non_google_descriptor(client_id: &str, scope: &str) -> Value {
    let mut descriptor = google_descriptor(client_id, scope);
    descriptor["issuer"] = json!("https://login.example.com");
    descriptor["authorization_endpoint"] = json!("https://login.example.com/authorize");
    descriptor["token_endpoint"] = json!("https://login.example.com/token");
    descriptor["revocation_endpoint"] = json!("https://login.example.com/revoke");
    descriptor
}

/// Two descriptors sharing the provider label, only one of them Google's:
/// startup allows one Google descriptor, so a second one cannot anchor this.
fn two_descriptors_one_google() -> Value {
    json!({
        "gmail-personal": google_descriptor(
            "1000.apps.googleusercontent.com",
            "https://www.googleapis.com/auth/gmail.readonly"
        ),
        "calendar-personal": non_google_descriptor(
            "2000.apps.googleusercontent.com",
            "https://www.googleapis.com/auth/calendar.readonly"
        ),
    })
}

#[test]
fn configured_personal_managed_descriptors_roundtrip_without_custody_or_secret_resolution() {
    let root = tempfile::TempDir::new().unwrap();
    let fx = fixture(root.path(), true, Some(&two_descriptors_one_google()));

    let evaluated =
        Config::load_evaluated(Some(&fx.config)).expect("valid descriptor config must evaluate");
    let dumped = serde_json::to_value(&evaluated.config).expect("Config must serialize");
    let descriptors = dumped["accounts"]["descriptors"]
        .as_object()
        .expect("configured descriptors must survive Config parse/serialization");

    // Two descriptors, same provider, DISTINCT logical account ids. No join by
    // provider name: `google` alone selects nothing.
    assert_eq!(descriptors.len(), 2);
    let gmail = &descriptors["gmail-personal"];
    let calendar = &descriptors["calendar-personal"];
    assert_ne!(gmail, calendar);
    assert_eq!(gmail["provider"], "google");
    assert_eq!(calendar["provider"], "google");
    assert_eq!(gmail["client_id"], "1000.apps.googleusercontent.com");
    assert_eq!(calendar["client_id"], "2000.apps.googleusercontent.com");

    // Every approved raw field carried verbatim -- no normalization, no
    // rewriting, no metadata substitution at configuration time.
    assert_eq!(gmail["mode"], "personal_managed");
    assert_eq!(gmail["resource"], "https://www.googleapis.com/");
    assert_eq!(gmail["issuer"], "https://accounts.google.com");
    assert_eq!(
        gmail["authorization_endpoint"],
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    assert_eq!(
        gmail["token_endpoint"],
        "https://oauth2.googleapis.com/token"
    );
    assert_eq!(
        gmail["revocation_endpoint"],
        "https://oauth2.googleapis.com/revoke"
    );
    assert_eq!(
        gmail["redirect_uri"],
        "https://gateway.example.com/oauth/callback"
    );
    assert_eq!(
        gmail["scopes"],
        json!(["https://www.googleapis.com/auth/gmail.readonly"])
    );
    // Present AND false, for both descriptors. `is_boolean` fails on absence.
    assert!(gmail["send_resource_parameter"].is_boolean());
    assert_eq!(gmail["send_resource_parameter"], false);
    assert_eq!(calendar["send_resource_parameter"], false);

    // The reference stays a reference: the secret is not resolved into Config.
    assert_eq!(gmail["client_secret_ref"], format!("env:{SECRET_VAR}"));
    assert!(!dumped.to_string().contains(SECRET_VALUE));
    assert!(!format!("{evaluated:?}").contains(SECRET_VALUE));

    // Evaluation creates no custody state.
    assert!(!fx.store_dir.exists());
    assert!(!fx.authority_dir.exists());
}

/// A named reject-table case: a label and the mutation it applies to an
/// otherwise-valid descriptor before asserting it is refused.
type RejectCase = (&'static str, fn(&mut Value));

#[test]
fn structurally_invalid_managed_descriptors_reject_against_a_valid_anchor() {
    let root = tempfile::TempDir::new().unwrap();
    let valid = google_descriptor(
        "1000.apps.googleusercontent.com",
        "https://www.googleapis.com/auth/gmail.readonly",
    );

    // ANCHOR: the same fixture, unmutated, must be ACCEPTED. Without this the
    // reject table is satisfied by today's reject-everything behaviour.
    let anchor = fixture(
        &root.path().join("anchor"),
        true,
        Some(&json!({ "gmail-personal": valid })),
    );
    Config::load_evaluated(Some(&anchor.config))
        .expect("the unmutated anchor fixture must be accepted");

    // ANCHOR: an absolute non-HTTPS resource URI is a valid RFC 8707 resource.
    // Without this the URI parser is satisfied by requiring https everywhere.
    let mut urn = valid.clone();
    urn["resource"] = json!("urn:example:resource");
    let urn_fixture = fixture(
        &root.path().join("urn"),
        true,
        Some(&json!({ "gmail-personal": urn })),
    );
    Config::load_evaluated(Some(&urn_fixture.config))
        .expect("an absolute URN resource must be accepted");

    let cases: &[RejectCase] = &[
        ("unknown mode spelling", |d| {
            d["mode"] = json!("personal-managed");
        }),
        ("missing mode", |d| {
            d.as_object_mut().unwrap().remove("mode");
        }),
        ("non-string mode", |d| d["mode"] = json!(3)),
        ("missing send_resource_parameter", |d| {
            d.as_object_mut().unwrap().remove("send_resource_parameter");
        }),
        ("missing client_id", |d| {
            d.as_object_mut().unwrap().remove("client_id");
        }),
        ("empty client_id", |d| d["client_id"] = json!("")),
        ("missing scopes", |d| {
            d.as_object_mut().unwrap().remove("scopes");
        }),
        ("empty scopes", |d| d["scopes"] = json!([])),
        ("duplicate scopes", |d| {
            d["scopes"] = json!([
                "https://www.googleapis.com/auth/gmail.readonly",
                "https://www.googleapis.com/auth/gmail.readonly"
            ]);
        }),
        ("non-HTTPS callback", |d| {
            d["redirect_uri"] = json!("http://gateway.example.com/oauth/callback");
        }),
        ("literal client_secret_ref", |d| {
            d["client_secret_ref"] = json!("inline-literal-not-a-reference");
        }),
        // #2263: a file: reference must name an absolute path at load, not
        // fail at the first token refresh.
        ("empty file: client_secret_ref", |d| {
            d["client_secret_ref"] = json!("file:");
        }),
        ("relative file: client_secret_ref", |d| {
            d["client_secret_ref"] = json!("file:secrets/client");
        }),
        ("unknown descriptor field", |d| {
            d["token_ttl_seconds"] = json!(300);
        }),
        ("relative resource", |d| {
            d["resource"] = json!("/auth/gmail");
        }),
        ("non-HTTPS issuer", |d| {
            d["issuer"] = json!("http://accounts.google.com");
        }),
        ("hostless https token_endpoint", |d| {
            d["token_endpoint"] = json!("https://");
        }),
    ];

    for (index, (label, mutate)) in cases.iter().enumerate() {
        let mut broken = valid.clone();
        mutate(&mut broken);
        let fx = fixture(
            &root.path().join(format!("case-{index}")),
            true,
            Some(&json!({ "gmail-personal": broken })),
        );
        assert!(
            Config::load_evaluated(Some(&fx.config)).is_err(),
            "descriptor case must be rejected: {label}"
        );
    }
    // `shared` and `external` acceptance is NOT asserted here: it cannot be
    // discriminated from a mode-specific rejection without inventing an
    // external_strategy fixture. Deferred, see NOTES.md.
}

/// #2263: a `file:` `client_secret_ref` must name an absolute path at load.
/// The reject table carries the two failing rows; this pins the accepted form
/// and the refusal text.
#[test]
fn a_file_client_secret_ref_must_be_absolute() {
    let root = tempfile::TempDir::new().unwrap();
    let valid = google_descriptor(
        "1000.apps.googleusercontent.com",
        "https://www.googleapis.com/auth/gmail.readonly",
    );

    // ANCHOR (#2263): an absolute `file:` client secret reference loads. It is
    // read at token time, so this case creates no file. Without it the two
    // `file:` reject rows are satisfied by refusing every `file:`.
    let mut file_ref = valid.clone();
    file_ref["client_secret_ref"] = json!(format!(
        "file:{}",
        root.path().join("client-secret").display()
    ));
    let file_fixture = fixture(
        &root.path().join("file-ref"),
        true,
        Some(&json!({ "gmail-personal": file_ref })),
    );
    Config::load_evaluated(Some(&file_fixture.config))
        .expect("an absolute file: client_secret_ref must be accepted");

    // #2263: both `file:` rows fail for the load-time path rule, not for some
    // later check that also makes the load fail.
    for (index, reference) in ["file:", "file:secrets/client"].into_iter().enumerate() {
        let mut broken = valid.clone();
        broken["client_secret_ref"] = json!(reference);
        let fx = fixture(
            &root.path().join(format!("file-ref-case-{index}")),
            true,
            Some(&json!({ "gmail-personal": broken })),
        );
        let err = Config::load_evaluated(Some(&fx.config))
            .expect_err("a non-absolute file: client_secret_ref must be refused");
        assert!(
            err.to_string()
                .contains("client_secret_ref file: must name an absolute path"),
            "{reference}: {err}"
        );
    }
}

#[test]
fn managed_descriptor_requires_accounts_enabled_while_disabled_store_only_stays_accepted() {
    let root = tempfile::TempDir::new().unwrap();

    let with_descriptor = fixture(
        &root.path().join("with-descriptor"),
        false,
        Some(&json!({
            "gmail-personal": google_descriptor(
                "1000.apps.googleusercontent.com",
                "https://www.googleapis.com/auth/gmail.readonly"
            )
        })),
    );
    let err = Config::load_evaluated(Some(&with_descriptor.config))
        .expect_err("personal_managed descriptor under accounts.enabled=false must reject");
    // `AccountsConfigError::NotEnabled` names this field verbatim.
    assert!(
        err.to_string()
            .contains("accounts.enabled must be true for a personal_managed descriptor"),
        "rejection must name the enabled requirement: {err}"
    );

    // CONTROL: the identical block WITHOUT descriptors is an explicitly
    // disabled store-only configuration, and stays accepted and intact.
    let store_only = fixture(&root.path().join("store-only"), false, None);
    let evaluated = Config::load_evaluated(Some(&store_only.config))
        .expect("explicitly disabled store-only accounts block must remain accepted");
    let dumped = serde_json::to_value(&evaluated.config).expect("Config must serialize");
    assert_eq!(dumped["accounts"]["enabled"], false);
    assert_eq!(dumped["accounts"]["instance_id"], "gateway-a");
    assert!(!matches!(
        dumped["accounts"].get("descriptors"),
        Some(value) if !value.is_null()
    ));
}

/// Google's revoke removes the user's grant for every client in the same
/// Cloud project, and config cannot see a client's project, so startup allows
/// at most one `personal_managed` descriptor whose issuer is Google's,
/// whatever its client id or provider label.
#[test]
fn a_second_google_descriptor_is_refused_at_startup() {
    const GMAIL: &str = "https://www.googleapis.com/auth/gmail.readonly";
    const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.readonly";
    const FIRST: &str = "1000.apps.googleusercontent.com";
    let root = tempfile::TempDir::new().unwrap();
    let mut relabelled = google_descriptor("2000.apps.googleusercontent.com", CALENDAR);
    relabelled["provider"] = json!("workspace");

    // Distinct clients, one client shared by two descriptors, and Google's
    // issuer under another provider label: all refused, naming both account
    // ids and the project-wide revoke reason.
    for (dir, second) in [
        (
            "distinct",
            google_descriptor("2000.apps.googleusercontent.com", CALENDAR),
        ),
        ("shared", google_descriptor(FIRST, CALENDAR)),
        ("relabelled", relabelled),
    ] {
        let fx = fixture(
            &root.path().join(dir),
            true,
            Some(&json!({
                "a-gmail": google_descriptor(FIRST, GMAIL),
                "b-calendar": second,
            })),
        );
        let err = Config::load_evaluated(Some(&fx.config))
            .expect_err("a second Google descriptor must be refused");
        let text = err.to_string();
        assert!(
            text.contains("accounts.descriptors[a-gmail] and accounts.descriptors[b-calendar]")
                && text.contains("only one personal_managed Google descriptor")
                && text.contains("every client in the same Cloud project"),
            "{dir}: {text}"
        );
    }

    // ANCHOR: one Google descriptor loads.
    let one = fixture(
        &root.path().join("one-google"),
        true,
        Some(&json!({ "a-gmail": google_descriptor(FIRST, GMAIL) })),
    );
    Config::load_evaluated(Some(&one.config)).expect("one Google descriptor must be accepted");

    // ANCHOR: a non-Google second descriptor is unaffected.
    let mixed = fixture(
        &root.path().join("one-google-one-other"),
        true,
        Some(&two_descriptors_one_google()),
    );
    Config::load_evaluated(Some(&mixed.config))
        .expect("one Google plus one non-Google descriptor must be accepted");

    // ANCHOR: the count is personal_managed only. A shared descriptor on
    // Google's issuer holds no custody and revokes nothing, so it loads.
    let mut shared = google_descriptor("2000.apps.googleusercontent.com", CALENDAR);
    shared["mode"] = json!("shared");
    let managed_and_shared = fixture(
        &root.path().join("one-google-one-shared"),
        true,
        Some(&json!({ "a-gmail": google_descriptor(FIRST, GMAIL), "b-calendar": shared })),
    );
    Config::load_evaluated(Some(&managed_and_shared.config))
        .expect("one managed Google plus one shared Google-issuer descriptor must be accepted");

    // ANCHOR: the match is byte-exact, as the later metadata issuer check is.
    // An issuer one trailing slash away is not Google's, so a host-wise
    // matcher that refused it would go red here.
    let mut slashed = google_descriptor("2000.apps.googleusercontent.com", CALENDAR);
    slashed["issuer"] = json!("https://accounts.google.com/");
    let near = fixture(
        &root.path().join("one-google-one-slashed"),
        true,
        Some(&json!({
            "a-gmail": google_descriptor(FIRST, GMAIL),
            "b-calendar": slashed,
        })),
    );
    Config::load_evaluated(Some(&near.config))
        .expect("an issuer that is not byte-equal to Google's is not Google's");
}
