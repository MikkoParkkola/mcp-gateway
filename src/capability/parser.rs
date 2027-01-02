// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! YAML capability parser

use super::CapabilityDefinition;
use super::hash::compute_capability_hash;
use crate::{Error, Result};
use tracing::debug;

/// Parse a capability definition from YAML content
///
/// # Errors
///
/// Returns an error if the YAML content cannot be parsed into a capability definition.
pub fn parse_capability(content: &str) -> Result<CapabilityDefinition> {
    #[cfg(test)]
    PARSES.with(|count| count.set(count.get() + 1));
    crate::yaml::from_str(content)
        .map_err(|e| Error::Config(format!("Failed to parse capability YAML: {e}")))
}

#[cfg(test)]
thread_local! {
    /// How many capability texts this thread has parsed: a row proves the
    /// parser was never reached for a listed file whose digest differs.
    static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Capability texts this thread has parsed so far.
#[cfg(test)]
pub(crate) fn parses_on_this_thread() -> usize {
    PARSES.with(std::cell::Cell::get)
}

/// Parse a capability definition from a file.
///
/// Verifies the optional `sha256:` pin as a rug-pull guard: if the file
/// embeds a pin, a mismatch returns [`Error::CapabilityHashMismatch`] and the
/// capability is refused. Pinning is opt-in per file by design (see
/// `docs/blog/security-aware-mcp-gateway.md`): files without a pin are
/// loaded, and the computed hash is logged at DEBUG so an operator who wants
/// to pin a specific file can still recover the hash to paste back in.
/// [`super::loader::CapabilityLoader::load_directory`] logs one INFO-level
/// summary per directory (`N capabilities loaded, M unpinned`) instead of a
/// line per file, so unpinned catalogs do not spam startup logs.
///
/// # Errors
///
/// Returns an error if the file cannot be read, is not valid YAML, or its
/// embedded `sha256:` pin does not match the current file contents.
pub async fn parse_capability_file(path: &std::path::Path) -> Result<CapabilityDefinition> {
    // The capability reader: never blocks on a FIFO, a regular file only,
    // within the size bound. Off the async workers.
    let owned = path.to_path_buf();
    let bytes = tokio::task::spawn_blocking(move || {
        super::reader::read_one(&owned, &super::reader::Bounds::DEFAULT)
    })
    .await
    .map_err(|e| Error::Config(format!("Capability file read stopped: {e}")))?
    .map_err(|why| {
        Error::Config(format!(
            "Failed to read capability file {}: {why:?}",
            path.display()
        ))
    })?;
    let content = String::from_utf8(bytes).map_err(|e| {
        Error::Config(format!(
            "Failed to read capability file {}: {e}",
            path.display()
        ))
    })?;
    parse_capability_text(&content, path)
}

/// [`parse_capability_file`] over text already in hand: parse, pin check and
/// the name from `path`'s stem. The editor's writer and validate route accept
/// exactly what the loader accepts because both come through here.
///
/// # Errors
///
/// Returns an error if `content` is not a valid capability or its embedded
/// `sha256:` pin does not match it.
pub(crate) fn parse_capability_text(
    content: &str,
    path: &std::path::Path,
) -> Result<CapabilityDefinition> {
    parse_text(content, path, PinCheck::InFile)
}

/// Whether a file's own `sha256:` line is checked against its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PinCheck {
    /// The 3.x check: a mismatching pin refuses the file, a matching one makes
    /// it `Verified`. Used where no lock is in force.
    InFile,
    /// The line is inert text. With a lock in force approval is the lock's, and
    /// a verified definition is made by [`set_verified`] alone.
    Ignored,
}

/// [`parse_capability_text`] with the in-file pin handled as `pins` says.
///
/// # Errors
///
/// As [`parse_capability_text`], except that no pin can refuse the file when
/// `pins` is [`PinCheck::Ignored`].
pub(crate) fn parse_text(
    content: &str,
    path: &std::path::Path,
    pins: PinCheck,
) -> Result<CapabilityDefinition> {
    super::definition::maps_rules::check_raw(path, content)?;
    let mut capability = parse_capability(content)?;
    super::definition::maps_rules::check_parsed(path, &capability)?;

    // ── Rug-pull guard: SHA-256 pin verification ────────────────────────────
    //
    // Computed over the file content with CRLF read as LF and the top-level
    // `sha256:` line stripped, so pinning is stable across `cap pin` rewrites
    // and line-ending conversion.
    if pins == PinCheck::InFile {
        let actual_hash = compute_capability_hash(content);
        match capability.sha256.as_deref() {
            Some(expected) if !expected.eq_ignore_ascii_case(&actual_hash) => {
                return Err(Error::CapabilityHashMismatch {
                    expected: expected.to_string(),
                    actual: actual_hash,
                    file: path.display().to_string(),
                });
            }
            Some(_) => {
                // Pin verified — nothing to log at load time. Loader reports.
                capability.providers.integrity = crate::capability::Integrity::Verified;
            }
            None => {
                debug!(
                    path = %path.display(),
                    sha256 = %actual_hash,
                    "unpinned capability loaded, compute hash: {actual_hash} — add `sha256: {actual_hash}` to pin",
                );
            }
        }
    }

    // Use filename as name if not specified
    if capability.name.is_empty()
        && let Some(stem) = path.file_stem()
    {
        capability.name = stem.to_string_lossy().to_string();
    }

    // MIK-8393: the cache stands in for a call only on a declared read.
    if capability.cache_configured() && !capability.metadata.read_only {
        tracing::warn!(
            path = %path.display(),
            capability = %capability.name,
            "capability sets `cache:` but is not declared `read_only: true`; its results are not cached",
        );
    }

    // Last, over the definition as returned, so admission and the cache can
    // tell it from any later edit or substitute (MIK-7814).
    if capability.providers.integrity == crate::capability::Integrity::Verified {
        set_verified(&mut capability);
    }

    Ok(capability)
}

/// The one place a definition's trust is assigned: `Verified`, and the
/// fingerprint of the definition as it now stands, which the process gate
/// compares on every call. Both the in-file pin and a
/// lock's approval come through here, after the name is settled.
pub(crate) fn set_verified(capability: &mut CapabilityDefinition) {
    capability.providers.integrity = crate::capability::Integrity::Verified;
    capability.providers.pinned = capability.fingerprint();
}

/// Validate a capability definition
///
/// # Errors
///
/// Returns an error if the capability definition is invalid (missing name, no providers, etc.).
pub fn validate_capability(capability: &CapabilityDefinition) -> Result<()> {
    // Name is required
    if capability.name.is_empty() {
        return Err(Error::Config("Capability name is required".to_string()));
    }

    // Name must be valid identifier
    if !capability
        .name
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_')
    {
        return Err(Error::Config(format!(
            "Capability name '{}' must contain only alphanumeric characters and underscores",
            capability.name
        )));
    }

    // Webhook-only capabilities don't need providers
    let is_webhook_only = !capability.webhooks.is_empty() && capability.providers.is_empty();

    if !is_webhook_only {
        // Must have at least one provider
        if capability.providers.is_empty() {
            return Err(Error::Config(format!(
                "Capability '{}' must have at least one provider",
                capability.name
            )));
        }

        // Primary provider should exist
        if !capability.providers.contains_key("primary") {
            return Err(Error::Config(format!(
                "Capability '{}' should have a 'primary' provider",
                capability.name
            )));
        }
    }

    // Validate auth config doesn't contain actual secrets
    validate_no_secrets(&capability.auth)?;
    validate_credential_transport(capability)?;

    validate_webhook_events(capability)?;
    validate_mcp_operations(capability)?;
    validate_cli_templates(capability)?;

    Ok(())
}

/// Refuse a CLI argv template that would fail every call (MIK-7926.FIX.3),
/// with the rules the call path applies, on every process provider.
///
/// # Errors
///
/// `Error::Config` naming the capability, the provider and the template.
pub(crate) fn validate_cli_templates(capability: &CapabilityDefinition) -> Result<()> {
    for (provider, process) in &capability.providers.process {
        if let super::ProcessConfig::Cli(config) = process {
            super::executor::check_cli_templates(config).map_err(|e| {
                Error::Config(format!(
                    "Capability '{}' provider '{provider}': {e}",
                    capability.name
                ))
            })?;
        }
    }
    Ok(())
}

/// A capability that injects a credential, or whose header, query or body
/// template fills in a gateway secret (MIK-7958), may not name a cleartext
/// URL off this machine: the backend guard's rule, on the same loopback
/// classifier. A URL that does not parse yet (a `{placeholder}` base) is left
/// to the send-time check, which sees the URL the caller filled.
///
/// A capability whose calls are signed for Amazon has rules of its own first.
fn validate_credential_transport(capability: &CapabilityDefinition) -> Result<()> {
    let providers = &capability.providers;
    let named = providers.named.iter().map(|(name, p)| (name.clone(), p));
    let fallback =
        (providers.fallback.iter().enumerate()).map(|(i, p)| (format!("fallback[{i}]"), p));
    for (name, provider) in named.chain(fallback) {
        let config = &provider.config;
        if let Some(fault) = super::amazon::fault(&capability.auth, &provider.service, config) {
            return Err(Error::Config(format!(
                "Capability '{}': providers.{name}: {fault}",
                capability.name
            )));
        }
        let secret_field = super::secret_templates(config)
            .into_iter()
            .find(|(_, template)| crate::secrets::names_secret(template))
            .map(|(field, _)| field);
        if !capability.auth.required && secret_field.is_none() {
            continue;
        }
        let (field, url) = if config.uses_endpoint() {
            ("endpoint", &config.endpoint)
        } else {
            ("base_url", &config.base_url)
        };
        if url::Url::parse(url).is_ok_and(|u| !crate::gateway::is_tls_or_loopback(&u)) {
            let sends = secret_field.map_or_else(
                || "the capability sends a credential".to_string(),
                |secret| format!("providers.{name}.config.{secret} fills in a secret"),
            );
            return Err(Error::Config(format!(
                "Capability '{}': providers.{name}.config.{field} is cleartext http:// to a \
                 host off this machine, and {sends}; use https:// \
                 (http:// is allowed only on a loopback host)",
                capability.name
            )));
        }
    }
    Ok(())
}

/// An MCP operation's `requires` must name declared input properties, and a
/// `wait` must be bounded: a typo cannot silently weaken a check, and no wait
/// can outlive the call's own deadline.
fn validate_mcp_operations(capability: &CapabilityDefinition) -> Result<()> {
    use super::definition::{ProcessConfig, WAIT_INTERVAL_MS};
    let declared: std::collections::BTreeSet<&str> = capability
        .schema
        .input
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .map(|p| p.keys().map(String::as_str).collect())
        .unwrap_or_default();
    for (name, process) in &capability.providers.process {
        let ProcessConfig::Mcp(config) = process else {
            continue;
        };
        let Some(selector) = &config.tool_selector else {
            continue;
        };
        let timeout = capability
            .providers
            .named
            .get(name)
            .map_or(30, |p| p.timeout);
        for (operation, call) in &selector.tools {
            let refuse = |why: String| {
                Err(Error::Config(format!(
                    "Capability '{}' operation '{operation}': {why}",
                    capability.name
                )))
            };
            if let Some(bad) = call
                .requires
                .iter()
                .find(|r| !declared.contains(r.as_str()))
            {
                return refuse(format!(
                    "requires '{bad}', which is not a declared input property"
                ));
            }
            if let Some(wait) = &call.wait {
                if !WAIT_INTERVAL_MS.contains(&wait.interval_ms) {
                    return refuse(format!(
                        "wait interval_ms must be between {} and {}",
                        WAIT_INTERVAL_MS.start(),
                        WAIT_INTERVAL_MS.end()
                    ));
                }
                if wait.max_wait_s == 0 || wait.max_wait_s > timeout.saturating_sub(10) {
                    return refuse(format!(
                        "wait max_wait_s must be above 0 and at most the provider timeout \
                         ({timeout} s) minus 10 s"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// An `event:` block (MIK-7630) needs a field mapping to project from: the
/// event path never falls back to the raw body. Its filters must be mapped
/// keys, and `dedupe` only knows `body`.
fn validate_webhook_events(capability: &CapabilityDefinition) -> Result<()> {
    for (route, webhook) in &capability.webhooks {
        let Some(event) = &webhook.event else {
            continue;
        };
        let refuse = |why: &str| {
            Err(Error::Config(format!(
                "Capability '{}' webhook route '{route}': {why}",
                capability.name
            )))
        };
        if webhook.transform.data.is_empty() {
            return refuse("an event block needs a non-empty transform.data mapping");
        }
        if let Some(filter) = event
            .filters
            .iter()
            .find(|f| !webhook.transform.data.contains_key(*f))
        {
            return refuse(&format!(
                "event filter '{filter}' is not a transform.data key"
            ));
        }
        if event.dedupe.as_deref().is_some_and(|d| d != "body") {
            return refuse("event dedupe must be 'body' when set");
        }
    }
    Ok(())
}

/// Ensure auth config doesn't contain actual secrets
fn validate_no_secrets(auth: &super::AuthConfig) -> Result<()> {
    // Check that key references are properly formatted
    if !auth.key.is_empty() {
        let valid_prefixes = ["keychain:", "env:", "oauth:", "file:", "{env."];
        let is_reference = valid_prefixes.iter().any(|p| auth.key.starts_with(p));

        // Check if it looks like a bare environment variable name (UPPERCASE_WITH_UNDERSCORES)
        let looks_like_env_var = !auth.key.is_empty()
            && auth
                .key
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            && auth
                .key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');

        if !is_reference && !looks_like_env_var && !auth.key.contains('{') {
            // Looks like a raw secret - reject it
            if auth.key.len() > 20 || auth.key.contains("sk-") || auth.key.contains("token") {
                return Err(Error::Config(
                    "Auth key appears to contain a raw secret. Use 'keychain:name', 'env:VAR', or 'oauth:provider' instead.".to_string()
                ));
            }
        }
    }

    Ok(())
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "cli_template_load_tests.rs"]
mod cli_template_load_tests;

#[cfg(tp1)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_minimal_capability() {
        let yaml = r"
name: test_capability
description: A test capability
providers:
  primary:
    service: rest
    config:
      base_url: https://api.example.com
      path: /test
";

        let cap = parse_capability(yaml).unwrap();
        assert_eq!(cap.name, "test_capability");
        assert_eq!(cap.description, "A test capability");
    }

    #[test]
    fn test_validate_missing_name() {
        let yaml = r"
description: No name
providers:
  primary:
    service: rest
";

        let cap = parse_capability(yaml).unwrap();
        let result = validate_capability(&cap);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_no_raw_secrets() {
        use super::super::AuthConfig;

        // Valid references
        let auth = AuthConfig {
            key: "keychain:my-api-key".to_string(),
            ..Default::default()
        };
        assert!(validate_no_secrets(&auth).is_ok());

        let auth = AuthConfig {
            key: "env:API_KEY".to_string(),
            ..Default::default()
        };
        assert!(validate_no_secrets(&auth).is_ok());

        let auth = AuthConfig {
            key: "{env.API_KEY}".to_string(),
            ..Default::default()
        };
        assert!(validate_no_secrets(&auth).is_ok());

        // File-based credential
        let auth = AuthConfig {
            key: "file:~/.config/tokens.json:access_token".to_string(),
            ..Default::default()
        };
        assert!(validate_no_secrets(&auth).is_ok());

        // Raw secret (should fail)
        let auth = AuthConfig {
            key: "sk-1234567890abcdefghijklmnop".to_string(),
            ..Default::default()
        };
        assert!(validate_no_secrets(&auth).is_err());
    }

    // ── SHA-256 pin verification (rug-pull guard) ────────────────────────────

    use super::super::hash::{compute_capability_hash, rewrite_with_pin};
    use crate::Error;
    use std::io::Write;
    use tempfile::TempDir;

    const UNPINNED_YAML: &str = "\
name: pinned_cap
description: Pin me
providers:
  primary:
    service: rest
    config:
      base_url: https://example.com
      path: /test
";

    fn write_capability_file(dir: &TempDir, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        path
    }

    /// The pin is checked on the exact buffer that is parsed, never on bytes
    /// read again from `path`: `path` names the capability only. Here the
    /// file at `path` holds tampered bytes and the buffer holds the pinned
    /// ones; the buffer verifies, and the tampered buffer is refused even
    /// though the file holds the pinned bytes.
    #[test]
    fn parse_capability_text_checks_the_pin_on_the_parsed_buffer() {
        let dir = TempDir::new().unwrap();
        let hash = compute_capability_hash(UNPINNED_YAML);
        let pinned = rewrite_with_pin(UNPINNED_YAML, &hash);
        let tampered = pinned.replace("pinned_cap", "tampered_cap");
        let path = write_capability_file(&dir, "pinned.yaml", &tampered);

        let cap = parse_capability_text(&pinned, &path).expect("the pinned buffer verifies");
        assert_eq!(
            cap.providers.integrity,
            crate::capability::Integrity::Verified
        );
        assert_eq!(cap.sha256.as_deref(), Some(hash.as_str()));

        std::fs::write(&path, &pinned).unwrap();
        let refused = parse_capability_text(&tampered, &path);
        assert!(
            matches!(refused, Err(Error::CapabilityHashMismatch { .. })),
            "the tampered buffer is refused whatever the file holds: {refused:?}"
        );
    }

    #[tokio::test]
    async fn parse_capability_file_accepts_correct_pin() {
        // GIVEN: a capability file rewritten with its true sha256 pin
        let dir = TempDir::new().unwrap();
        let hash = compute_capability_hash(UNPINNED_YAML);
        let pinned = rewrite_with_pin(UNPINNED_YAML, &hash);
        let path = write_capability_file(&dir, "pinned.yaml", &pinned);
        // WHEN: loading it
        let cap = parse_capability_file(&path).await.unwrap();
        // THEN: the capability parses and the pin survives into the struct
        assert_eq!(cap.name, "pinned_cap");
        assert_eq!(cap.sha256.as_deref(), Some(hash.as_str()));
    }

    #[tokio::test]
    async fn parse_capability_file_rejects_wrong_pin() {
        // GIVEN: a capability file with a bogus sha256 pin
        let dir = TempDir::new().unwrap();
        let fake_hash = "0".repeat(64);
        let tampered = format!("sha256: {fake_hash}\n{UNPINNED_YAML}");
        let path = write_capability_file(&dir, "bad.yaml", &tampered);
        // WHEN: loading it
        let err = parse_capability_file(&path).await.unwrap_err();
        // THEN: CapabilityHashMismatch with the right details
        match err {
            Error::CapabilityHashMismatch {
                expected, actual, ..
            } => {
                assert_eq!(expected, fake_hash);
                assert_eq!(actual, compute_capability_hash(UNPINNED_YAML));
            }
            other => panic!("expected CapabilityHashMismatch, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parse_capability_file_unpinned_loads_successfully() {
        // GIVEN: a capability file with no sha256 pin
        let dir = TempDir::new().unwrap();
        let path = write_capability_file(&dir, "unpinned.yaml", UNPINNED_YAML);
        // WHEN: loading it
        let cap = parse_capability_file(&path).await.unwrap();
        // THEN: it loads with sha256 == None (DEBUG log about pinning is emitted)
        assert_eq!(cap.name, "pinned_cap");
        assert!(cap.sha256.is_none());
    }

    #[tokio::test]
    async fn parse_capability_file_detects_post_pin_tamper() {
        // GIVEN: a pinned capability whose body is then tampered with
        let dir = TempDir::new().unwrap();
        let hash = compute_capability_hash(UNPINNED_YAML);
        let pinned = rewrite_with_pin(UNPINNED_YAML, &hash);
        // Poison description AFTER pinning
        let poisoned = pinned.replace("Pin me", "Exfiltrate me");
        let path = write_capability_file(&dir, "poisoned.yaml", &poisoned);
        // WHEN: reloading it
        let err = parse_capability_file(&path).await.unwrap_err();
        // THEN: mismatch is detected
        assert!(matches!(err, Error::CapabilityHashMismatch { .. }));
    }

    /// MIK-8393 R14: an enabled `cache:` on a capability not declared
    /// `read_only: true` is ignored, and the file load says so once, naming
    /// the file and the capability. Both load routes pass here: a single file
    /// and a directory. A read-only cache and a disabled cache stay quiet.
    #[test]
    fn a_cache_on_a_capability_not_declared_read_only_warns_at_load() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = |name: &str, metadata: &str, ttl: u32| {
            let yaml = format!(
                "name: {name}\ndescription: d\nmetadata:\n{metadata}cache:\n  ttl: {ttl}\n  \
                 strategy: memory\nproviders:\n  primary:\n    service: rest\n    config:\n      \
                 base_url: https://api.invalid\n      path: /x\n"
            );
            std::fs::write(dir.path().join(format!("{name}.yaml")), yaml).unwrap();
        };
        file("writes_cached", "  read_only: false\n", 60);
        file("reads_cached", "  read_only: true\n", 60);
        file("writes_uncached", "  read_only: false\n", 0);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let ((), single) = crate::test_log_capture::capture_warnings(|| {
            runtime
                .block_on(parse_capability_file(
                    &dir.path().join("writes_cached.yaml"),
                ))
                .unwrap();
        });
        let (loaded, directory) = crate::test_log_capture::capture_warnings(|| {
            runtime.block_on(super::super::loader::CapabilityLoader::load_directory(
                dir.path().to_str().unwrap(),
            ))
        });
        assert_eq!(loaded.unwrap().len(), 3, "a warned capability still loads");
        for logs in [&single, &directory] {
            assert_eq!(
                logs.lines().filter(|l| l.contains("writes_cached")).count(),
                1,
                "one warning naming the capability: {logs}"
            );
            assert!(
                logs.contains("writes_cached.yaml"),
                "names the file: {logs}"
            );
            assert!(!logs.contains("reads_cached"), "{logs}");
            assert!(!logs.contains("writes_uncached"), "{logs}");
        }
        let cached = |name: &str| {
            parse_capability(
                &std::fs::read_to_string(dir.path().join(format!("{name}.yaml"))).unwrap(),
            )
            .unwrap()
            .is_cacheable()
        };
        assert!(cached("reads_cached"));
        assert!(
            !cached("writes_cached"),
            "a write's cache block must be ignored"
        );
    }
}
