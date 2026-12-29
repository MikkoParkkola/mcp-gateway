// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Gateway secrets in the default macOS keychain (ADR-028).
//!
//! Apple's `security` tool does the storing, reading and removing, since an
//! item belongs to its creator and our own binary changes with every release.
//! Before the tool is asked for a value, the library tells us two things
//! without any dialog: did the tool create this item, and is the keychain open.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};

use super::keychain::{BOUND, KeychainError, KeychainRead, Removal, WipedBytes, bounded};
use super::keychain_child::{Finished, run};
use crate::secret_store::{SecretStore, StoreError, StoreKind};

const TOOL: &str = "/usr/bin/security";
const OWNER: &str = "mcp-gateway";
/// Written as an item's comment; absent on items the tool may not open.
const COMMENT: &str = "mcp-gateway";
/// Tells an encoded value from one somebody typed.
const ENCODED: &str = "mcp-gateway:base64:";

const LARGEST: usize = 2_560;
/// What one input line of the tool can hold, line end counted.
const INPUT_LINE: usize = 4_097;
/// The tool silently shortens typed input of 128 bytes and up.
const TYPED: usize = 127;

const NOT_FOUND: i32 = -25_300;
const NEEDS_PASSWORD: [i32; 2] = [-25_293, -25_308];
/// The tool exits with a status's lowest byte: 44 is -25300, 45 is -25299.
const ABSENT: Option<i32> = Some(44);
const TAKEN: Option<i32> = Some(45);

pub(crate) struct MacKeychain {
    #[cfg(test)]
    pinned: Option<String>,
    bound: Duration,
    /// Rows use this to make the library look slow.
    delay: Duration,
}

impl MacKeychain {
    pub(crate) fn default_keychain() -> Self {
        let _ = silence();
        Self {
            #[cfg(test)]
            pinned: None,
            bound: BOUND,
            delay: Duration::ZERO,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_keychain(file: &std::path::Path, bound: Duration, delay: Duration) -> Self {
        let _ = silence();
        Self {
            pinned: Some(file.to_str().expect("UTF-8").to_owned()),
            bound,
            delay,
        }
    }

    /// Starts the clock. Call it on the thread that set up a stand-in.
    fn begin(&self) -> Call {
        Call {
            tool: tool(),
            #[cfg(test)]
            pinned: self.pinned.clone(),
            ends: Instant::now() + self.bound,
            delay: self.delay,
        }
    }

    fn removal(&self, name: &str) -> Removal {
        let call = self.begin();
        let name = name.to_owned();
        Box::new(move || call.remove(&name))
    }
}

fn tool() -> PathBuf {
    #[cfg(test)]
    if let Some(script) = super::keychain::security_program::current() {
        return script;
    }
    PathBuf::from(TOOL)
}

#[cfg(test)]
const SWITCH: &str = "MCP_GW_TEST_LOGIN_KEYCHAIN";

/// The first variable that says this is no hosted runner whose step asked for
/// the rows on its own keychain; None there.
#[cfg(test)]
pub(super) fn not_hosted(var: impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    [
        (SWITCH, "1"),
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
    ]
    .into_iter()
    .find(|(name, want)| var(name).as_deref() != Some(*want))
    .map(|(name, _)| name)
}

/// Keeps rows away from the keychains of whoever runs them: without a stand-in
/// the real tool answers only on such a runner.
#[cfg(test)]
fn off_limits(tool: &std::path::Path) -> Result<(), KeychainError> {
    let hosted = not_hosted(|name| std::env::var(name).ok()).is_none();
    if hosted || tool != std::path::Path::new(TOOL) {
        return Ok(());
    }
    Err(unavailable("test builds leave a person's keychains alone"))
}

/// One operation, everything it does sharing a single time limit.
struct Call {
    tool: PathBuf,
    #[cfg(test)]
    pinned: Option<String>,
    ends: Instant,
    delay: Duration,
}

enum Item {
    Absent,
    Foreign,
    Ours,
}

impl Call {
    fn remaining(&self) -> Duration {
        self.ends.saturating_duration_since(Instant::now())
    }

    fn ask(&self, args: &[&str]) -> Result<Finished, KeychainError> {
        run(&self.tool, args, None, self.remaining())
    }

    fn file(&self) -> Result<String, KeychainError> {
        #[cfg(test)]
        {
            if let Some(file) = &self.pinned {
                return Ok(file.clone());
            }
            off_limits(&self.tool)?;
        }
        let reply = self.ask(&["default-keychain"])?;
        let text = String::from_utf8_lossy(reply.stdout.expose_bytes());
        match keychain_file(&text) {
            Some(file) if reply.code == Some(0) => Ok(file),
            _ => Err(unavailable(
                "macOS did not say which keychain is the default",
            )),
        }
    }

    /// The item as the library shows it, and whether the keychain is open.
    fn inspect(&self, file: &str, name: &str) -> Result<(Item, bool), KeychainError> {
        silence()?;
        let (file, name) = (file.to_owned(), name.to_owned());
        bounded(self.remaining(), self.delay, move || {
            let status = |code: i32| unavailable(&format!("macOS status {code}"));
            let mut keychain = SecKeychain::open(&file).map_err(|e| status(e.code()))?;
            let found = ItemSearchOptions::new()
                .keychains(std::slice::from_ref(&keychain))
                .class(ItemClass::generic_password())
                .account(OWNER)
                .service(&name)
                .limit(Limit::Max(1))
                .load_attributes(true)
                .search();
            let item = match found {
                Err(e) if e.code() == NOT_FOUND => Item::Absent,
                Err(e) => return Err(status(e.code())),
                Ok(items) => items.first().map_or(Item::Absent, |item| {
                    let shown = item.simplify_dict().unwrap_or_default();
                    match shown.get("icmt") {
                        Some(comment) if comment == COMMENT => Item::Ours,
                        _ => Item::Foreign,
                    }
                }),
            };
            // No password given and no dialog allowed, so a closed one stays closed.
            match keychain.unlock(None) {
                Ok(()) => Ok((item, true)),
                Err(e) if NEEDS_PASSWORD.contains(&e.code()) => Ok((item, false)),
                Err(e) => Err(status(e.code())),
            }
        })
    }

    fn fetch(&self, file: &str, name: &str) -> Result<WipedBytes, KeychainError> {
        match self.inspect(file, name)? {
            (Item::Absent, _) => return Err(KeychainError::Missing),
            (Item::Foreign, _) => return Err(KeychainError::Refused(advice(name, file))),
            (Item::Ours, false) => return Err(KeychainError::Locked),
            (Item::Ours, true) => {}
        }
        let query = ["find-generic-password", "-a", OWNER, "-s", name, "-w", file];
        let reply = self.ask(&query)?;
        if reply.code != Some(0) {
            return Err(gave_up("read", reply.code));
        }
        match decode(&reply.stdout)? {
            Value::Typed(text) if text.expose_bytes().len() >= TYPED => {
                Err(KeychainError::Refused(format!(
                    "a typed value of {TYPED} bytes or more may have lost its end; keep it in an \
                     owner-only file and refer to that with `file:`"
                )))
            }
            Value::Typed(bytes) | Value::Encoded(bytes) => Ok(bytes),
        }
    }

    fn add(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        let file = self.file().map_err(for_writer)?;
        let line = add_command(name, value, &file)?;
        let (_, open) = self.inspect(&file, name).map_err(for_writer)?;
        if !open {
            return Err(for_writer(KeychainError::Locked));
        }
        let input = Some(line.expose_bytes());
        let reply = run(&self.tool, &["-i"], input, self.remaining()).map_err(for_writer)?;
        if reply.code == TAKEN {
            match self.inspect(&file, name) {
                Ok((Item::Absent, _)) => {}
                Ok(_) => return Err(StoreError::Exists),
                // The item may be somebody else's. After a definite failure
                // the caller would take it for its own and delete it.
                Err(_) => return Err(StoreError::TimedOut),
            }
        }
        match reply.code {
            Some(0) => {}
            None => return Err(StoreError::TimedOut),
            code => return Err(for_writer(gave_up("write", code))),
        }
        let kept = self.fetch(&file, name);
        if kept.is_ok_and(|kept| kept.expose_bytes() == value) {
            return Ok(());
        }
        // A definite failure would make the caller delete the item. This one
        // is uncertain, so it stays, together with its record.
        tracing::warn!(entry = %name, "a new keychain entry did not read back as written");
        Err(StoreError::TimedOut)
    }

    fn remove(&self, name: &str) -> Result<(), KeychainError> {
        let file = self.file()?;
        match self.inspect(&file, name)? {
            (Item::Absent, _) => return Ok(()),
            (_, false) => return Err(KeychainError::Locked),
            (_, true) => {}
        }
        let reply = self.ask(&["delete-generic-password", "-a", OWNER, "-s", name, &file])?;
        match self.inspect(&file, name)? {
            (Item::Absent, _) => Ok(()),
            _ => Err(gave_up("delete", reply.code)),
        }
    }
}

/// Reads the answer to `security default-keychain`. ASCII paths come quoted.
/// Hex first for other paths is how the tool lists items; not yet measured here.
pub(super) fn keychain_file(reply: &str) -> Option<String> {
    let reply = reply.trim();
    let file = match reply.strip_prefix("0x") {
        Some(rest) => {
            let (digits, _) = rest.split_once(' ')?;
            String::from_utf8(hex::decode(digits).ok()?).ok()?
        }
        None => reply.strip_prefix('"')?.strip_suffix('"')?.to_owned(),
    };
    file.starts_with('/').then_some(file)
}

/// The secret travels on standard input, where no process list shows it.
fn add_command(name: &str, value: &[u8], file: &str) -> Result<WipedBytes, StoreError> {
    if value.len() > LARGEST {
        let (limit, store) = (LARGEST, StoreKind::Keychain);
        return Err(StoreError::TooLarge { limit, store });
    }
    // Both end up in a command line that the tool splits itself.
    let splits = |c: char| c == '"' || c == '\\' || c.is_control();
    if !super::secret_ref::is_keychain_name(name) || file.contains(splits) {
        let why = "the entry's name or the keychain's path has a character that is not allowed";
        return Err(StoreError::Unavailable(why.into()));
    }
    // Sized up front: a growing buffer would leave pieces of the secret around.
    let mut line = String::with_capacity(INPUT_LINE + file.len());
    for part in [
        "add-generic-password -a ",
        OWNER,
        " -j ",
        COMMENT,
        " -s ",
        name,
    ] {
        line.push_str(part);
    }
    line.push_str(" -w ");
    line.push_str(ENCODED);
    STANDARD.encode_string(value, &mut line);
    for part in [" \"", file, "\"\n"] {
        line.push_str(part);
    }
    let line = WipedBytes::new(line.into_bytes());
    if line.expose_bytes().len() > INPUT_LINE {
        return Err(StoreError::Unavailable(
            "the keychain's path is too long".into(),
        ));
    }
    Ok(line)
}

enum Value {
    Encoded(WipedBytes),
    Typed(WipedBytes),
}

/// Drops the single line end that the tool prints after a value.
fn decode(printed: &WipedBytes) -> Result<Value, KeychainError> {
    let printed = printed.expose_bytes();
    let held = printed.strip_suffix(b"\n").unwrap_or(printed);
    let Some(text) = held.strip_prefix(ENCODED.as_bytes()) else {
        return Ok(Value::Typed(WipedBytes::new(held.to_vec())));
    };
    // Owned here, so what a broken text leaves half decoded is wiped as well.
    let mut room = vec![0; base64::decoded_len_estimate(text.len())];
    let length = STANDARD.decode_slice(text, &mut room);
    if let Ok(length) = &length {
        room.truncate(*length);
    }
    let bytes = WipedBytes::new(room);
    match length {
        Ok(_) => Ok(Value::Encoded(bytes)),
        Err(_) => Err(KeychainError::Refused(
            "what it holds is not valid base64".into(),
        )),
    }
}

/// For `{keychain.NAME}` and capability credentials. People created those by
/// hand, in any keychain and under any account, so only the service counts.
pub(crate) fn lookup_service(service: &str) -> Result<Option<String>, KeychainError> {
    let tool = tool();
    #[cfg(test)]
    off_limits(&tool)?;
    let reply = run(
        &tool,
        &["find-generic-password", "-s", service, "-w"],
        None,
        BOUND,
    )
    .map_err(|error| match error {
        KeychainError::Timeout => KeychainError::Refused(no_answer(service)),
        other => other,
    })?;
    match reply.code {
        Some(0) => {}
        ABSENT => return Ok(None),
        code => return Err(gave_up("read", code)),
    }
    let (bytes, typed) = match decode(&reply.stdout)? {
        Value::Encoded(bytes) => (bytes, false),
        Value::Typed(bytes) => (bytes, true),
    };
    // Trimmed while borrowed: the text handed out is the only plain copy.
    let text = String::from_utf8_lossy(bytes.expose_bytes());
    let text: &str = if typed { text.trim() } else { &text };
    Ok(Some(text.to_owned()))
}

fn no_answer(service: &str) -> String {
    format!(
        "`security` gave no answer in {} s. Most likely macOS opened a window asking for \
         permission. Run this once in a terminal and choose \"Always Allow\"; it prints the \
         value:\n  security find-generic-password -s {} -w",
        BOUND.as_secs(),
        shell_word(service)
    )
}

pub(crate) fn how_to_add(service: &str) -> String {
    format!(
        "Create it with:\n  security add-generic-password -a {OWNER} -j {COMMENT} -s {} -w\n\
         It then asks for the value: plain ASCII, shorter than {TYPED} bytes.",
        shell_word(service)
    )
}

fn shell_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn advice(name: &str, file: &str) -> String {
    let file = shell_word(file);
    format!(
        "an earlier version or some other program created it, and macOS shares it with nobody \
         else. To move the value to a new entry:\n\
         1. Show it (macOS will ask you to allow this):\n   \
         security find-generic-password -a {OWNER} -s '{name}' -w {file}\n\
         2. Store it again, typing it when asked:\n   \
         security add-generic-password -a {OWNER} -j {COMMENT} -s '{name}-2' -w\n\
         3. Put keychain:{name}-2 where the configuration now says keychain:{name}.\n\
         Step 1 prints a non-ASCII value as hex, and step 2 cannot take one of {TYPED} bytes or \
         more. For those, write the original value to an owner-only file and use `file:`. Remove \
         the old entry only after the gateway has started"
    )
}

fn unavailable(why: &str) -> KeychainError {
    KeychainError::Unavailable(why.to_owned())
}

/// Carries the exit code alone; the tool's messages may quote its input.
fn gave_up(verb: &str, code: Option<i32>) -> KeychainError {
    let code = code.map_or("none".to_owned(), |code| code.to_string());
    unavailable(&format!(
        "`security` did not {verb} the entry, exit code {code}"
    ))
}

/// Forbids keychain dialogs until this process ends.
fn silence() -> Result<(), KeychainError> {
    static HELD: OnceLock<Option<KeychainUserInteractionLock>> = OnceLock::new();
    HELD.get_or_init(|| SecKeychain::disable_user_interaction().ok())
        .as_ref()
        .map(|_| ())
        .ok_or_else(|| unavailable("macOS would not turn its password dialogs off"))
}

fn for_writer(error: KeychainError) -> StoreError {
    match error {
        KeychainError::Timeout => StoreError::TimedOut,
        KeychainError::Unavailable(why) => StoreError::Unavailable(why),
        KeychainError::Refused(why) => StoreError::Failed(why),
        other => StoreError::Unavailable(other.reason()),
    }
}

impl KeychainRead for MacKeychain {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        let call = self.begin();
        call.fetch(&call.file()?, name)
    }
}

impl SecretStore for MacKeychain {
    fn kind(&self) -> StoreKind {
        StoreKind::Keychain
    }

    fn limit(&self) -> usize {
        LARGEST
    }

    fn probe(&self) -> Result<(), StoreError> {
        let call = self.begin();
        let seen = call
            .file()
            .and_then(|file| call.inspect(&file, "mcp-gateway.probe.absent"));
        match seen {
            Ok((Item::Absent, _)) => Ok(()),
            Ok(_) => Err(StoreError::Unavailable("the probe's name is in use".into())),
            // Nothing was written, so a slow answer is not an open question.
            Err(error) => Err(StoreError::Unavailable(error.reason())),
        }
    }

    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        let call = self.begin();
        let file = call.file().map_err(for_writer)?;
        let (item, _) = call.inspect(&file, name).map_err(for_writer)?;
        Ok(!matches!(item, Item::Absent))
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        self.begin().add(name, value)?;
        Ok(format!("keychain:{name}"))
    }

    crate::config::keychain::bounded_deletes!(for_writer, silence);
}
