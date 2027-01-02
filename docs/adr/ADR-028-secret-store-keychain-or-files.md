# ADR-028: Where UI saves put secrets: the OS keychain or owner-only files

- **Status**: Accepted, 2026-10-25
- **Relations**: extends ADR-016 (a second scoped `unsafe` module, §2a); amends ADR-024 (its secret sequence gains a store choice; its F5 is corrected)
- **Requirement:** full keychain support in 4.0.0, and the store is a user setting (OS keychain or owner-only secret files). Default: keychain where the OS provides one, otherwise files; the setting overrides.

## Context

| # | Fact | Where |
|---|---|---|
| F1 | ADR-024 F5 says gateway.yaml names a keychain entry as `{keychain.name}`. It does not: `SecretRef`, "the one grammar for whole-value secret references", has `env:NAME`, `file:/abs/path` and literal only | `src/config/secret_ref.rs:1-44` |
| F2 | `{keychain.X}` exists only in capability files and a backend's `secrets:` rules, read-only | `src/secrets.rs:198-260`, `src/secret_injection.rs:14` |
| F3 | Existing readers shell out: macOS `security find-generic-password -s NAME -w` (secret on stdout), Linux `secret-tool lookup service NAME` | `src/secrets.rs:198-250` |
| F4 | `security-framework` 3.7 is already in `Cargo.lock` (via rustls); its `passwords` module is a safe API | `Cargo.lock` |
| F5 | No Secret Service crate is in the tree; `secret-tool store` reads the secret from stdin | `Cargo.lock`; `secret-tool(1)` |
| F6 | Windows Credential Manager is Win32 (`CredWriteW` / `CredReadW` / `CredDeleteW`), callable only through `unsafe`; the crate denies `unsafe` outside ADR-016's one module | `src/lib.rs` `#![deny(unsafe_code)]`, ADR-016 |
| F7 | `file:` references are validated owner-only (mode on unix, protected DACL on Windows via ADR-016) | `src/config/secret_file.rs`, ADR-016 |

## Decision

### 1. Grammar

`SecretRef` gains `keychain:NAME`, accepted everywhere `env:` and `file:` are, because every secret field already parses through `SecretRef`.

Amended 2026-10-26 (B3): backend `env` and `headers` values did not parse through `SecretRef`; they had only `${VAR}` expansion, so a `keychain:` value written there reached the backend as text. They are now secret slots too. The written value is classified once. A whole-value `env:`, `file:` or `keychain:` reference resolves once, for an enabled backend, and its bytes are used verbatim, never read again as a reference. Anything else keeps `${VAR}` expansion, whose result is not classified. Every writer of a backend resolves its references before writing and refuses one that does not resolve, so it never reaches gateway.yaml. Display surfaces show the reference text, never the value.
- `NAME` matches `[A-Za-z0-9._-]{1,128}`.
- A config naming an entry that does not exist, or is empty, **fails validation with a message naming the entry**. It never resolves to an empty value, the same C4 rule as `env:`.
- On a platform without a keychain backend, a `keychain:` reference fails validation, naming the platform.

### 2. Per-OS backend

| OS | Read | Write / delete | Unsafe in our crate | New dependency |
|---|---|---|---|---|
| macOS | `/usr/bin/security`, after two checks through `security-framework` (amended 2026-12-29, rule 7) | create via `security -i`, the value on standard input (it refuses a duplicate itself: create-only) / `security delete-generic-password` | none | none (already locked, F4; becomes a direct macOS-only dependency) |
| Linux | `secret-tool lookup service NAME`, bounded and non-interactive (rule 5), stdout into a wiped buffer, no `trim()` | `secret-tool store --label=... service NAME` with the secret on **stdin**; `secret-tool clear service NAME` | none | none (runtime needs `libsecret-tools`, `libglib2.0-bin` and a Secret Service) |
| Windows | Credential Manager `CredReadW` | `CredWriteW` (`CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE`; create-only: `exists()` first under the vault lock, rule 3) / `CredDeleteW` | **one new scoped module**, `src/win_cred.rs` (ADR-016 extension, §2a) | none: the `Win32_Security_Credentials` feature of the already-direct `windows-sys` 0.61 |

#### 2a. ADR-016 extension: a second scoped `unsafe` module (option W1)

ADR-016 allowed one Windows-only file of `unsafe` code for owner-only DACLs. This decision allows a second, `src/win_cred.rs`, under the same rules:

- `#![allow(unsafe_code)]` only there, `#[cfg(windows)]`.
- Every export is a safe function (rule 8): `create(name, &[u8])`, `exists(name)`, `read(name) -> WipedBytes`, `delete(name)`. Callers never see a pointer, a handle or a Win32 type.
- Every `unsafe` block carries a `// SAFETY:` comment naming the contract it relies on:
  - buffer lengths;
  - NUL-terminated UTF-16 built and owned in the block;
  - `CredFree` only on a pointer from a `CredReadW` that returned TRUE, by a drop guard;
  - no aliasing of the blob.
- The secret blob is copied into `WipedBytes` and the Win32 copy freed immediately. The value never enters an error string; Win32 errors are reported by code.
- The module's own tests run on the Windows CI shard: create, read, delete, create-on-existing refused, read-missing named. The `unsafe` allow-list is rule 10.
- A delete through the store is reported done only once the entry is seen gone: Credential Manager can keep answering for an entry after `CredDeleteW` succeeded, so the store asks for it again (8 asks, 100 ms apart, inside the 2 s call bound). An entry still readable at the end, or an ask that fails, fails the delete (`could not confirm removal`); it is never reported as removed.

Option W2, the `keyring` crate, was rejected. It moves the same `unsafe` into a dependency we do not review, and adds a tree on every OS. Option W3, a refusal on Windows, was rejected by the requirement for full keychain support.

The macOS `security` CLI never gets a value as an argument: `add-generic-password -w SECRET` puts the secret in argv (KC.3). Amended 2026-12-29: it is used to write, with the whole command on the standard input of `security -i`.

### 3. Fresh names

Every UI secret write creates a new entry: `mcp-gateway.<slug>.<unix-ms>.<16 hex>` (rule 1).
- Example: `mcp-gateway.auth-bearer-token.1761418800123.9f3a1c2e04b7d815`.
- The service name is that string, and the account is `mcp-gateway`.
- Write is create-only (rule 3): an existing name is an error, never an overwrite, and is not retried.
- "Unused entries" are listed from the index (rule 6), never by enumerating the store.

### 4. The setting

```yaml
secrets:
  store: auto      # auto | keychain | files
```

- **`auto`** (default): `keychain` wherever the OS store answers a probe (macOS Keychain, a Linux Secret Service, Windows Credential Manager), otherwise `files`.
- **`keychain` or `files`** chosen explicitly is used as is. Its unavailability is a refusal (§5), never a silent switch.
- **`files`** writes each secret to a new owner-only file `<config dir>/secrets/<fresh name>` (created with mode 0600 or ADR-016's DACL, create-new and never overwriting). The config gets `file:<absolute path>`.
- The setting chooses only where **new** UI writes go. Existing references of any kind keep resolving.

### 5. Unavailable store

A save that needs a secret write to a store that is unavailable is refused before anything is written.
- **Unavailable** means: no Secret Service, a locked keychain, a headless session that cannot unlock, a missing `secret-tool`, or Credential Manager refusing the write (for example, a service account with no credential vault).
- **The refusal** names the reason and offers the switch: "set `secrets.store: files`, or unlock/install the keychain".
- **Nothing is half-written:** the probe (rule 7) and every value limit (rule 2) run before any entry is created, and ADR-024's sequence deletes only the entries this save created if a later write fails.

### 6. Both stores follow ADR-024's sequence unchanged

1. Prove the file edit.
2. Create every new entry.
3. Commit the file.
4. On a failed create, delete only this save's entries.
5. Never delete an old entry.
6. List unused entries from the index (rule 6), for both stores, that no loaded config names.

### 7. Secrets never leak

The value never appears in argv, logs or error text. Readers and writers pass it through stdin or the API, and errors name the entry, never the value. A test greps every captured log, error and spawned argv for a sentinel secret (KC.3).

## Consequences

- One grammar, so no second resolver. Capability `{keychain.X}` templates keep their own syntax and reader. Unifying them is out of scope.
- macOS gains a direct `security-framework` dependency (already compiled in). Linux needs `libsecret-tools` and `libglib2.0-bin` at runtime for the keychain store. `auto` falls back to files without them.
- Windows gains a second scoped `unsafe` module (§2a), reviewed with this ADR, plus one `windows-sys` feature.
- Entry names change on every secret change, and unused entries accumulate until an admin deletes them (ADR-024).
- Rollback: the `keychain:` prefix stays reserved. A build without keychain support refuses `keychain:NAME` by name, never reading it as a literal secret. A binary older than this ADR would read it as a literal, so UPGRADING says to convert keychain references to `file:` before downgrading.

## Rules (binding)

### Names and limits

1. **Names.** `mcp-gateway.<slug>.<unix-ms>.<16 hex>`.
   - The slug is the field path, with every byte outside `[A-Za-z0-9-]` mapped to `-`, runs collapsed, capped at 40.
   - The 16 hex characters come from the OS CSPRNG (64 bits).
   - The same string is the keychain service name, the `files` basename, and the `secret-tool`/Windows label: the name, never the value. It always fits `[A-Za-z0-9._-]{1,128}`.
2. **Value limits.** Every value is checked against the chosen store's limit before any entry is created; a refused value names the limit and offers `files`.
   - An empty value is refused on every store.
   - Windows: 2,560 bytes (`CRED_MAX_CREDENTIAL_BLOB_SIZE`).
   - macOS: 2,560 bytes (`security -i` reads lines of up to 4,097 bytes, and the value goes in as base64).
   - Linux: 8,192 bytes (`secret-tool` 0.21.8 truncates piped input past it).
   - `files`: 64 KiB (the existing `file:` limit).

### Create-only writes

3. **One vault lock.** Several gateways can share one user's keychain (ADR-024), and the config writer lock is per `gateway.yaml`. So every secret write holds one per-user lock, `<home>/.mcp-gateway-secrets.lock` (`crate::home_dir::home_dir()`), from the absence check through commit or rollback. It uses the same flock mechanism as `config_persistence_lock`.
   - The path never follows `--data-dir`, `MCP_GATEWAY_CONFIG_DIR`, `XDG_*` or `gateway_data_dir()`, so two gateways with different data dirs still share one lock. Two processes with different home directories are treated as different users.
   - Lock order: the config writer lock first, then the vault lock, on every path that holds both.
   - macOS: `security` refuses a duplicate itself (exit code 45), and the attributes search confirms it.
   - Linux and Windows: `exists(name)` false, then create, under that lock.
   - Rollback deletes only names this save confirmed absent and then created.

### Exists and read

4. **`exists(name)` never returns the value.**
   - macOS: `SecItemCopyMatching` with attributes only, under the interaction guard (rule 7).
   - Windows: `CredReadW`, then immediately `CredFree`, with the blob wiped first.
   - Linux: `gdbus` calling the Secret Service `SearchItems` with the `service NAME` attribute (a name, never a value). Non-empty unlocked or locked paths mean the entry exists. No secret is loaded and no prompt can open.
   - Every `exists()` is bounded and non-interactive like the probe (rule 7).
5. **Reads return exact bytes.** Strict UTF-8, no `trim()` (`file:` keeps its one-trailing-newline rule).
   - Reads are non-interactive and bounded like the probe (rule 7). A locked store or a refused interaction fails validation, naming the entry.
   - Bytes are held in one shared crate-private `WipedBytes` buffer (the existing `WipedToken` wipe, widened from `String` to bytes), not a second secret type.

### Listing unused entries

6. **An inventory without enumeration.** `CredEnumerateW`, `secret-tool search` and `security dump-keychain` are never called (each returns values).
   - The index is `<config dir>/secrets-index.jsonl`, created with the same owner-only create-new constructor as `files` (0600 or ADR-016's DACL), **outside** `secrets/`. It is never listed as unused and never deletable.
   - `{name, store, created_at}` is appended and `sync_all`'d, with its directory synced, **before** each create. A truncated last line is dropped on the next open.
   - A name this save rolled back is recorded as removed.
   - Listing reads the index, keeps names `exists()` confirms, and drops names a loaded config references.

### Availability

7. **The probe.** Read-only, non-interactive, bounded at 2 s, run before anything is written. The same bound applies to every store and read call.
   - A timed-out child is killed and reaped before the vault lock is released.
   - (Superseded by the amendment below.) A store that timed out is treated as possibly written: its name is already in the index, so rollback checks `exists()` and deletes it.
   - Amended 2026-10-26 (B2b): a create that timed out is never deleted, whatever `exists()` reads, and its index row is never marked removed. The abandoned native call (SecItemAdd, CredWriteW, or a killed `secret-tool store`) can land after rollback has looked. Deleting on `exists()` could then remove an entry the call answered as a duplicate. Marking the row removed would leave a late landing outside the index, where no listing could find it. The live row makes a late landing an unused entry instead, which the listing reports and `mcp-gateway doctor` counts. A create the store refused as a duplicate retires its row, so the listing never offers another program's entry. A create that returned success is rolled back by delete, as is one that failed outright and is then seen to exist; only a timed-out create is never deleted.
   - The probe is a fast refusal, not the guarantee. A later failure still rolls back through ADR-024's sequence.
   - **macOS** (amended 2026-12-29): macOS ties an entry to the program that wrote it, and each release of an unsigned gateway counts as another program. Reading through the library therefore failed after every update (-25293). Apple's `security` stays the same, so it writes, reads and deletes.
     - It opens a window for an entry it may not read and for a locked keychain. Two checks in the gateway's own process come first: the entry's comment is `mcp-gateway`, which entries written by the beta's library call never carry (any program can set a comment, so it is no proof of who wrote the entry), and `SecKeychain::unlock` without a password succeeds, which it does only on an unlocked keychain. If either fails, `security` is not asked for the value.
     - A whole read or write has 2 s, and a `security` still running then is killed. If the keychain locks between the check and the call, a window can open for that time: the same residual as on Linux.
     - Only the default keychain is used, and each call names it by its path.
     - The stored text is `mcp-gateway:base64:` and the value in base64. Text without that prefix was typed by hand and is used as it is.
     - A write is read back. If that fails, the entry and its index row stay, as after a timeout.
     - An entry without the comment is refused with the steps to save it again. The gateway cannot repair it.
   - **macOS, the checks:** every library call runs with `SecKeychain::disable_user_interaction()` held (`security-framework` 3.7, `os/macos/keychain.rs:98`).
     - It is a safe API, so no new `unsafe`. The returned `KeychainUserInteractionLock` re-enables prompts when dropped, so it is stored in a process-lifetime static, never discarded. It is taken once when the keychain backend starts and kept for the process lifetime, because the flag is process-wide and a gateway never wants a dialog.
     - With it held, a call that would prompt fails with `errSecInteractionNotAllowed` (-25308) instead.
     - The probe queries a missing name. `errSecItemNotFound` means available; -25308, `errSecAuthFailed` or any other error means unavailable.
     - A locked or read-only keychain can still pass the probe. `security-framework` has no safe status call, and this ADR adds no macOS `unsafe`. Such a keychain then fails at the first create, and the save is refused with the reason and the `files` switch. Nothing is left half-written (KC.5), and the save is refused: the web UI and the CLI saves stay fail-closed. `init` is the one exception (2026-11-12): under `auto` it retries once against the files store with a freshly generated token, because a first-run command must not abort on a Mac reached over SSH or with a locked keychain. The retry logs the same `secrets go to files` warning with the failure reason, never a value. A write that timed out is never deleted and stays indexed, so a late landing is an unused entry that `doctor` lists; the fresh token means that entry holds a credential nothing references. An explicit `secrets.store: keychain` still refuses. `init` also honours `MCP_GATEWAY_SECRETS__STORE` for that run, resolved through the same setting parser as the runtime, and prints where the token went.
     - The guard does not reach a `security` child. The capability `{keychain.X}` reads (rule 11) run without the two checks, so they can still open a window, but they now end after 2 s.
   - **Linux:** a missing `secret-tool` or `gdbus`, no session bus, or the timeout means unavailable.
     - Runtime needs `libsecret-tools` and `libglib2.0-bin`. The refusal names the missing package.
     - Readiness is read over D-Bus with `gdbus`: the default collection exists and its `Locked` property is false. Locked means unavailable, and the probe never triggers an unlock prompt.
     - A `secret-tool` exit status is never used to tell "not found" from a bus failure.
     - **Every `secret-tool` spawn is gated, not just the probe.** Immediately before each spawn, `gdbus` checks the item's state and nothing is spawned when it is locked.
       - For `lookup`, `SearchItems` on the `service NAME` attribute. A path in its locked list means unavailable, naming the entry, which covers a locked non-default collection too. Empty results mean missing. `secret-tool lookup` is spawned only for an unlocked path.
       - For `store` and `clear`, the default collection's `Locked` property must be false (for `clear`, also the item's own path from `SearchItems`).
       - Startup, reload and every `keychain:` read take this path.
     - Accepted residual: any prompt that `secret-tool` itself performs. That covers a collection locking in the gap between the check and the spawn, and an authorization prompt the Secret Service returns for a create or delete, which libsecret runs automatically. `secret-tool` has no no-prompt flag. Refusing prompt objects needs an in-process D-Bus client, which the tree does not have; `gdbus` cannot be used for create, since it would put the value in argv. The bound (2 s) still applies.
   - **Windows:** a missing name's `CredReadW` giving `ERROR_NOT_FOUND` means available; `ERROR_NO_SUCH_LOGON_SESSION` or any other error means unavailable.

### Windows `unsafe` module

8. **`win_cred.rs`** replaces §2a's first bullet list where they differ.
   - Exports: safe `create(name, &[u8])`, `exists(name)`, `read(name) -> WipedBytes`, `delete(name)`.
   - `CredFree` only on a pointer from a `CredReadW` that returned TRUE, through a guard that wipes the blob first, on every exit of `read()` and `exists()`.
   - `TargetName` is the fresh name and `UserName` is `mcp-gateway`. Generic credentials are unique on `(TargetName, Type)`, so each secret is its own target. `exists()` is tested on the Windows shard too.
   - `GetLastError` captured as the first call after a failing Win32 call.
   - The blob is the UTF-8 bytes with `CredentialBlobSize` set, never UTF-16. Names reject interior NUL.
   - `CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE`.
   - `// SAFETY:` on every block. Tests run on the Windows CI shard.

### Coverage and the `unsafe` allow-list

9. **Field coverage.** `keychain:` is accepted and read through the same path as `file:` in:
   - `SecretRef` and its arm-matching callers (reload recording, `server.metrics_token`, message signing);
   - `accounts.keys` and the adapter HMAC references, and `ReferenceKey` identity;
   - `validate_api_key_material` (`src/config/features/api_key.rs`);
   - `EnvSecrets::resolve` (`src/personal_accounts/provider.rs`);
   - `client_secret_ref`.

   KC.2 has a test per secret field.
10. **The `unsafe` allow-list.** Production `unsafe` lives in exactly `src/win_acl.rs` and `src/win_cred.rs`; ADR-016's test-only `src/gateway/server/tests/alloc_meter.rs` stays. A source-scan test pins the list, and the implementing PR updates ADR-016's "exactly one module" sentence and the `src/lib.rs` comment. This supersedes §2a's two-file scan.
11. **Capability files are out of scope.** Their `keychain:` and `{keychain.X}` keep the old readers, and a UI save never writes a `keychain:` reference into capability YAML until they share these backends; unifying them is a separate change. Amended 2026-12-29: on macOS they decode an entry the gateway wrote, and end after 2 s.
12. **Acceptance cases.** The implementing PR proves each one:
    - a locked default collection, and an entry in a locked non-default collection, each refused without spawning `secret-tool`;
    - on Linux, a collection locked after the probe but before the per-spawn check, refused without spawning; a lock between that check and the spawn is the recorded residual;
    - exact-byte round trips (leading and trailing whitespace, a trailing newline) and a value at and one byte over each store's limit;
    - a store that times out after writing, cleaned up by rollback;
    - a locked macOS keychain, refused before `security` is started, with nothing left behind;
    - two gateways with different data dirs, serialised by the one vault lock;
    - a capability `{keychain.X}` read, unchanged. Amended 2026-12-29: on macOS it still finds an entry by its service name alone and uses hand-typed text as before, but it also decodes an entry the gateway wrote, and it ends after 2 s with a message that says how to allow the read.
