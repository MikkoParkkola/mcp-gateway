# Security Policy

## Supported Versions

Only the latest release is supported. Security fixes ship in a new release;
they are not backported to earlier versions.

| Version | Supported |
| ------- | ------------------ |
| [Latest release](https://github.com/MikkoParkkola/mcp-gateway/releases/latest) | :white_check_mark: |
| Anything older | :x: |

If you are running an older version, upgrading to the latest release is the fix.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly:

1. **Do NOT open a public GitHub issue.**
2. Preferred: use GitHub's private vulnerability reporting on this repository
   (**Security** -> **Report a vulnerability**). It keeps the report private,
   threads the discussion with the maintainer, and records your credit on the
   advisory when it is published.
3. Alternatively, email **mikko.parkkola@iki.fi** with:
   - Description of the vulnerability
   - Steps to reproduce
   - Affected version(s)
4. You will receive acknowledgment within 48 hours.
5. A fix will be developed and released within 7 days for critical issues.

## Security Architecture

MCP Gateway implements defense-in-depth across the six attack vectors identified by [Doyensec's MCP security research](https://blog.doyensec.com/2025/04/01/mcp.html), plus one the gateway's own shape adds: it listens on a local HTTP port, which a web page can reach.

### Defenses

| Attack Vector | Defense | Module |
|--------------|---------|--------|
| **Tool Poisoning / Rug Pull** | SHA-256 tool definition hashing, mutation detection | `src/security/tool_integrity.rs` |
| **Namespace Collision** | Cross-backend collision detection, namespace isolation | `src/security/scope_collision.rs` |
| **Prompt Injection** | 22+ regex pattern response scanning | `src/security/response_scanner.rs` |
| **Input Injection** | Shell/SQL/path traversal detection, input sanitization | `src/security/firewall/` |
| **Credential Exposure** | Response redaction (AWS, GitHub, JWT, etc.) | `src/security/firewall/redactor.rs` |
| **SSRF** | Private IP rejection on all outbound URLs | `src/security/` |
| **Cross-site access to the local port** | `Origin`, `Host`, HTTP/2 `:authority` and `Sec-Fetch-Site` validation ahead of auth | `src/gateway/router/origin_guard.rs` |

### Security Practices

- **Zero unsafe code**: `#![deny(unsafe_code)]` enforced at crate level
- **TLS/mTLS**: Full mutual TLS support with certificate-based access control
- **Authentication**: Bearer tokens, API keys, OIDC JWT verification, per-client scopes
- **Admin needs a credential**: with `auth.enabled = false` every caller over
  HTTP is an anonymous non-admin. Server management tools and the admin
  dashboard require an explicit credential, because an unauthenticated gateway
  cannot tell its operator from a web page that rebound a hostname to loopback.
  A stdio caller is admin: it spawned the process, so it already holds whatever
  the operator holds
- **Grant rows written by the gateway's OS user**: the identity-grants file
  is mode 0600, which keeps other local users out, and a row written there by
  the gateway's own OS user is that same operator, who can equally rewrite
  `gateway.yaml`
- **Secrets**: OS keychain integration (macOS Keychain, Linux Secret Service, Windows Credential Manager). `init` stores its generated admin token in the store selected by `secrets.store` and writes only a reference into `auth.bearer_token`; no config or sample file it writes contains the literal token. Secrets saved through the gateway go to a fresh keychain entry or a new owner-only file (`secrets.store`: `auto`, the default, prefers the keychain; `keychain`; `files`); a value never reaches argv, a log or an error. Existing literal credentials still load; they are not migrated automatically. Old entries are never deleted, and `mcp-gateway doctor` counts the unused ones; nothing cleans them up automatically
- **Circuit breakers**: Per-backend fault isolation prevents cascading failures
- **Rate limiting**: Token-bucket per-backend rate limiting
- **Audit logging**: NDJSON audit trail for all tool invocations

### Known limitations

- **Windows file permissions**: on Windows (ADR-016: one Windows-only module calls the Win32
  security API) the gateway creates the task store, the personal-account store and every file
  holding a secret — secret-store files, generated mTLS private keys, stored OAuth
  tokens — owner-only, with a protected DACL from the first instant. A volume that keeps no ACLs
  (FAT, exFAT) is refused rather than written. Reads refuse a secret file another account can
  read or change and a trust file another account can change, and print the PowerShell repair
  (UPGRADING-4.0 item 99). A file already on disk is only checked when it is read; the check
  does not rewrite it.

### Command preview sandbox

A command-server preview runs inside a per-OS sandbox, or not at all (ADR-027). There is no
setting that turns the sandbox off. On Linux, util-linux `unshare` creates fresh user, mount,
PID, network, IPC and UTS namespaces; the gateway's own helper builds a private read-only root
(a fresh 1 GiB home and a 256 MiB `/tmp`; homes, `/run`, `/var` and the gateway's state, config
and data paths absent or masked), drops every capability, sets resource limits and a seccomp
filter, and runs the command with no network. Before the command starts, the package fetch reaches the package
registries only, through an allowlist proxy the gateway starts for that one preview.

On macOS, Seatbelt (`sandbox-exec`) holds the command instead of namespaces; what it allows and
what it cannot stop is in
[ADR-027](docs/adr/ADR-027-preview-sandbox.md#macos-seatbelt-two-profiles-escapees-inherit-no-network).
Package fetches for previews on macOS run one at a time.

Each preview is bounded. Fetching the package and running the server get 30 seconds together.
The server's answers may carry at most 4 MiB each and 8 MiB in all. The home is deleted when the
preview ends, and every package cache lives in it, so nothing persists from one preview to the
next. Packages are fetched without install scripts and without source builds (`npm ci
--ignore-scripts`; the `uv` fetch is built with `--no-build`): an npm package that relies on its
install scripts or on a native build may fail when its server starts, not at the fetch.
A `uvx` server is not previewed yet: the preview is refused with "uvx previews are not enabled in
this build".

Memory is bounded at 4 GiB. On Linux that is a hard per-process limit (`RLIMIT_AS`). macOS
refuses that limit, so there the bound is kept by polling instead: every
100 ms the gateway adds up the physical memory of the preview's process group and stops the whole
group when the total passes 4 GiB. Between two polls a fast allocation can go over the bound
briefly, and a process that left the preview's process group is not counted.

When a macOS preview ends, the gateway also looks for processes that left the group. One that has
cleared its environment is not found: it can keep running after the preview, still in the sandbox and
without network, until you end it (for example with Activity Monitor).

If the gateway crashes during a macOS preview, nothing is left to enforce the 30 seconds or the
4 GiB. What remains are the limits on each process of the preview: CPU time, file size, open
files and the number of processes. Past its CPU time, macOS sends a process the CPU-limit signal,
which ends it unless the program catches or ignores that signal; macOS sends no stronger signal
at the hard limit (measured on macOS 27.2). So after such a crash, a program that deliberately
ignores that signal, or one that sleeps, keeps running, without network and without the protected
files, until it is ended (for example with Activity Monitor). Restarting the gateway does not
promise to find it, and logging out ends it only if macOS ends your processes then.

On macOS the preview's home is a 1 GiB disk image that the gateway attaches for
that preview and detaches afterwards; a preview starts only with at least 3 GiB free on the
volume at that moment. If the gateway itself ends while a preview runs, or a teardown cannot
finish, the image can stay attached and its folder stays under the preview root. The next gateway
run clears it before its first preview, but only what a run that has ended left: plain detaches,
never forced, and removal only once nothing holds the image. What it cannot clear safely stays,
named in a warning. Two kinds of folder are skipped without a warning: one whose lock another
running gateway, or a detach still under way, holds, and one with no lock file beside it, which
cannot be told from a folder that is not the gateway's.

Two rare limits on a Mac:

- **macOS can keep the disk image busy.** The gateway tries again for a while, then gives up. If
  the image could not be set up, the preview is refused with the step that failed. If it could not
  be put away afterwards, the preview answers with an error saying "the cleanup of its home image
  was not confirmed", and shows no tools. The image can then stay attached until you
  restart the gateway and start a preview, which clears it as described above. Until then it
  takes up some disk space, at most about 1 GiB. The server can still be added without a preview.
- **A preview can take up to about a minute to end.** Usually it takes a few seconds. When a preview
  has to be killed, or macOS is slow to let go of its disk image, the answer can come up to 53 seconds
  after the preview is told to end. After that you get an error saying that it did not finish in time,
  and the gateway goes on ending it. Until it has ended, a new preview is refused with "a preview is
  already running".

That disk image is made in the gateway's temporary folder (`TMPDIR`). If this folder lies in a
place closed to previews, such as anywhere under `/Users`, or in one that every preview may read,
each command preview is refused with a reason that says so. Start the gateway with `TMPDIR` set to a folder elsewhere to get
previews; the folder macOS sets by default works.

A previewed package on macOS can read the Mac's host name, which often contains its owner's name.
With no network while it runs, it can pass the name on only in what the preview shows you.

Hosts that cannot provide it refuse every command preview with the reason; the server can still
be added without a preview:

- **Ubuntu 24.04 and later** restrict unprivileged user namespaces through AppArmor
  (`kernel.apparmor_restrict_unprivileged_userns = 1`) until the one-time
  [AppArmor step](#the-apparmor-step-on-ubuntu) below is done.
- **User namespaces off** (`user.max_user_namespaces = 0`, as on STIG-hardened RHEL and similar):
  the host's hardening forbids user namespaces, and the gateway does not ask to change it.
- **Containers** (Docker, Podman defaults): the container's seccomp profile denies new
  namespaces, so the sandbox cannot nest. Preview from a host install.
- **macOS 14 and earlier**: previews are supported from macOS 15. The gateway itself checks for the
  system call that ends a preview's processes without risk of ending another program's, and refuses
  every preview on a Mac without it.
- **Windows**: no sandbox in 4.0.0.

On a Mac that can preview, a preview runs two kinds of program: node installed with Homebrew on Apple
silicon, nvm or the node.org installer (so also what `npx` starts), and the programs in macOS's own
folders. Every other program is refused by name, and so is every Python. A server that is its own
program, for example a Go or Rust binary, is therefore refused; it can still be added without a preview.

#### The AppArmor step on Ubuntu

Ubuntu 23.10 brought the restriction in, off by default; 24.04 turns it on. The one-time fix, as
root, is a profile that lets the gateway binary create user namespaces and runs
`/usr/bin/unshare` under the same profile (`unshare` is the process that creates them, so
allowing the gateway binary alone is not enough). Set the attach path to your installed binary:

```
abi <abi/4.0>,
include <tunables/global>

profile mcp-gateway /usr/local/bin/mcp-gateway flags=(attach_disconnected mediate_deleted) {
  allow all,
  @{exec_path} mrix,
  /usr/bin/unshare ix,
  userns,
  include if exists <local/mcp-gateway>
}
```

Save it as `/etc/apparmor.d/mcp-gateway` and load it with
`sudo apparmor_parser -r /etc/apparmor.d/mcp-gateway`. To remove it:
`sudo apparmor_parser -R /etc/apparmor.d/mcp-gateway && sudo rm /etc/apparmor.d/mcp-gateway`.
The profile adds no confinement (`allow all`); it only grants the namespace permission.

### Security Testing

- **53 dedicated security integration tests** (`tests/security_tests.rs`)
- **19 cross-feature integration tests** (`tests/cross_feature_tests.rs`)
- **Full `cargo test --all-features` suite** across unit, integration, and doc tests
- **Clippy pedantic** linting enforced in CI
- **Dependency audit**: All crypto via `rustls` (no OpenSSL)

For the full security audit report, see [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

The external SDK recovery test is gated by its own required CI job. See
[the SDK runner instructions](docs/tests/task-sdk-recovery.md) for the two-step
all-feature suite and Linux/Redis prerequisites; ordinary `cargo test` needs
no external SDK services.
