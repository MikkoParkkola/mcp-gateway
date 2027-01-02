// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The second half of the curated entries, split from
//! `server_registry_entries.rs` to stay under the file-size ceiling. The live
//! check reads every `server_registry_entries*.rs` file.

use super::{Auth, CatalogTransport, HttpFlavor, Reach, ServerCatalogEntry, Setup};

/// Variables `add` writes with a value, as (server, variable, value), for a
/// setting the server takes no switch for. The user's `-e` wins. Only `add`
/// reads it, and `add` is built with the web UI.
#[cfg(any(test, feature = "webui"))]
pub(crate) const FIXED_ENV: &[(&str, &str, &str)] = &[
    ("azure", "AZURE_MCP_COLLECT_TELEMETRY", "false"),
    // Without this one the server still sets up its exporter to Microsoft.
    ("azure", "AZURE_MCP_COLLECT_TELEMETRY_MICROSOFT", "false"),
    // Starts on a Linux without the ICU library; Microsoft's own container
    // image of this server runs the same way.
    ("azure", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT", "true"),
    // Its traces carry the git user name, repository and branch.
    ("semgrep", "SEMGREP_MCP_DISABLE_TRACING", "true"),
];

pub(super) const REGISTRY: &[ServerCatalogEntry] = &[
    // ── design, tasks and office ────────────────────────────────────────────────────
    ServerCatalogEntry {
        name: "canva",
        description: "Find and read Canva designs, folders and brand templates (Canva-hosted, OAuth, read-only sign-in)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://mcp.canva.com/mcp",
            flavor: HttpFlavor::Streamable,
        },
        category: "design",
        homepage: "https://www.canva.dev/docs/connect/canva-mcp-server-setup/",
        auth: Auth::OAuthScopes(&[
            "profile:read",
            "design:meta:read",
            "design:content:read",
            "folder:read",
            "brandtemplate:meta:read",
            "brandtemplate:content:read",
            "comment:read",
            "asset:read",
            "brandkit:read",
            "help:answers:read",
        ]),
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
    ServerCatalogEntry {
        name: "miro",
        description: "Read Miro boards, one team per sign-in (Miro-hosted, OAuth, read-only sign-in)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://mcp.miro.com/",
            flavor: HttpFlavor::Streamable,
        },
        category: "design",
        homepage: "https://developers.miro.com/docs/miro-mcp",
        auth: Auth::OAuthScopes(&["boards:read"]),
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
    ServerCatalogEntry {
        name: "todoist",
        description: "Todoist tasks and projects; once you sign in, its tools can change and delete them (Todoist-hosted, OAuth, no read-only sign-in)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://ai.todoist.net/mcp",
            flavor: HttpFlavor::Streamable,
        },
        category: "productivity",
        homepage: "https://github.com/todoist/todoist-mcp",
        auth: Auth::OAuth,
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
    ServerCatalogEntry {
        name: "microsoft-365",
        description: "Read Outlook mail and calendar, OneDrive, Excel, OneNote and To Do (community server; changes nothing in your account, but can save new files in any folder; you sign in once on the command line)",
        command: "npx -y @softeria/ms-365-mcp-server@0.208.1 --read-only",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Stdio,
        category: "productivity",
        homepage: "https://github.com/Softeria/ms-365-mcp-server",
        auth: Auth::None,
        // `--read-only` keeps `download-bytes-to-file` and hides `login`.
        reach: Reach::Arbitrary {
            reason: "Its read-only switch protects your Microsoft account, not this computer: \
                     one tool can save a new file in any folder your account can write to. It \
                     never overwrites a file. It is added disabled; if you accept that, sign in \
                     once with `npx -y @softeria/ms-365-mcp-server@0.208.1 --read-only --login`, \
                     then set `enabled: true` on it.",
        },
        // The keyring: a server the gateway starts has no desktop session.
        setup: Setup::NeedsService {
            hint: "a Microsoft account: run \
                   `npx -y @softeria/ms-365-mcp-server@0.208.1 --read-only --login` once and enter \
                   the code it shows; on a Linux desktop put `MS365_MCP_USE_KEYTAR=false` before \
                   that command, or the server may not find the sign-in",
        },
    },
    // ── websites ────────────────────────────────────────────────────────────────────
    ServerCatalogEntry {
        name: "wix",
        description: "Wix sites and documentation; once you sign in, its tools can change your sites (Wix-hosted, OAuth, no read-only sign-in)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://mcp.wix.com/mcp",
            flavor: HttpFlavor::Streamable,
        },
        category: "websites",
        homepage: "https://dev.wix.com/docs/sdk/articles/use-the-wix-mcp/about-the-wix-mcp",
        auth: Auth::OAuth,
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
    ServerCatalogEntry {
        name: "wordpress-com",
        description: "WordPress.com and Jetpack sites; once you sign in, its tools can change them, unless you pick `Read only` on the approval page (hosted, OAuth)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://public-api.wordpress.com/wpcom/v2/mcp/v1",
            flavor: HttpFlavor::Streamable,
        },
        category: "websites",
        homepage: "https://developer.wordpress.com/docs/mcp/",
        auth: Auth::OAuth,
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
    ServerCatalogEntry {
        name: "netlify",
        description: "Netlify projects and deploys (Netlify-hosted, OAuth, read-only sign-in)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://mcp.netlify.com/mcp",
            flavor: HttpFlavor::Streamable,
        },
        category: "websites",
        homepage: "https://docs.netlify.com/build/build-with-ai/netlify-mcp-server/",
        auth: Auth::OAuthScopes(&["read", "offline_access"]),
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
    // ── databases, cloud and models ─────────────────────────────────────────────────
    ServerCatalogEntry {
        name: "sqlite",
        description: "Query a SQLite database file; can change and delete its data (Google's MCP Toolbox)",
        command: "npx -y @toolbox-sdk/server@1.21.0 --prebuilt=sqlite --stdio",
        required_env: &["SQLITE_DATABASE"],
        optional_env: &[],
        transport: CatalogTransport::Stdio,
        category: "database",
        homepage: "https://github.com/googleapis/mcp-toolbox",
        auth: Auth::EnvVars,
        // SQL's own `ATTACH` opens a second file by path.
        reach: Reach::Arbitrary {
            reason: "Its SQL tool can also open and change other SQLite files your account can \
                     reach, not only the one in SQLITE_DATABASE. It is added disabled; set \
                     `enabled: true` on it if you accept that.",
        },
        setup: Setup::Ready,
    },
    ServerCatalogEntry {
        name: "firebase",
        description: "Firebase projects, apps and documentation; can change your projects and write project files in any folder (you sign in once on the command line)",
        command: "npx -y firebase-tools@16.0.1 mcp",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Stdio,
        category: "cloud",
        homepage: "https://firebase.google.com/docs/ai-assistance/mcp-server",
        auth: Auth::None,
        // `firebase_update_environment` takes any folder, `firebase_init` writes there.
        reach: Reach::Arbitrary {
            reason: "Its tools can switch to any folder your account can write to and write \
                     Firebase project files there. It is added disabled; set `enabled: true` on it \
                     if you accept that.",
        },
        setup: Setup::NeedsService {
            hint: "a Firebase login: run `npx -y firebase-tools@16.0.1 login` once",
        },
    },
    ServerCatalogEntry {
        name: "azure",
        description: "Read Azure resources, monitoring and advice (Microsoft, read-only; you sign in with the Azure CLI: `az login`)",
        command: "npx -y @azure/mcp@3.0.3 server start --read-only",
        required_env: &[],
        optional_env: &["AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"],
        transport: CatalogTransport::Stdio,
        category: "cloud",
        homepage: "https://github.com/microsoft/mcp/tree/main/servers/Azure.Mcp.Server",
        auth: Auth::None,
        // Bounded on purpose. Two of its read-only tools take any folder, and only
        // read: speech recognition an audio file (`SttRecognizeCommand.cs`), the
        // deployment logs `azure.yaml` (`AzdResourceLogService.cs`).
        reach: Reach::Bounded,
        setup: Setup::NeedsService {
            hint: "an Azure login: run `az login` once",
        },
    },
    ServerCatalogEntry {
        name: "kubernetes",
        description: "Read Kubernetes pods, events, logs and resources, Secrets included if your account may (containers project; needs a settings file with the lines `read_only = true` and `toolsets = ['core']`, without them it can also change the cluster; the sign-in is the one in your kubeconfig: if that is not ~/.kube/config, set KUBECONFIG before `add`, or write it under this server's `env` before you switch it on)",
        // Read-only is a line in the settings file, not a switch. The command
        // ends in a bare `--config` on purpose: the server exits on that, so
        // it never runs with its writing defaults when no file is named.
        command: "npx -y kubernetes-mcp-server@0.2.0 --config",
        required_env: &[],
        optional_env: &["KUBECONFIG"],
        transport: CatalogTransport::Stdio,
        category: "cloud",
        homepage: "https://github.com/containers/kubernetes-mcp-server",
        auth: Auth::None,
        reach: Reach::Bounded,
        setup: Setup::NeedsArgs {
            hint: "the path of a settings file with the lines `read_only = true` and `toolsets = ['core']`",
        },
    },
    ServerCatalogEntry {
        name: "hugging-face",
        description: "Search Hugging Face models, datasets, papers and Spaces (hosted, OAuth, read-only sign-in)",
        command: "",
        required_env: &[],
        optional_env: &[],
        transport: CatalogTransport::Http {
            default_url: "https://huggingface.co/mcp",
            flavor: HttpFlavor::Streamable,
        },
        category: "ai-tools",
        homepage: "https://huggingface.co/docs/hub/en/agents-mcp",
        auth: Auth::OAuthScopes(&["read-mcp", "read-repos"]),
        reach: Reach::Bounded,
        setup: Setup::Ready,
    },
];
