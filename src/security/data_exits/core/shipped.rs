// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Labels for every capability in `capabilities/`.
//!
//! Kept here and not in the definitions, whose bytes are pinned by hash. A
//! test walks the folder: a capability with no row, or with an argument its
//! row does not mention, fails it. When in doubt a row says more marks and a
//! wider reach, never fewer: being wrong that way costs a question.

use super::dest::Kind::{self, Email, Name, Url as Web};
use super::label::{Carries, Label, Mark, Reach};

/// Marks of a row, short enough to read down the table.
#[derive(Clone, Copy)]
enum Gives {
    /// Neither private nor written by an outsider.
    Plain,
    Outside,
    Private,
    Both,
}

use Gives::{Both, Outside, Plain, Private};

/// What a row brings along by reference.
#[derive(Clone, Copy)]
enum Brings {
    Nothing,
    Always,
}

/// A tool that sends: where to, and what else it takes.
struct Send {
    realm: &'static str,
    tool: &'static str,
    gives: Gives,
    to: &'static [(&'static str, Kind)],
    text: &'static [&'static str],
    other: &'static [&'static str],
    brings: Brings,
    /// With no destination argument it stays in the caller's own account.
    own_without: bool,
}

/// Tools whose arguments reach nobody but the service behind them.
const STAYS: &[(Gives, &[&str])] = &[
    (
        Plain,
        &[
            "check_weather",
            "weather",
            "weather_current",
            "ecb_exchange_rates",
            "yahoo_stock_quote",
            "public_holidays",
            "uuid_generate",
            "gemini_embedding",
            "audio_tts",
            "jsonrpc_eth_block_number",
        ],
    ),
    (
        Outside,
        &[
            "musicbrainz_search",
            "random_joke",
            "random_quote",
            "trivia_question",
            "random_user",
            "github_user",
            "prh_company",
            "openfoodfacts_product",
            "youtube_search",
            "country_info",
            "hackernews_ask",
            "hackernews_get_item",
            "hackernews_show",
            "hackernews_top",
            "hackernews_user",
            "internet_archive_changes",
            "internet_archive_metadata",
            "internet_archive_search",
            "number_facts",
            "semantic_scholar",
            "wayback_availability",
            "wayback_cdx",
            "wolfram_llm_query",
            "geocode",
            "nominatim_reverse",
            "nominatim_search",
            "osrm_route",
            "overpass_nearby",
            "photon_search",
            "avatar_list",
            "voice_list",
            "brave_news_search",
            "brave_web_search",
            "firecrawl_search",
            "tavily_search",
        ],
    ),
    (
        Private,
        &[
            "gmail_profile",
            "gmail_labels",
            "calendar_free_slots",
            "cloudflare_delete_dns_record",
            "cloudflare_get_waf_rules",
            "cloudflare_create_waf_rule",
            "cloudflare_list_dns_records",
            "cloudflare_list_r2_buckets",
            "cloudflare_list_workers",
            "cloudflare_list_zones",
            "cloudflare_purge_cache",
            "linear_get_teams",
            "linear_viewer",
        ],
    ),
    (
        Both,
        &[
            "agent_search",
            "bus_pull",
            "bus_subscribe",
            "desktop_event_bus",
            "github_graphql_viewer",
            "github_integration",
            "linear_integration",
            "linear_comment_integration",
            "stripe_list_charges",
            "calendar_get_attachment",
            "calendar_list_events",
            "contacts_list",
            "contacts_search",
            "drive_download",
            "drive_list",
            "gmail_batch_modify",
            "gmail_get_attachment",
            "gmail_get_message",
            "gmail_modify",
            "gmail_save_attachment",
            "gmail_search",
            "tasks_list",
            "youtube_history",
            "youtube_subscription_videos",
            "youtube_subscriptions",
            "cloudflare_list_r2_objects",
            "github_get_release",
            "github_get_repo",
            "github_search_repos",
            "linear_get_issue",
            "linear_list_issues",
            "linear_list_projects",
            "linear_search_issues",
            "video_agent_create",
            "video_create",
            "video_get",
            "sentry_get_issue",
            "sentry_list_issues",
            "box_extract",
            "confluence_search",
            "gws_calendar_events",
            "gws_docs_create",
            "gws_docs_read",
            "gws_drive_list",
            "gws_gmail_search",
            "gws_gmail_triage",
            "gws_sheets_read",
            "gws_tasks_create",
            "gws_tasks_list",
            "jira_search",
            "notion_search",
            "openpencil_design",
            "salesforce_query",
            "cisco_scanner",
            "pyghidra_reverse",
            "pact_contracts",
        ],
    ),
];

const BASE: Send = Send {
    realm: "",
    tool: "",
    gives: Both,
    to: &[],
    text: &[],
    other: &[],
    brings: Brings::Nothing,
    own_without: false,
};

/// Values that mean the caller's own calendar or list.
const OWN: &[&str] = &["primary"];

/// Tools that show something to somebody else, or can.
const SENDS: &[Send] = &[
    // A page fetch hands its address to whoever runs the page.
    Send {
        realm: "web",
        tool: "firecrawl_scrape",
        gives: Outside,
        to: &[("url", Web)],
        other: &["only_main_content"],
        ..BASE
    },
    Send {
        realm: "web",
        tool: "tavily_extract",
        gives: Outside,
        to: &[("urls", Web)],
        other: &["extract_depth"],
        ..BASE
    },
    Send {
        realm: "web",
        tool: "trawl_extract",
        gives: Outside,
        to: &[("url", Web)],
        other: &["fields", "query", "format", "wait"],
        ..BASE
    },
    Send {
        realm: "web",
        tool: "screenshot_url",
        gives: Outside,
        to: &[("url", Web)],
        other: &["width", "height", "full_page", "delay"],
        ..BASE
    },
    Send {
        realm: "web",
        tool: "image_to_text",
        gives: Outside,
        to: &[("image_url", Web)],
        other: &["language", "scale", "detect_orientation"],
        ..BASE
    },
    Send {
        realm: "web",
        tool: "video_download",
        gives: Both,
        to: &[("video_url", Web)],
        ..BASE
    },
    // The archive lists the address it saved, in public.
    Send {
        realm: "web",
        tool: "wayback_save",
        gives: Outside,
        to: &[("url", Web)],
        ..BASE
    },
    // Mail and chat.
    Send {
        realm: "gmail",
        tool: "gmail_send_email",
        gives: Plain,
        to: &[("to", Email), ("cc", Email), ("bcc", Email)],
        text: &["body"],
        other: &["subject", "html"],
        ..BASE
    },
    Send {
        realm: "gmail",
        tool: "gws_gmail_send",
        gives: Plain,
        to: &[("to", Email), ("cc", Email), ("bcc", Email)],
        text: &["body"],
        other: &["subject"],
        ..BASE
    },
    Send {
        realm: "gmail",
        tool: "gws_gmail_forward",
        gives: Plain,
        to: &[("to", Email)],
        text: &["body"],
        other: &["messageId"],
        brings: Brings::Always,
        ..BASE
    },
    // A reply goes to whoever wrote the message, and a number does not say who.
    Send {
        realm: "gmail",
        tool: "gws_gmail_reply",
        gives: Plain,
        to: &[("messageId", Name)],
        text: &["body"],
        ..BASE
    },
    Send {
        realm: "gmail",
        tool: "gws_gmail_watch",
        gives: Plain,
        to: &[("topicName", Name)],
        other: &["labelIds"],
        brings: Brings::Always,
        ..BASE
    },
    Send {
        realm: "slack",
        tool: "slack_post_message",
        gives: Plain,
        to: &[("channel", Name)],
        text: &["text", "blocks", "attachments"],
        other: &["thread_ts", "unfurl_links", "unfurl_media"],
        ..BASE
    },
    Send {
        realm: "google-chat",
        tool: "gws_chat_send",
        gives: Plain,
        to: &[("spaceName", Name)],
        text: &["text"],
        other: &["threadKey"],
        ..BASE
    },
    Send {
        realm: "agent-bus",
        tool: "bus_publish",
        gives: Plain,
        to: &[("topic", Name), ("to_agent", Name)],
        text: &["body"],
        other: &["kind", "from_agent", "correlation_id", "ttl_s", "signature"],
        ..BASE
    },
    Send {
        realm: "agent-bus",
        tool: "bus_announce",
        gives: Plain,
        other: &["name", "provider", "host", "capabilities", "pubkey"],
        ..BASE
    },
    // Calendars and documents: somebody else may share the one that is named.
    Send {
        realm: "google-calendar",
        tool: "calendar_create_event",
        gives: Private,
        to: &[("attendees.email", Email), ("calendar_id", Name)],
        text: &["description", "location"],
        other: &[
            "summary",
            "start",
            "end",
            "attendees.display_name",
            "attendees.optional",
            "reminders",
            "recurrence",
            "visibility",
            "send_updates",
            "conference_data",
        ],
        own_without: true,
        ..BASE
    },
    Send {
        realm: "google-calendar",
        tool: "gws_calendar_insert",
        gives: Private,
        to: &[("attendees", Email), ("calendarId", Name)],
        text: &["description", "location"],
        other: &["summary", "startDateTime", "endDateTime"],
        own_without: true,
        ..BASE
    },
    Send {
        realm: "google-drive",
        tool: "gws_drive_upload",
        gives: Private,
        to: &[("parentId", Name)],
        other: &["filePath", "name"],
        own_without: true,
        brings: Brings::Always,
        ..BASE
    },
    Send {
        realm: "google-drive",
        tool: "gws_docs_write",
        gives: Private,
        to: &[("documentId", Name)],
        text: &["text"],
        ..BASE
    },
    Send {
        realm: "google-drive",
        tool: "gws_sheets_append",
        gives: Private,
        to: &[("spreadsheetId", Name)],
        text: &["values"],
        other: &["range", "valueInputOption"],
        ..BASE
    },
    Send {
        realm: "notion",
        tool: "notion_create_page",
        gives: Private,
        to: &[("parent_id", Name)],
        text: &["content", "cover_url", "properties"],
        other: &["parent_type", "title", "icon_emoji"],
        ..BASE
    },
    // Work trackers and code.
    Send {
        realm: "linear",
        tool: "linear_add_comment",
        gives: Both,
        to: &[("issueId", Name)],
        text: &["body"],
        ..BASE
    },
    Send {
        realm: "linear",
        tool: "linear_attach_url",
        gives: Both,
        to: &[("issueId", Name)],
        text: &["url", "title", "subtitle", "iconUrl"],
        ..BASE
    },
    Send {
        realm: "linear",
        tool: "linear_create_issue",
        gives: Both,
        to: &[("teamId", Name)],
        text: &["title", "description", "displayIconUrl"],
        other: &[
            "priority",
            "assigneeId",
            "labelIds",
            "projectId",
            "parentId",
            "stateId",
            "estimate",
            "dueDate",
            "createAsUser",
        ],
        ..BASE
    },
    Send {
        realm: "linear",
        tool: "linear_update_issue",
        gives: Both,
        to: &[("issueId", Name)],
        text: &["title", "description"],
        other: &[
            "stateId",
            "priority",
            "assigneeId",
            "labelIds",
            "projectId",
            "parentId",
            "estimate",
            "dueDate",
        ],
        ..BASE
    },
    Send {
        realm: "linear",
        tool: "linear_create_project",
        gives: Both,
        to: &[("teamIds", Name)],
        text: &["name", "description"],
        ..BASE
    },
    Send {
        realm: "linear",
        tool: "linear_create_webhook",
        gives: Private,
        to: &[("url", Web)],
        other: &["label", "resourceTypes", "allPublicTeams"],
        brings: Brings::Always,
        ..BASE
    },
    Send {
        realm: "github",
        tool: "github_create_issue",
        gives: Both,
        to: &[("owner", Name), ("repo", Name)],
        text: &["title", "body"],
        other: &["labels", "assignees"],
        ..BASE
    },
    Send {
        realm: "github",
        tool: "github_create_pr",
        gives: Both,
        to: &[("owner", Name), ("repo", Name)],
        text: &["title", "body"],
        other: &["head", "base", "draft", "maintainer_can_modify"],
        brings: Brings::Always,
        ..BASE
    },
    // A DNS record is public the moment it exists.
    Send {
        realm: "cloudflare",
        tool: "cloudflare_create_dns_record",
        gives: Private,
        other: &[
            "zone_id", "type", "name", "content", "ttl", "proxied", "comment",
        ],
        ..BASE
    },
    Send {
        realm: "cloudflare",
        tool: "cloudflare_update_dns_record",
        gives: Private,
        other: &[
            "zone_id",
            "dns_record_id",
            "type",
            "name",
            "content",
            "ttl",
            "proxied",
            "comment",
        ],
        ..BASE
    },
    // The customer reads the description on the receipt.
    Send {
        realm: "stripe",
        tool: "stripe_charges",
        gives: Private,
        to: &[("receipt_email", Email), ("customer", Name)],
        other: &[
            "amount",
            "currency",
            "source",
            "description",
            "metadata",
            "capture",
        ],
        own_without: true,
        ..BASE
    },
    Send {
        realm: "stripe",
        tool: "stripe_create_payment_intent",
        gives: Private,
        to: &[("receipt_email", Email), ("customer", Name)],
        other: &[
            "amount",
            "currency",
            "description",
            "payment_method",
            "confirm",
            "automatic_payment_methods",
            "metadata",
            "setup_future_usage",
        ],
        own_without: true,
        ..BASE
    },
];

/// Result fields that hold addresses or files of the caller's own.
const KNOWN: &[(&str, &str, &str, Kind)] = &[
    (
        "contacts_list",
        "gmail",
        "connections.emailAddresses.value",
        Email,
    ),
    (
        "contacts_search",
        "gmail",
        "results.person.emailAddresses.value",
        Email,
    ),
    ("gws_docs_create", "google-drive", "documentId", Name),
];

impl Gives {
    fn marks(self) -> Vec<Mark> {
        match self {
            Self::Plain => vec![],
            Self::Outside => vec![Mark::Outside],
            Self::Private => vec![Mark::Private],
            Self::Both => vec![Mark::Outside, Mark::Private],
        }
    }
}

/// Every capability that has a label.
#[must_use]
pub fn shipped_tools() -> Vec<&'static str> {
    STAYS
        .iter()
        .flat_map(|(_, tools)| tools.iter().copied())
        .chain(SENDS.iter().map(|send| send.tool))
        .collect()
}

/// The label shipped for one capability.
#[must_use]
pub fn shipped(tool: &str) -> Option<Label> {
    let owned = |list: &[&str]| list.iter().map(|&s| s.to_owned()).collect::<Vec<_>>();
    let mut label = Label {
        tools: tool.to_owned(),
        returns: vec![],
        to: std::collections::BTreeMap::new(),
        text: vec![],
        other: vec![],
        carries: Carries::default(),
        otherwise: None,
        own: vec![],
        realm: None,
        known: std::collections::BTreeMap::new(),
    };
    if let Some((gives, _)) = STAYS.iter().find(|(_, tools)| tools.contains(&tool)) {
        label.returns = gives.marks();
        if let Some((_, realm, path, kind)) = KNOWN.iter().find(|(name, ..)| *name == tool) {
            label.realm = Some((*realm).to_owned());
            label.known.insert((*path).to_owned(), *kind);
        }
        return Some(label);
    }
    let send = SENDS.iter().find(|send| send.tool == tool)?;
    label.returns = send.gives.marks();
    label.to = send
        .to
        .iter()
        .map(|(path, kind)| ((*path).to_owned(), *kind))
        .collect();
    label.text = owned(send.text);
    label.other = owned(send.other);
    label.carries = Carries::Always(matches!(send.brings, Brings::Always));
    label.otherwise = Some(if send.own_without {
        Reach::Service
    } else {
        Reach::Others
    });
    label.own = owned(OWN);
    label.realm = Some(send.realm.to_owned());
    Some(label)
}
