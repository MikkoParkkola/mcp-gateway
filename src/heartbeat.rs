// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The daily anonymous heartbeat: at most one POST per UTC day per data
//! directory to the shared receiver, with `project`, `event`, `version`,
//! `runtime`, `install_id` and, when it can be read or recorded,
//! `install_date`, and nothing else. `version` carries `+source` unless this
//! is an official build. Skipped on Windows (the 3.5 line sends none there),
//! in development builds, CI and a proxied environment, and under
//! `DO_NOT_TRACK` or `NO_TELEMETRY`. README.md, "Privacy", states exactly what
//! is sent and stored.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// `project`, always this.
pub(crate) const PROJECT: &str = "mcp-gateway";
/// `event`, always this.
pub(crate) const EVENT: &str = "heartbeat";
/// The receiver. Release code holds only this URL.
pub(crate) const URL: &str = "https://telemetry.revaluator.ai/v1/heartbeat";
/// The opt-out variables: any value but empty, `0` or `false` turns it off.
pub(crate) const OPT_OUT: [&str; 2] = ["DO_NOT_TRACK", "NO_TELEMETRY"];
/// CI runners' own variables, with the same truthiness.
pub(crate) const CI: [&str; 18] = [
    "CI",
    "CONTINUOUS_INTEGRATION",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "TRAVIS",
    "BUILDKITE",
    "DRONE",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
    "BITBUCKET_BUILD_NUMBER",
    "APPVEYOR",
    "CODEBUILD_BUILD_ID",
    "TF_BUILD",
    "CIRRUS_CI",
    "SEMAPHORE",
    "BITRISE_IO",
    "BUDDY",
];
/// Proxy variables: any non-empty value skips the heartbeat.
pub(crate) const PROXY: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Which build this is: a build with debug assertions (or a test build) is
/// a development build and never sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Build {
    Dev,
    Release,
}

/// Where a build came from: `Official` only when the build script set
/// `cfg(mcp_gateway_official)` (`scripts/dev/official-build.rs` has the rule).
/// It never decides whether a check sends, only the version it reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    Official,
    Unmarked,
}

impl Origin {
    /// This binary's origin.
    pub(crate) const fn current() -> Self {
        if cfg!(mcp_gateway_official) {
            Self::Official
        } else {
            Self::Unmarked
        }
    }
}

/// The `version` a build of `origin` reports: the crate version as published
/// for an official build, else the same with semver build metadata `+source`,
/// so self-built installs are counted apart.
pub(crate) fn reported_version(origin: Origin) -> String {
    let version = env!("CARGO_PKG_VERSION");
    match origin {
        Origin::Official => version.to_owned(),
        Origin::Unmarked => format!("{version}+source"),
    }
}

impl Build {
    /// This binary's build.
    pub(crate) const fn current() -> Self {
        Self::classify(cfg!(debug_assertions), cfg!(test))
    }

    /// The build for these compile flags: either flag makes a development
    /// build; with neither it is a release build, which sends.
    pub(crate) const fn classify(debug_assertions: bool, test: bool) -> Self {
        if debug_assertions || test {
            Self::Dev
        } else {
            Self::Release
        }
    }
}

/// Everything the decision reads, taken once per check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) build: Build,
    /// The operating system: `std::env::consts::OS` in production.
    pub(crate) os: &'static str,
    /// The named variables that are present, by name (values as read).
    pub(crate) env: BTreeMap<String, String>,
}

impl Snapshot {
    /// The snapshot `lookup` gives for the named variables.
    pub(crate) fn read(
        build: Build,
        os: &'static str,
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Self {
        let env = OPT_OUT
            .iter()
            .chain(CI.iter())
            .chain(PROXY.iter())
            .filter_map(|name| {
                lookup(name).map(|v| ((*name).to_owned(), v.to_string_lossy().into_owned()))
            })
            .collect();
        Self { build, os, env }
    }

    /// The process's own snapshot.
    pub(crate) fn from_process() -> Self {
        Self::read(Build::current(), std::env::consts::OS, |name| {
            std::env::var_os(name)
        })
    }
}

/// Why a check sends nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Skip {
    DevBuild,
    OptOut,
    Ci,
    Proxy,
    /// Windows: the 3.5 line keeps no heartbeat state there.
    Windows,
}

/// `Ok` when this snapshot may send.
pub(crate) fn decide(snapshot: &Snapshot) -> Result<(), Skip> {
    // Set and not empty, `0` or `false`: the opt-out and CI truthiness.
    let truthy = |name: &&str| {
        // Exact values: whitespace is a value, so `DO_NOT_TRACK=" "` opts out.
        snapshot
            .env
            .get(*name)
            .is_some_and(|v| !(v.is_empty() || v == "0" || v.eq_ignore_ascii_case("false")))
    };
    if snapshot.os == "windows" {
        return Err(Skip::Windows);
    }
    if snapshot.build == Build::Dev {
        return Err(Skip::DevBuild);
    }
    if OPT_OUT.iter().any(truthy) {
        return Err(Skip::OptOut);
    }
    if CI.iter().any(truthy) {
        return Err(Skip::Ci);
    }
    if PROXY
        .iter()
        .any(|name| snapshot.env.get(*name).is_some_and(|v| !v.is_empty()))
    {
        return Err(Skip::Proxy);
    }
    Ok(())
}

/// What one check did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Skipped(Skip),
    NoId,
    /// The day was already claimed. Unix only in use: the 3.5 line makes no
    /// claim on Windows.
    #[cfg_attr(not(unix), allow(dead_code))]
    NoClaim,
    /// The clock read before the epoch: no date, nothing claimed or sent.
    NoDate,
    DateMoved,
    Sent,
    Failed,
}

/// Today's UTC date (`None` when the clock reads before the epoch, which
/// sends nothing); injected so a row can move the day. Production reads
/// `chrono::Utc::now`.
pub(crate) type Today = fn() -> Option<chrono::NaiveDate>;

/// A new owner-only (0o600) file at `path`, refused when anything is there.
#[cfg(unix)]
fn create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Make the entry `path` durable in its directory: sync the parent dir.
#[cfg(unix)]
fn sync_dir_of(path: &Path) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(dir)?.sync_all()
}

/// Off unix there is no heartbeat state, so a check never touches a file.
#[cfg(not(unix))]
fn prepare(
    _data_dir: &Path,
    _date: chrono::NaiveDate,
) -> Result<(String, Option<String>), Outcome> {
    Err(Outcome::Skipped(Skip::Windows))
}

/// The heartbeat's own dir under `data_dir`: created owner-only (and the new
/// entry synced into the data dir), or an existing one that is owner-only.
/// An existing dir that others can reach is left as it is and stops the check.
/// Unix only: the 3.5 line keeps no heartbeat state on Windows.
#[cfg(unix)]
fn state_dir(data_dir: &Path) -> std::io::Result<PathBuf> {
    let dir = data_dir.join("heartbeat");
    std::fs::create_dir_all(data_dir)?;
    let created = {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)
    };
    match created {
        Ok(()) => sync_dir_of(&dir)?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    require_private_dir(&dir)?;
    Ok(dir)
}

/// `path` is a real directory (not a link) that only this account can reach.
#[cfg(unix)]
fn require_private_dir(path: &Path) -> std::io::Result<()> {
    let refused =
        |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why.to_owned());
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(refused("not a directory"));
    }
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(refused("group or world access"));
        }
    }
    Ok(())
}

/// The install id's exact form: 32 lowercase hex characters, nothing else.
#[cfg(unix)]
fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The longest state file the heartbeat reads; anything longer is invalid.
#[cfg(unix)]
const MAX_STATE_FILE: u64 = 64;

/// The bytes of the private state file at `path`, `None` when nothing is
/// there. The open never follows a link and never blocks (a FIFO planted at
/// the name cannot hold the thread); the opened handle must be a regular
/// file only this account can reach, and at most [`MAX_STATE_FILE`] bytes.
#[cfg(unix)]
fn read_private_file(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(e) => {
            let e = std::io::Error::from(e);
            return if e.kind() == std::io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(e)
            };
        }
    };
    // Judged on the handle itself, so the entry checked is the one read.
    let meta = file.metadata()?;
    let refused =
        |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why.to_owned());
    if !meta.is_file() {
        return Err(refused("not a regular file"));
    }
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(refused("group or world access"));
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_STATE_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "longer than any valid state file",
        ));
    }
    Ok(Some(bytes))
}

/// The published id, `None` when there is none yet. An entry that is not a
/// private file, or does not hold exactly an id, is an error: it is never
/// replaced, so that install stays silent rather than minting a second id.
#[cfg(unix)]
fn read_install_id(dir: &Path) -> std::io::Result<Option<String>> {
    let Some(bytes) = read_private_file(&dir.join("install-id"))? else {
        return Ok(None);
    };
    let id = String::from_utf8(bytes)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"))?;
    if !is_id(&id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not an install id",
        ));
    }
    Ok(Some(id))
}

/// A new private scratch file in `dir` holding `text`, synced; removed again
/// when any step fails.
#[cfg(unix)]
fn write_scratch(dir: &Path, text: &str) -> std::io::Result<PathBuf> {
    use std::io::Write as _;
    let scratch = dir.join(format!("scratch-{}", uuid::Uuid::new_v4().simple()));
    let written = create_new_private(&scratch).and_then(|mut f| {
        f.write_all(text.as_bytes())?;
        f.sync_all()
    });
    match written {
        Ok(()) => Ok(scratch),
        Err(e) => {
            let _ = std::fs::remove_file(&scratch);
            Err(e)
        }
    }
}

/// Publish a new id whole: a private scratch file, synced, hard-linked to
/// `install-id` (a link never replaces a name). When another process won the
/// name first, its id is the one used.
#[cfg(unix)]
fn publish_id(dir: &Path) -> std::io::Result<String> {
    let id = uuid::Uuid::new_v4().simple().to_string();
    let linked = write_scratch(dir, &id).and_then(|scratch| {
        let linked = std::fs::hard_link(&scratch, dir.join("install-id"));
        let _ = std::fs::remove_file(&scratch);
        linked
    });
    match linked {
        Ok(()) => {
            sync_dir_of(&dir.join("install-id"))?;
            Ok(id)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_install_id(dir)?
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "the winner's id vanished")
            }),
        Err(e) => Err(e),
    }
}

/// Claim `date` for this data dir: `true` when this process made the claim.
/// Claims are never removed, so no clock change reopens a used date.
#[cfg(unix)]
fn claim_day(dir: &Path, date: chrono::NaiveDate) -> std::io::Result<bool> {
    let path = dir.join(format!("day-{date}"));
    match create_new_private(&path) {
        Ok(file) => {
            file.sync_all()?;
            sync_dir_of(&path)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// The owner id and date of an `install-date` line: exactly `<id> <YYYY-MM-DD>`
/// with a real calendar day, nothing before, between or after.
#[cfg(unix)]
fn parse_date_line(bytes: &[u8]) -> Option<(&str, chrono::NaiveDate)> {
    let line = std::str::from_utf8(bytes).ok()?;
    let (id, date) = line.split_once(' ')?;
    let parsed = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    // The round trip refuses forms the parser tolerates, such as `2026-1-5`.
    (is_id(id) && parsed.to_string() == date).then_some((id, parsed))
}

/// The date `install-date` records for `id`, if it holds a valid line for it.
#[cfg(unix)]
fn recorded_date(path: &Path, id: &str) -> Option<String> {
    let bytes = read_private_file(path).ok()??;
    let (owner, date) = parse_date_line(&bytes)?;
    (owner == id).then(|| date.to_string())
}

/// The install date kept beside `id` in `install-date` as `<id> <date>`.
/// Missing: written with `today`, by link so racing checks keep one date.
/// A valid line for another id (the id was reset): replaced by a rename over
/// it. Anything else at the name (a link, a directory, a shared, unreadable,
/// oversized or malformed file) gives no date and is left as it is; the
/// check then sends without the field.
#[cfg(unix)]
fn install_date(dir: &Path, id: &str, today: chrono::NaiveDate) -> Option<String> {
    let path = dir.join("install-date");
    let line = format!("{id} {today}");
    let read = read_private_file(&path).ok()?;
    let owner = match &read {
        None => None,
        Some(bytes) => Some(parse_date_line(bytes)?),
    };
    match owner {
        Some((owner, date)) if owner == id => Some(date.to_string()),
        Some(_) => {
            let scratch = write_scratch(dir, &line).ok()?;
            if std::fs::rename(&scratch, &path).is_err() {
                let _ = std::fs::remove_file(&scratch);
                return None;
            }
            let _ = sync_dir_of(&path);
            Some(today.to_string())
        }
        None => {
            let scratch = write_scratch(dir, &line).ok()?;
            let linked = std::fs::hard_link(&scratch, &path);
            let _ = std::fs::remove_file(&scratch);
            match linked {
                Ok(()) => {
                    let _ = sync_dir_of(&path);
                    Some(today.to_string())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => recorded_date(&path, id),
                Err(_) => None,
            }
        }
    }
}

/// The filesystem half of a check: the dir, the id, the install date, the
/// day's claim. Runs on its own thread; any failure but the date's stops the
/// check before the send.
#[cfg(unix)]
fn prepare(data_dir: &Path, date: chrono::NaiveDate) -> Result<(String, Option<String>), Outcome> {
    let dir = state_dir(data_dir).map_err(|_| Outcome::NoId)?;
    let id = match read_install_id(&dir) {
        Ok(Some(id)) => id,
        Ok(None) => publish_id(&dir).map_err(|_| Outcome::NoId)?,
        Err(_) => return Err(Outcome::NoId),
    };
    let installed = install_date(&dir, &id, date);
    match claim_day(&dir, date) {
        Ok(true) => Ok((id, installed)),
        Ok(false) | Err(_) => Err(Outcome::NoClaim),
    }
}

/// One check: decide, read or publish the id, claim the day, re-read the
/// date, send. Awaited by rows; the task spawns it.
pub(crate) async fn heartbeat_once(
    snapshot: &Snapshot,
    dir: &Path,
    client: &reqwest::Client,
    url: &str,
    today: Today,
) -> Outcome {
    if let Err(why) = decide(snapshot) {
        return Outcome::Skipped(why);
    }
    let Some(date) = today() else {
        return Outcome::NoDate;
    };
    // The filesystem work runs on a thread of its own, never a runtime
    // worker or the blocking pool: a stalled disk holds only that thread,
    // and the caller (the task) can stop waiting for it.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let data_dir = dir.to_path_buf();
    #[cfg(test)]
    let stall = seam::take_stall(&data_dir);
    let spawned = std::thread::Builder::new()
        .name("heartbeat-fs".to_owned())
        .spawn(move || {
            #[cfg(test)]
            if let Some(s) = &stall {
                let _ = s.reached.send(());
                let _ = s.release.recv();
            }
            let _ = tx.send(prepare(&data_dir, date));
            #[cfg(test)]
            if let Some(s) = stall {
                let _ = s.done.send(());
            }
        });
    if spawned.is_err() {
        return Outcome::NoId;
    }
    let (id, installed) = match rx.await {
        Ok(Ok(found)) => found,
        Ok(Err(outcome)) => return outcome,
        Err(_) => return Outcome::NoId,
    };
    // A check whose filesystem work ran past midnight sends nothing: no
    // check sends for a date other than the one it claimed. (A request sent
    // just before midnight can still arrive just after it; register row.)
    if today() != Some(date) {
        return Outcome::DateMoved;
    }
    send(client, url, &id, installed.as_deref()).await
}

/// The request: the five fields, plus `install_date` when there is one (left
/// out, not null, when there is none). Any status but 2xx, and any error, is
/// a failed send; none is retried.
async fn send(
    client: &reqwest::Client,
    url: &str,
    install_id: &str,
    install_date: Option<&str>,
) -> Outcome {
    #[derive(serde::Serialize)]
    struct Payload<'a> {
        project: &'a str,
        event: &'a str,
        version: String,
        runtime: String,
        install_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        install_date: Option<&'a str>,
    }
    let payload = Payload {
        project: PROJECT,
        event: EVENT,
        version: reported_version(Origin::current()),
        runtime: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        install_id,
        install_date,
    };
    let Ok(body) = serde_json::to_vec(&payload) else {
        return Outcome::Failed;
    };
    let sent = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await;
    match sent {
        Ok(response) if response.status().is_success() => Outcome::Sent,
        Ok(_) | Err(_) => {
            tracing::debug!("heartbeat not delivered");
            Outcome::Failed
        }
    }
}

/// The client policy every heartbeat client shares: 3 s, no redirects, no
/// proxy, no cookies.
pub(crate) fn base_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .referer(false)
        .timeout(std::time::Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
}

/// The release client's builder: [`base_builder`] plus HTTPS only, with
/// certificate verification on. Shared so a row's trusting control differs
/// from the release client only by one extra root.
pub(crate) fn production_builder() -> reqwest::ClientBuilder {
    let builder = base_builder().https_only(true);
    // A row stands in for a build with no usable TLS backend: an unknown TLS
    // config makes `build()` fail the same way, so the fallback after a failed
    // build is what the row exercises.
    #[cfg(test)]
    if seam::release_client_broken() {
        return builder.use_preconfigured_tls(());
    }
    builder
}

/// The release client, or `None` when it cannot be built (no TLS backend):
/// then nothing is sent, rather than a client without these limits.
pub(crate) fn production_client() -> Option<reqwest::Client> {
    // `base_builder` already refuses redirects; the policy is stated again on
    // the chain that builds, because the redirect scan (security::ssrf) reads only
    // the function that calls `build()`.
    production_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()
}

/// Where and how the release task sends: the literal receiver URL and the
/// release client. The task reads only this outside a test.
pub(crate) fn production_target() -> Option<(&'static str, reqwest::Client)> {
    production_client().map(|client| (URL, client))
}

/// What the task for one data dir uses.
pub(crate) struct Resolved {
    pub(crate) url: String,
    pub(crate) client: reqwest::Client,
    pub(crate) today: Today,
    pub(crate) every: std::time::Duration,
    /// True only for a target a test registered for this dir.
    pub(crate) from_seam: bool,
    /// The variables a registered target's snapshot carries (empty outside a
    /// test): how a start-site row sets an opt-out without `set_var`.
    pub(crate) seam_env: BTreeMap<String, String>,
}

/// The target `start` uses for `data_dir`: a registered test target (test
/// builds only), else [`production_target`], the system clock and one hour;
/// `None` when the release client cannot be built.
pub(crate) fn resolve(data_dir: &Path) -> Option<Resolved> {
    #[cfg(test)]
    if let Some(registered) = seam::resolved(data_dir) {
        return Some(registered);
    }
    #[cfg(not(test))]
    let _ = data_dir;
    let (url, client) = production_target()?;
    Some(Resolved {
        url: url.to_owned(),
        client,
        today: utc_today,
        every: std::time::Duration::from_secs(3600),
        from_seam: false,
        seam_env: BTreeMap::new(),
    })
}

/// The data dir the server's heartbeat uses: the gateway's data dir,
/// resolved as 4.0 resolves it (`MCP_GATEWAY_CONFIG_DIR`, else
/// home/.mcp-gateway), so 3.5.3 and 4.0 keep one install id. Not the 3.5
/// server's own data dir, which ignores that variable.
// One signature with the test build's `root`, which has none when no row
// registered one.
#[allow(clippy::unnecessary_wraps)]
#[cfg(not(test))]
pub(crate) fn root() -> Option<PathBuf> {
    Some(crate::config_persistence::gateway_data_dir())
}

/// In a test build only a root a row registered on this thread counts, and
/// with none the server starts no heartbeat: never the real home.
#[cfg(test)]
pub(crate) fn root() -> Option<PathBuf> {
    seam::registered_root()
}

/// The system clock's UTC date; `None` when the clock reads before the epoch,
/// which sends nothing (as on 4.0, whose clock refuses such a time).
fn utc_today() -> Option<chrono::NaiveDate> {
    date_of(std::time::SystemTime::now())
}

/// The UTC date of `at`, or `None` before the epoch: [`utc_today`] at a time
/// a row can choose.
fn date_of(at: std::time::SystemTime) -> Option<chrono::NaiveDate> {
    let since = at.duration_since(std::time::UNIX_EPOCH).ok()?;
    let secs = i64::try_from(since.as_secs()).ok()?;
    chrono::DateTime::from_timestamp(secs, 0).map(|t| t.date_naive())
}

/// Start the server's heartbeat task: a check at start, then hourly, ending
/// on `shutdown`. Neither startup nor a request ever awaits it.
pub(crate) fn start(
    data_dir: PathBuf,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // No release client (no TLS backend): the task ends and sends nothing.
        let Some(target) = resolve(&data_dir) else {
            tracing::debug!("heartbeat off: no client");
            return;
        };
        loop {
            // A registered test target stands for a release build with
            // nothing set; everything else reads this process.
            let snapshot = if target.from_seam {
                Snapshot {
                    build: Build::Release,
                    os: std::env::consts::OS,
                    env: target.seam_env.clone(),
                }
            } else {
                Snapshot::from_process()
            };
            let check = heartbeat_once(
                &snapshot,
                &data_dir,
                &target.client,
                &target.url,
                target.today,
            );
            // Shutdown wins over a check in flight and over the wait.
            tokio::select! {
                _ = shutdown.recv() => return,
                outcome = check => {
                    // A row waits on this event, never on a sleep.
                    #[cfg(test)]
                    seam::record(&data_dir, outcome);
                    #[cfg(not(test))]
                    let _ = outcome;
                }
            }
            tokio::select! {
                _ = shutdown.recv() => return,
                () = tokio::time::sleep(target.every) => {}
            }
        }
    })
}

/// Test-only targets, keyed by data dir: a row registers its own temp dir, so
/// a server another row starts can never reach its listener. Compiled out of
/// release builds with the rest of `cfg(test)`.
#[cfg(test)]
pub(crate) mod seam {
    use std::path::{Path, PathBuf};

    /// What `start` uses for a registered data dir instead of the process's
    /// own build, URL, client and clock.
    pub(crate) struct Target {
        pub(crate) url: String,
        pub(crate) client: reqwest::Client,
        pub(crate) today: super::Today,
        /// The check interval for this dir (production: one hour).
        pub(crate) every: std::time::Duration,
        /// When set, the check's filesystem thread stalls before its first
        /// filesystem call (a stalled disk).
        pub(crate) stall: Option<Stall>,
    }

    /// A stalled disk: the filesystem thread sends `reached` on arrival,
    /// waits for `release`, and sends `done` as it exits.
    pub(crate) struct Stall {
        pub(crate) reached: std::sync::mpsc::Sender<()>,
        pub(crate) release: std::sync::mpsc::Receiver<()>,
        pub(crate) done: std::sync::mpsc::Sender<()>,
    }

    /// Removes the registration when dropped.
    pub(crate) struct Guard(PathBuf);

    impl Drop for Guard {
        fn drop(&mut self) {
            targets().remove(&self.0);
            envs().remove(&self.0);
            outcomes_by_dir().remove(&self.0);
        }
    }

    /// The registered targets, by data dir.
    fn targets() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, Target>> {
        static TARGETS: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Target>> =
            std::sync::Mutex::new(std::collections::BTreeMap::new());
        TARGETS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The variables registered for a dir's snapshot, by data dir.
    fn envs() -> std::sync::MutexGuard<
        'static,
        std::collections::BTreeMap<PathBuf, super::BTreeMap<String, String>>,
    > {
        static ENVS: std::sync::Mutex<
            std::collections::BTreeMap<PathBuf, super::BTreeMap<String, String>>,
        > = std::sync::Mutex::new(std::collections::BTreeMap::new());
        ENVS.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Give the target registered for `dir` these variables in its snapshot
    /// (W1', W2': an opt-out set on the start site's own input, never `set_var`).
    /// Unix only, as the start rows that use it are.
    #[cfg(unix)]
    pub(crate) fn set_env(dir: &Path, env: &[(&str, &str)]) {
        envs().insert(
            dir.to_path_buf(),
            env.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
    }

    thread_local! {
        static ROOT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    }

    /// Clears this thread's root when dropped.
    #[cfg(unix)]
    pub(crate) struct RootGuard;

    #[cfg(unix)]
    impl Drop for RootGuard {
        fn drop(&mut self) {
            ROOT.with(|r| *r.borrow_mut() = None);
        }
    }

    /// Make `dir` the root a server started on this thread uses, until the
    /// guard drops. Unix only, as the start rows that use it are.
    #[cfg(unix)]
    pub(crate) fn register_root(dir: &Path) -> RootGuard {
        ROOT.with(|r| *r.borrow_mut() = Some(dir.to_path_buf()));
        RootGuard
    }

    /// This thread's registered root.
    pub(super) fn registered_root() -> Option<PathBuf> {
        ROOT.with(|r| r.borrow().clone())
    }

    /// Register `target` for `dir`, until the guard drops.
    pub(crate) fn register(dir: &Path, target: Target) -> Guard {
        targets().insert(dir.to_path_buf(), target);
        Guard(dir.to_path_buf())
    }

    /// What `start` uses for a registered `dir`.
    pub(super) fn resolved(dir: &Path) -> Option<super::Resolved> {
        targets().get(dir).map(|t| super::Resolved {
            url: t.url.clone(),
            client: t.client.clone(),
            today: t.today,
            every: t.every,
            from_seam: true,
            seam_env: envs().get(dir).cloned().unwrap_or_default(),
        })
    }

    /// What the started task's checks returned, by data dir.
    fn outcomes_by_dir()
    -> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, Vec<super::Outcome>>>
    {
        static OUTCOMES: std::sync::Mutex<
            std::collections::BTreeMap<PathBuf, Vec<super::Outcome>>,
        > = std::sync::Mutex::new(std::collections::BTreeMap::new());
        OUTCOMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a finished check for a registered `dir`.
    pub(super) fn record(dir: &Path, outcome: super::Outcome) {
        if targets().contains_key(dir) {
            outcomes_by_dir()
                .entry(dir.to_path_buf())
                .or_default()
                .push(outcome);
        }
    }

    /// The outcomes of every check the task ran for `dir`, in order.
    pub(crate) fn outcomes(dir: &Path) -> Vec<super::Outcome> {
        outcomes_by_dir().get(dir).cloned().unwrap_or_default()
    }

    /// The stall registered for `dir`, taken once.
    pub(super) fn take_stall(dir: &Path) -> Option<Stall> {
        targets().get_mut(dir).and_then(|t| t.stall.take())
    }

    // Per thread: a `#[tokio::test]` runtime is single-threaded, so the task
    // `start` spawns sees the flag of the row that set it, and no other row does.
    thread_local! {
        static NO_RELEASE_CLIENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// While this is held, the release client cannot be built on this thread.
    pub(crate) struct ClientBroken;

    impl Drop for ClientBroken {
        fn drop(&mut self) {
            NO_RELEASE_CLIENT.with(|flag| flag.set(false));
        }
    }

    /// Make [`super::production_builder`]'s client fail to build on this
    /// thread until the returned guard drops.
    pub(crate) fn break_release_client() -> ClientBroken {
        NO_RELEASE_CLIENT.with(|flag| flag.set(true));
        ClientBroken
    }

    pub(super) fn release_client_broken() -> bool {
        NO_RELEASE_CLIENT.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
#[path = "heartbeat_fixtures.rs"]
pub(crate) mod fixtures;

#[cfg(test)]
#[path = "heartbeat_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "heartbeat_wiring_tests.rs"]
mod wiring_tests;

#[cfg(test)]
#[path = "heartbeat_fail_tests.rs"]
mod fail_tests;

#[cfg(test)]
#[path = "heartbeat_scan_tests.rs"]
mod scan_tests;

// Several rows call `prepare`, which keeps no state off unix on this line.
#[cfg(all(test, unix))]
#[path = "heartbeat_date_tests.rs"]
mod date_tests;
