// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The fetch with a shell script as node: how it ends, whatever npm did. A
//! survivor refuses the run, the credential dies with the fetch, a caller
//! that goes away ends it, no argument list shows the credential, and the
//! gateway follows no link npm left.

use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::io::{AsyncBufReadExt as _, BufReader};

use super::super::super::home::PreviewDir;
use super::super::super::scan::{self, Scanned};
use super::super::super::watchdog::Kill;
use super::*;

/// An `npm install` that writes a lock with nothing in it.
const LOCKS: &str = r#"echo '{"packages":{}}' > pkg/package-lock.json"#;
/// An `npm ci` that installs a package with one entry point.
const INSTALLS: &str = "d=pkg/node_modules/mcp-fake; /bin/mkdir -p $d; \
     echo '{\"bin\":\"cli.js\"}' > $d/package.json; echo > $d/cli.js";

/// An nvm version tree whose node is a shell script, removed with the value.
struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    /// The tree `name`: its node runs `install` and `ci` for npm's two steps
    /// and, for the package, says `ran` and echoes its input. `version` runs
    /// first in the helper's `node --version`.
    fn new(rig: &Rig, name: &str, version: &str, install: &str, ci: &str) -> Self {
        let root = rig.user.join(".nvm/versions/node").join(name);
        let cli = root.join("lib/node_modules/npm/bin");
        std::fs::create_dir_all(&cli).expect("npm's folder");
        std::fs::create_dir_all(root.join("bin")).expect("bin");
        std::fs::write(cli.join("npm-cli.js"), "").expect("npm-cli.js");
        let node = root.join("bin/node");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then {version}; exit 0; fi\nshift\n\
             case \"$1\" in\ninstall) {install} ;;\nci) {ci} ;;\n*) echo ran; exec /bin/cat ;;\nesac\n"
        );
        crate::test_stub::write_executable(&node, &script);
        std::fs::write(root.join("bin/npx"), "").expect("npx");
        Self(root)
    }

    fn npx(&self) -> PathBuf {
        self.0.join("bin/npx")
    }
}

/// `npx mcp-fake` from `tree`, the registry at `registry`.
async fn start(
    rig: &Rig,
    tree: &Tree,
    registry: u16,
    scanner: Scanner,
) -> Result<Started, Refusal> {
    rig.start(&tree.npx(), &["mcp-fake"], registry, None, scanner)
        .await
}

/// FETCH.2 and FETCH.5's order. Kills "the credential lives on into the run":
/// it opens a tunnel while the fetch runs, and is refused once the run has
/// started, with the slot free again.
#[test]
fn a_finished_fetch_closes_its_credential_before_the_run() {
    on_rig(|rig| async move {
        let install = format!("/bin/sleep 1; {LOCKS}");
        let tree = Tree::new(&rig, "row-finished", ":", &install, INSTALLS);
        let registry = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = registry.local_addr().expect("its port").port();
        let mut fetching = Box::pin(start(&rig, &tree, port, host_scan));
        let credential = tokio::select! {
            ended = &mut fetching => panic!("no fetch was seen: {ended:?}"),
            credential = rig.credential() => credential,
        };
        assert_eq!(rig.status(&credential).await, "HTTP/1.1 200", "the control");
        let mut started = fetching.await.expect("the fetch and the start");
        rig.closed(&credential).await;
        let mut lines = BufReader::new(&mut started.stdout).lines();
        let first = tokio::time::timeout(SOON, lines.next_line()).await;
        let first = first.expect("the run spoke").expect("read it");
        assert_eq!(first.as_deref(), Some("ran"));
        clean(started.preview).await;
    });
}

/// FETCH.2. Kills "a failed fetch leaves its credential working" and "npm's
/// own words are lost": the refusal names the step and npm's last line.
#[test]
fn a_failed_fetch_closes_its_credential_too() {
    on_rig(|rig| async move {
        let fails = "/bin/sleep 1; echo first >&2; echo npm said no >&2; exit 1";
        let tree = Tree::new(&rig, "row-failed", ":", fails, INSTALLS);
        let mut fetching = Box::pin(start(&rig, &tree, 0, host_scan));
        let credential = tokio::select! {
            ended = &mut fetching => panic!("no fetch was seen: {ended:?}"),
            credential = rig.credential() => credential,
        };
        let refusal = fetching.await.expect_err("npm failed");
        let why = "the fetch's npm install (npm said no)";
        assert_eq!(refusal, Refusal::Step(why.to_owned()));
        rig.closed(&credential).await;
        assert_eq!(rig.previews(), Vec::<PathBuf>::new(), "the home is gone");
    });
}

/// An `npm install` that leaves a process behind: in a group of its own and
/// with its environment cleared, so neither the group kill nor the scan finds
/// it. It asks the proxy for the registry with its fetch's credential, at once
/// and again when `go` is in the home, and writes the first bytes of each
/// answer there. The step ends once the first answer is in.
const LEAVES_AN_ESCAPEE: &str = r#"set -m
/usr/bin/env -i HOME="$HOME" PROXY="$HTTP_PROXY" /bin/sh -c '
port=${PROXY##*:}
auth=${PROXY#http://}
auth=$(printf %s "${auth%@*}" | /usr/bin/base64)
ask() {
  { printf "CONNECT registry.npmjs.org:443 HTTP/1.1\r\nProxy-Authorization: Basic %s\r\n\r\n" "$auth"
    /bin/sleep 1
  } | /usr/bin/nc -w 2 127.0.0.1 "$port" | /usr/bin/head -c 12 > "$HOME/$1"
}
ask in-its-own
n=0
until [ -e "$HOME/go" ] || [ $n -ge 300 ]; do n=$((n+1)); /bin/sleep 0.2; done
ask in-the-next
' </dev/null >/dev/null 2>&1 &
until [ -s "$HOME/in-its-own" ]; do /bin/sleep 0.1; done
"#;

/// FETCH.2. Kills "two fetches share a credential": a process that outlived
/// its preview's fetch asks the proxy again while another preview fetches, and
/// is refused. Every fetch comes through the front's one port, so that request
/// is all it can send to either preview's proxy. Its first request, during its
/// own fetch, was let through; the other fetch's credential still is after it.
#[test]
fn an_escapee_from_one_fetch_cannot_use_the_proxy_in_the_next() {
    on_rig(|rig| async move {
        let install = format!("{LEAVES_AN_ESCAPEE}{LOCKS}");
        let tree = Tree::new(&rig, "row-escapee", ":", &install, INSTALLS);
        let registry = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = registry.local_addr().expect("its port").port();
        let started = start(&rig, &tree, port, host_scan).await;
        let started = started.expect("the fetch and the start");
        let home = rig
            .previews()
            .iter()
            .filter_map(|preview| std::fs::read_dir(preview).ok())
            .flatten()
            .filter_map(|entry| Some(entry.ok()?.path()))
            .find(|path| path.join("in-its-own").exists())
            .expect("the preview's home");
        let answer = |name: &str| {
            let said = std::fs::read_to_string(home.join(name)).ok()?;
            (said.len() == 12).then_some(said)
        };
        assert_eq!(
            answer("in-its-own").as_deref(),
            Some("HTTP/1.1 200"),
            "the control"
        );

        let other = Tree::new(&rig, "row-next", ":", "/bin/sleep 300", INSTALLS);
        let mut next = Box::pin(start(&rig, &other, port, host_scan));
        let refused = tokio::select! {
            ended = &mut next => panic!("the next fetch ended by itself: {ended:?}"),
            refused = async {
                let live = rig.credential().await;
                std::fs::write(home.join("go"), "").expect("say go");
                let refused = until("second answer", || answer("in-the-next")).await;
                let own = rig.status(&live).await;
                assert_eq!(own, "HTTP/1.1 200", "the next fetch was still on");
                refused
            } => refused,
        };
        assert_eq!(refused, "HTTP/1.1 407");
        drop(next);
        // A busy Mac may not confirm in time that the home image is detached.
        // That home then stays; no other end but a clean one passes.
        let ended = started.preview.finish().await;
        let home_only = ended.home_unconfirmed
            && !ended.unsettled
            && ended.left.is_empty()
            && ended.cause.is_none();
        assert!(ended.clean || home_only, "the end: {ended:?}");
        let kept = home.parent().filter(|_| !ended.clean);
        until("cleared homes", || {
            let others = rig.previews().iter().all(|it| Some(it.as_path()) == kept);
            others.then_some(())
        })
        .await;
    });
}

/// The preview [`leaves_two`] was asked about.
static SURVIVED: Mutex<Option<String>> = Mutex::new(None);

/// A scan that could not end two processes.
fn leaves_two(mark: &str, _: Kill, _: scan::Preview) -> Scanned {
    *SURVIVED.lock().expect("lock") = Some(mark.to_owned());
    Scanned {
        reported: vec![412, 418],
        ..Scanned::default()
    }
}

/// FETCH.2. Kills "the scan between the phases is removed, or its verdict
/// ignored": a survivor of the first step refuses the preview by pid, npm's
/// second step never runs, and the home it may still hold is kept attached,
/// which the refusal says as well.
#[test]
fn a_survivor_refuses_the_run_and_is_listed_by_pid() {
    on_rig(|rig| async move {
        let tree = Tree::new(&rig, "row-survivor", ":", LOCKS, INSTALLS);
        let refusal = start(&rig, &tree, 0, leaves_two)
            .await
            .expect_err("refused");
        let Refusal::Step(said) = &refusal else {
            panic!("{refusal:?}");
        };
        // The step's group may be named between the two, if its kill was sent.
        assert!(said.starts_with("the fetch's sweep ("), "{said}");
        let left = "processes found, not killed: 412, 418; \
                    other processes may be left; \
                    the cleanup of its home image was not confirmed. \
                    Restart the gateway; its next preview tries to clear it.)";
        assert!(said.ends_with(left), "{said}");

        let mark = SURVIVED.lock().expect("lock").take().expect("the scan ran");
        let folder = rig.prepared.folder().path();
        let kept = PreviewDir::reopen(rig.prepared.root(), folder, &mark).expect("kept");
        let home = kept.mount_path();
        let made = |path: &str| home.join(path).exists();
        assert!(made("pkg/package-lock.json"), "the first step ran");
        assert!(!made("pkg/node_modules"), "the second never did");

        // The row's own cleanup of what the launch rightly left.
        let detached = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-force"])
            .arg(&home)
            .output()
            .expect("hdiutil");
        assert!(detached.status.success(), "{detached:?}");
        std::fs::remove_dir(&home).expect("the bare mount point");
        std::fs::remove_dir_all(kept.path()).expect("the folder");
    });
}

/// The pid that [`kills_one`] names next.
static NEXT_KILLED: AtomicU32 = AtomicU32::new(412);

/// A scan that settled after it killed one process, another at every call.
fn kills_one(_: &str, _: Kill, _: scan::Preview) -> Scanned {
    Scanned {
        killed: vec![NEXT_KILLED.fetch_add(1, Ordering::Relaxed)],
        clean: true,
        ..Scanned::default()
    }
}

/// Kills "only the run's killed processes are named": those of both fetch
/// steps are in the preview's end. A row of the launch's own holds the detach
/// back and reads what is told by then.
#[test]
fn an_end_names_what_the_fetch_killed() {
    on_rig(|rig| async move {
        let tree = Tree::new(&rig, "row-killed", ":", LOCKS, INSTALLS);
        let started = start(&rig, &tree, 0, kills_one).await;
        let preview = started.expect("the fetch and the start").preview;
        let ended = preview.finish().await;
        assert!(ended.clean, "{ended:?}");
        assert_eq!(ended.killed, [412, 413]);
    });
}

/// Kills "a caller that goes away leaves npm running to the deadline": the
/// start is dropped in the middle of npm's first step, and long before the
/// deadline npm is gone, the home is gone, the credential is refused and the
/// next fetch gets the slot.
#[test]
fn a_dropped_start_ends_its_fetch_at_once() {
    on_rig(|rig| async move {
        let tree = Tree::new(&rig, "row-dropped", ":", "/bin/sleep 300", INSTALLS);
        let runs = || {
            let npm = "row-dropped/lib/node_modules/npm/bin/npm-cli.js install";
            argument_lists().iter().any(|list| list.contains(npm))
        };
        let mut fetching = Box::pin(start(&rig, &tree, 0, host_scan));
        let credential = tokio::select! {
            ended = &mut fetching => panic!("the fetch ended by itself: {ended:?}"),
            credential = async {
                until("npm process", || runs().then_some(())).await;
                rig.credential().await
            } => credential,
        };
        drop(fetching);
        until("cleared home", || rig.previews().is_empty().then_some(())).await;
        assert!(!runs(), "npm is still running");
        rig.closed(&credential).await;
    });
}

/// The caller that [`caller_leaves`] takes away, and the step as whose end it
/// goes; then how many steps ended.
static LEAVING: Mutex<Option<(CancellationToken, u32)>> = Mutex::new(None);
static STEPS_ENDED: AtomicU32 = AtomicU32::new(0);

/// A scan that settled, during which the caller of the start may go away.
fn caller_leaves(_: &str, _: Kill, _: scan::Preview) -> Scanned {
    let ended = STEPS_ENDED.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some((caller, step)) = LEAVING.lock().expect("lock").as_ref()
        && *step == ended
    {
        caller.cancel();
    }
    Scanned {
        clean: true,
        ..Scanned::default()
    }
}

/// A start on the tree `name` whose caller leaves as npm's step `step` ends:
/// it is refused, no later step ran, and its home is cleared.
fn a_caller_leaving_at(name: &'static str, step: u32) {
    on_rig(|rig| async move {
        let tree = Tree::new(&rig, name, ":", LOCKS, INSTALLS);
        let target = Target {
            program: tree.npx(),
            args: vec!["mcp-fake".into()],
        };
        let seams = Seams {
            front: rig.holder,
            resolve: Arc::new(TestResolve),
            connect: Arc::new(TestDialer(0)),
            scanner: caller_leaves,
        };
        let order = Order::with(Instant::now() + DEADLINE, None, seams);
        STEPS_ENDED.store(0, Ordering::Relaxed);
        *LEAVING.lock().expect("lock") = Some((order.dropped.clone(), step));
        let started = super::start(rig.gateway.clone(), target, Vec::new(), order).await;
        *LEAVING.lock().expect("lock") = None;
        let refusal = started.expect_err("refused").refusal.to_string();
        assert!(refusal.contains("the request was dropped"), "{refusal}");
        assert_eq!(STEPS_ENDED.load(Ordering::Relaxed), step, "steps that ran");
        assert!(rig.previews().is_empty(), "the home is gone");
    });
}

/// Kills "a caller that leaves between two steps still gets the second one
/// started": every step that starts also ends, and only the first did.
#[test]
fn a_caller_that_leaves_between_two_steps_starts_no_second_one() {
    a_caller_leaving_at("row-between", 1);
}

/// Kills "a caller that leaves as the fetch is done still gets its server
/// started": only the check right before the run can refuse here.
#[test]
fn a_caller_that_leaves_after_the_fetch_starts_no_run() {
    a_caller_leaving_at("row-after", 2);
}

/// Kills "a caller that goes away still waits for the slot": another fetch
/// holds it throughout, and the dropped start's home is cleared all the same.
#[test]
fn a_dropped_start_leaves_the_queue_for_the_slot() {
    on_rig(|rig| async move {
        let tree = Tree::new(&rig, "row-queued", ":", LOCKS, INSTALLS);
        let other = AllowlistProxy::bind(
            None,
            Arc::new(TestResolve),
            Arc::new(TestDialer(0)),
            Arc::new(System),
        )
        .expect("a proxy");
        let held = rig.front.attach(&other, Instant::now() + SOON).await;
        let held = held.expect("the slot");
        // The trust folder is the last thing made before the wait.
        let waits = || {
            rig.previews()
                .iter()
                .filter_map(|preview| std::fs::read_dir(preview).ok())
                .flatten()
                .filter_map(Result::ok)
                .any(|entry| entry.path().join(".trust/ca.pem").exists())
        };
        let mut fetching = Box::pin(start(&rig, &tree, 0, host_scan));
        tokio::select! {
            ended = &mut fetching => panic!("the start did not wait: {ended:?}"),
            () = until("waiting start", || waits().then_some(())) => {}
        }
        drop(fetching);
        until("cleared home", || rig.previews().is_empty().then_some(())).await;
        drop(held);
    });
}

/// Kills "the credential, or the proxy's address, is an argument": while the
/// helper and then npm run, no argument list on this Mac holds either. The
/// version call takes a second, so the helper itself is seen too.
#[test]
fn no_argument_list_shows_the_credential() {
    on_rig(|rig| async move {
        let install = format!("/bin/sleep 1; {LOCKS}");
        let tree = Tree::new(&rig, "row-arguments", "/bin/sleep 1", &install, INSTALLS);
        let mut fetching = Box::pin(start(&rig, &tree, 0, host_scan));
        let mut lists = Vec::new();
        let mut seen = |what: &str| {
            let now = argument_lists();
            let found = now.iter().any(|list| list.contains(what));
            lists.extend(now);
            found.then_some(())
        };
        let credential = tokio::select! {
            ended = &mut fetching => panic!("the fetch was not seen: {ended:?}"),
            credential = async {
                until("helper", || seen("__preview-sandbox -")).await;
                until("npm", || seen("npm-cli.js install")).await;
                rig.credential().await
            } => credential,
        };
        let started = fetching.await.expect("the fetch and the start");
        clean(started.preview).await;
        for secret in [credential.secret(), "http://x:"] {
            let shown = lists.iter().any(|list| list.contains(secret));
            assert!(!shown, "an argument list shows it");
        }
    });
}

/// The word in every file a planted link leads to.
const CANARY: &str = "canary-7f3a";

/// Kills m-follow-link: npm leaves a link in place of the lock, the install
/// folder or the package's manifest, each to a file outside the home that
/// would pass if it were read. Each is refused, and no refusal holds a word
/// of that file.
#[test]
fn the_gateway_follows_no_link_npm_left() {
    let outside = tempfile::tempdir().expect("a folder outside the home");
    let lock = outside.path().join("package-lock.json");
    let manifest = outside.path().join("package.json");
    std::fs::write(&lock, format!(r#"{{"packages":{{}},"x":"{CANARY}"}}"#)).expect("lock");
    std::fs::write(&manifest, format!(r#"{{"bin":"cli.js","x":"{CANARY}"}}"#)).expect("manifest");
    let relink = "/bin/rm pkg/node_modules/mcp-fake/package.json; /bin/ln -s";
    let table = [
        (
            format!("/bin/ln -s '{}' pkg/package-lock.json", lock.display()),
            INSTALLS.to_owned(),
            "the fetch's lock check (reading the lock (not a plain file))",
        ),
        (
            format!(
                "/bin/rmdir pkg; /bin/ln -s '{}' pkg",
                outside.path().display()
            ),
            INSTALLS.to_owned(),
            "the fetch's lock check (opening the install folder: ",
        ),
        (
            LOCKS.to_owned(),
            format!(
                "{INSTALLS}; {relink} '{}' pkg/node_modules/mcp-fake/package.json",
                manifest.display()
            ),
            "the package has no single entry point",
        ),
    ];
    on_rig(|rig| async move {
        for (install, ci, why) in table {
            let tree = Tree::new(&rig, "row-links", ":", &install, &ci);
            let refusal = start(&rig, &tree, 0, host_scan).await.expect_err(why);
            let (Refusal::Step(said) | Refusal::Command(said)) = &refusal else {
                panic!("{refusal:?}");
            };
            assert!(said.starts_with(why), "{said}");
            assert!(!said.contains(CANARY), "{said}");
        }
    });
}
