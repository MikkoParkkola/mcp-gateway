// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A change no signal carries (an in-place schema change, a type the source
//! stops offering, a scope that moves, the source's own refusal) is found
//! within about a second while a stream writes frames: once the last full
//! check started a second ago, the next frame runs it again first.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};

use super::EventSource;
use super::fanout::SourceEvent;
use super::stream_task::Seen;
use super::stream_test_support::{
    Fixture, NAME, Probe, RESULT, Reader, TERMINATED, caller, code, fixture, methods,
};
use super::types::{EventDescriptor, RpcError, SourceKind, Visibility};

/// How old the last full check may get before a frame runs it again.
const AGE: Duration = Duration::from_secs(1);

fn tags(frames: &[Value]) -> Vec<&str> {
    frames
        .iter()
        .map(|frame| frame["params"]["data"]["tag"].as_str().unwrap_or_default())
        .collect()
}

/// Five occurrences owed to a stream resumed from before them, so they are
/// one page read after one full check. e1 is in the channel, e2 waits for
/// room: the stream is in the middle of the page.
async fn mid_page(f: &Fixture) -> Reader {
    let first = f.open().await.first;
    let from = first["params"]["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    for n in 1..=5 {
        f.put(&format!("e{n}")).await;
    }
    let params = json!({ "name": NAME, "cursor": from, "heartbeatMs": 5000 });
    let reader = Reader::of(f.open_as(caller("alice"), params).await.expect("opened"));
    // On the callers' paused clock: lets the task run to its wait for room.
    // timing: precondition
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(
        f.hub.stream_reserves_pending(),
        1,
        "control: e2 waits for room mid-page"
    );
    reader
}

fn checks(f: &Fixture) -> usize {
    f.gate.visits.load(Ordering::SeqCst)
}

/// Run `row` until one run meets no credential change anywhere in the test
/// process. Another row publishing a config raises one, which runs a full
/// check of its own and would spoil a count of them.
async fn undisturbed<T, F: Future<Output = T>>(row: impl Fn() -> F) -> T {
    for _ in 0..5 {
        let changes = super::CREDENTIALS_CHANGED.subscribe();
        let out = row().await;
        if !changes.has_changed().unwrap_or(true) {
            return out;
        }
    }
    panic!("five runs in a row met a credential change");
}

/// Five frames in order, and how many full checks ran while they went out,
/// `wait` after the stream reached the middle of the page.
async fn checks_while_writing(wait: Duration) -> usize {
    let f = fixture();
    let mut reader = mid_page(&f).await;
    let before = checks(&f);
    // On the callers' paused clock: at least `wait` passes, exactly.
    // timing: lower-bound
    tokio::time::sleep(wait).await;
    for n in 1..=5 {
        let frame = reader.frame().await;
        assert_eq!(tags(&[frame]), [format!("e{n}")]);
    }
    checks(&f) - before
}

/// The probe type, with its scope and its source check steered by the row.
struct Steered {
    probe: Arc<Probe>,
    scope: Mutex<String>,
    /// How long the source check takes (virtual time).
    hold: Mutex<Duration>,
}

#[async_trait::async_trait]
impl EventSource for Steered {
    fn kind(&self) -> SourceKind {
        self.probe.kind()
    }
    fn descriptors(&self) -> Vec<EventDescriptor> {
        let scope = self.scope.lock().clone();
        let mut offered = self.probe.descriptors();
        for descriptor in &mut offered {
            descriptor.scope = Visibility::Backend(scope.clone());
        }
        offered
    }
    async fn authorize(
        &self,
        principal: &str,
        name: &str,
        arguments: &Value,
    ) -> Result<(), RpcError> {
        let hold = *self.hold.lock();
        if !hold.is_zero() {
            tokio::time::sleep(hold).await;
        }
        self.probe.authorize(principal, name, arguments).await
    }
    fn matches(
        &self,
        principal: &str,
        arguments: &Value,
        event: &SourceEvent,
        now: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        self.probe.matches(principal, arguments, event, now)
    }
}

/// A fixture whose probe type is served through [`Steered`].
fn steered() -> (Fixture, Arc<Steered>) {
    let f = fixture();
    let source = Arc::new(Steered {
        probe: Arc::clone(&f.probe),
        scope: Mutex::new("b".to_owned()),
        hold: Mutex::new(Duration::ZERO),
    });
    f.hub
        .register_source(Arc::clone(&source) as Arc<dyn EventSource>);
    (f, source)
}

/// The tags a stream wrote, then its close's frame methods and error code.
type Ended = (Vec<String>, Vec<String>, i64);

async fn ended(reader: &mut Reader) -> Ended {
    let (before, close) = reader.until_terminal().await;
    (
        tags(&before).into_iter().map(str::to_owned).collect(),
        methods(&close).into_iter().map(str::to_owned).collect(),
        code(&close[0]),
    )
}

/// What a stream writes, and how it ends, after `change` is made mid-page
/// and the age then passes. Run undisturbed: a credential change elsewhere
/// would run the full check with no age rule at all.
async fn after_change(change: fn(&Fixture, &Steered)) -> Ended {
    undisturbed(|| async move {
        let (f, source) = steered();
        let mut reader = mid_page(&f).await;
        change(&f, &source);
        // On the callers' paused clock: the age passes, exactly.
        // timing: lower-bound
        tokio::time::sleep(AGE).await;
        ended(&mut reader).await
    })
    .await
}

// 1: a schema changed in place mid-page ends the stream before the next
// frame once the last check is a second old, not at the next page.
#[tokio::test(start_paused = true)]
async fn schema_change_mid_page_ends_before_the_next_frame() {
    let (before, close, error) = after_change(|f, _| {
        *f.probe.payload_schema.lock() = json!({ "type": "object", "required": ["x"] });
    })
    .await;
    assert_eq!(before, ["e1"], "only the frame queued before the change");
    assert_eq!(close, [TERMINATED, RESULT]);
    assert_eq!(error, -32026);
}

// 2: a type the source stops offering, with no withdrawal counted, ends the
// stream as not found before the next frame.
#[tokio::test(start_paused = true)]
async fn removal_mid_page_ends_before_the_next_frame() {
    let (before, close, error) =
        after_change(|f, _| f.probe.offered.store(false, Ordering::SeqCst)).await;
    assert_eq!(before, ["e1"], "only the frame queued before the removal");
    assert_eq!(close, [TERMINATED, RESULT]);
    assert_eq!(error, -32023);
}

// 3: the source's own refusal mid-page ends the stream as revoked before the
// next frame.
#[tokio::test(start_paused = true)]
async fn source_refusal_mid_page_ends_before_the_next_frame() {
    let (before, close, error) =
        after_change(|f, _| f.probe.forbid.store(true, Ordering::SeqCst)).await;
    assert_eq!(before, ["e1"], "only the frame queued before the refusal");
    assert_eq!(close, [TERMINATED, RESULT]);
    assert_eq!(error, -32024);
}

// 4, control: while the last check is under a second old the frames go out
// with no full check between them.
#[tokio::test(start_paused = true)]
async fn a_fresh_check_writes_frames_without_another() {
    // The page's check ran a millisecond before the wait: 999 ms in all.
    // limit-under-test (paused-clock): the wait is virtual time under start_paused
    let wait = AGE
        .checked_sub(Duration::from_millis(2))
        .expect("the age is over 2 ms");
    let ran = undisturbed(|| checks_while_writing(wait)).await;
    assert_eq!(ran, 0, "no full check under a second");
}

// 5: the second passing mid-page runs exactly one full check; the frames
// after it ride on that fresh check.
#[tokio::test(start_paused = true)]
async fn the_age_runs_one_full_check_per_second() {
    let ran = undisturbed(|| checks_while_writing(AGE)).await;
    assert_eq!(ran, 1, "one full check after the second");
}

// 6: the type stays offered but its scope moves to a backend the caller
// cannot see: the stream ends as revoked before the next frame.
#[tokio::test(start_paused = true)]
async fn scope_move_mid_page_ends_before_the_next_frame() {
    let (before, close, error) =
        after_change(|_, source| *source.scope.lock() = "c".to_owned()).await;
    assert_eq!(before, ["e1"], "only the frame queued before the move");
    assert_eq!(close, [TERMINATED, RESULT]);
    assert_eq!(error, -32024);
}

// 7: a check slower than a second that passes admits its own frame only:
// the schema changed while it waited, so the frame after it checks again
// and the stream ends.
#[tokio::test(start_paused = true)]
async fn a_slow_passing_check_admits_one_frame() {
    let (before, close, error) = undisturbed(|| async {
        let (f, source) = steered();
        let mut reader = mid_page(&f).await;
        tokio::time::sleep(AGE).await;
        *source.hold.lock() = Duration::from_millis(1500);
        // Room for e2: its frame runs a check that waits on the source.
        let first = reader.frame().await;
        assert_eq!(tags(&[first]), ["e1"]);
        tokio::time::sleep(Duration::from_millis(500)).await;
        *f.probe.payload_schema.lock() = json!({ "type": "object", "required": ["x"] });
        ended(&mut reader).await
    })
    .await;
    assert_eq!(before, ["e2"], "only the frame the slow check admitted");
    assert_eq!(close, [TERMINATED, RESULT]);
    assert_eq!(error, -32026);
}

// 8: a check exactly a second old is stale; one step younger is fresh.
#[tokio::test(start_paused = true)]
async fn a_second_old_check_is_stale() {
    let (fresh, stale) = undisturbed(|| async {
        let f = fixture();
        let seen = Seen::now(&f.hub, NAME);
        // limit-under-test (paused-clock): the step is virtual time under start_paused
        let under = AGE
            .checked_sub(Duration::from_nanos(1))
            .expect("the age is over 1 ns");
        tokio::time::advance(under).await;
        let fresh = !seen.moved(&f.hub, NAME);
        // limit-under-test (paused-clock): the step is virtual time under start_paused
        tokio::time::advance(Duration::from_nanos(1)).await;
        (fresh, seen.moved(&f.hub, NAME))
    })
    .await;
    assert!(fresh, "fresh one step under a second");
    assert!(stale, "stale at a second");
}
