// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

type Answer = dyn Fn(&Value) -> Value + Send + Sync;

/// A front door that answers from a function and keeps what it was sent.
struct Door {
    answer: Arc<Answer>,
    sent: Mutex<Vec<Value>>,
    most_at_once: AtomicUsize,
    now: Arc<AtomicUsize>,
}

impl Door {
    fn new(answer: impl Fn(&Value) -> Value + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            answer: Arc::new(answer),
            sent: Mutex::default(),
            most_at_once: AtomicUsize::new(0),
            now: Arc::default(),
        })
    }

    fn tools(&self) -> Vec<String> {
        let sent = self.sent.lock();
        sent.iter()
            .map(|p| p["arguments"]["tool"].as_str().unwrap().to_owned())
            .collect()
    }
}

impl Reenter for Door {
    fn call(&self, call: InnerCall) -> BoxFuture<'static, Value> {
        self.sent.lock().push(call.params.clone());
        let answer = Arc::clone(&self.answer);
        let now = Arc::clone(&self.now);
        let at_once = now.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_at_once.fetch_max(at_once, Ordering::SeqCst);
        Box::pin(async move {
            tokio::task::yield_now().await;
            now.fetch_sub(1, Ordering::SeqCst);
            answer(&call.params)
        })
    }
}

fn text(value: &Value) -> Value {
    json!({ "result": { "content": [{ "type": "text", "text": value.to_string() }] } })
}

fn engine() -> Programs {
    Programs::new(20, Duration::from_secs(5), Kits::default())
}

fn ask(program: &str) -> Ask<'_> {
    Ask {
        program,
        arguments: json!({}),
        meta: None,
        caller: "ann",
        idempotency_key: None,
        input_responses: None,
        request_state: None,
        kit: None,
    }
}

async fn run(engine: &Programs, door: &Arc<Door>, ask: Ask<'_>) -> Result<Value> {
    let door: Arc<dyn Reenter> = Arc::clone(door) as Arc<dyn Reenter>;
    reentrant(Some(door), engine.run(ask)).await
}

#[tokio::test]
async fn a_program_sends_each_call_through_the_front_door() {
    let door = Door::new(|p| text(&json!({ "n": p["arguments"]["arguments"]["n"] })));
    let meta = json!({ "progressToken": 9, IDEMPOTENCY: "k", "traceparent": "00-x" });
    let program = "return sum(r['n'] for r in call_all([('a:b', {'n': n}) for n in range(4)]))";
    let ask = Ask {
        meta: Some(&meta),
        idempotency_key: Some("k"),
        ..ask(program)
    };
    let out = run(&engine(), &door, ask).await.unwrap();
    assert_eq!(out, json!({ "result": 6, "calls": 4 }));
    let sent = door.sent.lock();
    assert_eq!(
        sent[2],
        json!({
            "name": "gateway_execute",
            "arguments": { "tool": "a:b", "arguments": { "n": 2 } },
            // The outer call's own token stays with it; the key is the call's.
            "_meta": { "traceparent": "00-x", IDEMPOTENCY: "k/2" },
        })
    );
}
const IDEMPOTENCY: &str = crate::protocol::mrtr::IDEMPOTENCY_KEY_META;

#[tokio::test]
async fn a_failure_names_the_calls_that_are_done() {
    let door = Door::new(|p| match p["arguments"]["tool"].as_str() {
        Some("a:write") => text(&json!("ok")),
        _ => json!({ "error": { "message": "tool 'a:read' is not allowed" } }),
    });
    let program = "print('hi')\ncall('a:write')\ncall('a:read')";
    let out = run(&engine(), &door, ask(program)).await.unwrap();
    assert_eq!(out["isError"], true);
    let said = out["content"][0]["text"].as_str().unwrap();
    for part in ["not allowed", "line 3", "hi", "not undone: a:write"] {
        assert!(said.contains(part), "{part} in {said}");
    }
}

/// The write before the question is sent once, and the answer goes to the
/// call that asked.
#[tokio::test]
async fn a_question_pauses_the_program_and_its_answer_resumes_it() {
    let door = Door::new(|p| match p["arguments"]["tool"].as_str() {
        Some("a:ask") if p.get("requestState").is_none() => json!({ "result": {
            "resultType": "input_required", "requestState": "s1",
            "inputRequests": { "q": { "method": "elicitation/create" } }
        }}),
        Some(tool) => text(&json!(tool)),
        None => unreachable!(),
    });
    let engine = engine();
    let program = "a = call('a:write')\nb = call('a:ask')\nreturn [a, b, call('a:last')]";
    let question = run(&engine, &door, ask(program)).await.unwrap();
    assert_eq!(question["requestState"], "s1");
    assert_eq!(door.tools(), ["a:write", "a:ask"]);

    let reply = |caller: &'static str, state: &'static str| Ask {
        caller,
        input_responses: Some(json!({ "q": "yes" })),
        request_state: Some(state),
        ..ask(program)
    };
    // Another caller's answer, or another question's, resumes nothing.
    assert!(run(&engine, &door, reply("bob", "s1")).await.is_err());
    assert!(run(&engine, &door, reply("ann", "s2")).await.is_err());
    assert_eq!(door.tools().len(), 2);

    let out = run(&engine, &door, reply("ann", "s1")).await.unwrap();
    assert_eq!(out["result"], json!(["a:write", "a:ask", "a:last"]));
    assert_eq!(door.tools(), ["a:write", "a:ask", "a:ask", "a:last"]);
    {
        let sent = door.sent.lock();
        assert_eq!(sent[2]["inputResponses"], json!({ "q": "yes" }));
        assert_eq!(sent[2]["requestState"], "s1");
        assert!(sent[3].get("requestState").is_none());
    }
    // Answered once: the same answer cannot run it again.
    assert!(run(&engine, &door, reply("ann", "s1")).await.is_err());
}

#[tokio::test]
async fn limits_hold_across_the_front_door() {
    let door = Door::new(|_| text(&json!(1)));
    let engine = engine();
    let program = "while True:\n    call('a:b')";
    let out = run(&engine, &door, ask(program)).await.unwrap();
    assert_eq!(out["isError"], true);
    assert_eq!(door.sent.lock().len(), 20);

    let door = Door::new(|_| text(&json!(1)));
    let program = "return len(call_all([('a:b', {'n': n}) for n in range(20)]))";
    let out = run(&engine, &door, ask(program)).await.unwrap();
    assert_eq!(out["result"], 20);
}

#[tokio::test]
async fn a_tool_that_never_answers_does_not_hold_the_program() {
    struct Silent;
    impl Reenter for Silent {
        fn call(&self, _: InnerCall) -> BoxFuture<'static, Value> {
            Box::pin(futures::future::pending())
        }
    }
    let engine = Programs::new(20, Duration::from_millis(200), Kits::default());
    let out = reentrant(Some(Arc::new(Silent)), engine.run(ask("call('a:b')"))).await;
    let out = out.unwrap();
    let said = out["content"][0]["text"].as_str().unwrap();
    assert!(said.contains("time limit"), "{said}");
    assert!(said.contains("a:b (no answer yet)"), "{said}");
}

#[tokio::test]
async fn one_caller_cannot_take_every_place() {
    let engine = engine();
    let held: Vec<_> = (0..MAX_RUNNING_PER_CALLER)
        .map(|_| engine.admit("ann").unwrap())
        .collect();
    assert!(engine.admit("ann").is_err());
    assert!(engine.admit("bob").is_ok());
    drop(held);
    assert!(engine.admit("ann").is_ok());
    assert!(engine.by_caller.lock().is_empty());
}

#[tokio::test]
async fn without_a_way_back_in_nothing_runs() {
    let out = reentrant(None, engine().run(ask("return 1"))).await;
    assert!(out.unwrap_err().to_string().contains("plain HTTP"));
}
