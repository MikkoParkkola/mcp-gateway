// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An older client answers an agent's question through the input bridge, which
//! asks it in-band and retries the agent with its answer.

use serde_json::{Value, json};

use super::input_rounds::{asking_then, first_call, send};
use super::{backend, stub, texts};
use crate::gateway::input_bridge::{
    BackendInvoker, BridgeBounds, BridgeError, BridgeObserver, BridgeRecord, ClientChannel,
    DeliveryError, InputBridge, OpenChallengeGate,
};
use crate::protocol::{meta::Declared, mrtr::InputRequired};

/// A client that accepts the question with a city.
struct Accepts;

#[async_trait::async_trait]
impl ClientChannel for Accepts {
    async fn send_request(
        &self,
        _session_id: &str,
        _id: &str,
        _method: &str,
        _params: Option<Value>,
    ) -> Result<Value, DeliveryError> {
        let result = json!({"action": "accept", "content": {"reply": "Helsinki"}});
        Ok(json!({"jsonrpc": "2.0", "result": result}))
    }
}

/// The agent behind its transport: a retry is the first call plus the answers.
struct Agent<'a>(&'a crate::backend::Backend);

#[async_trait::async_trait]
impl BackendInvoker for Agent<'_> {
    async fn invoke(&self, retry_params: Value) -> Result<Value, BridgeError> {
        let mut params = first_call();
        for (name, value) in retry_params.as_object().expect("retry params") {
            params[name] = value.clone();
        }
        Ok(send(self.0, params, None).await.result.expect("a result"))
    }
}

struct Unwatched;

impl BridgeObserver for Unwatched {
    fn record(&self, _record: BridgeRecord) {}
}

/// The accepted answer continues the agent's task and the task completes.
#[tokio::test]
async fn an_older_clients_accepted_answer_completes_the_agents_task() {
    let (base, log) = stub::serve(asking_then("sunny in Helsinki")).await;
    let backend = backend(&base, None, &[]);
    let asked = send(&backend, first_call(), None).await;
    let asked = asked.result.expect("an interim result, not an error");
    let question = InputRequired::from_result(&asked).expect("the agent asks");

    let answer = InputBridge {
        channel: &Accepts,
        gate: &OpenChallengeGate,
        backend: &Agent(&backend),
        observer: &Unwatched,
        bounds: BridgeBounds::DEFAULT,
    }
    .run(
        "older-session",
        Declared::from_handshake(Some(&json!({"elicitation": {}}))),
        None,
        &question,
    )
    .await
    .expect("the bridged call completes");

    assert_eq!(
        stub::calls(&log, "CancelTask").len(),
        0,
        "an accepted answer must not cancel the task: {answer}"
    );
    assert_eq!(texts(&answer), ["sunny in Helsinki"], "{answer}");
    assert_eq!(stub::sends(&log).len(), 2, "the answer reached the agent");
}
