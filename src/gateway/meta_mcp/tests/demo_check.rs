// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A demo tool that changed after the start is refused before anything stored
//! is returned, alone and as a chain step.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::{MetaMcp, allow_all_ctx_named};
use crate::capability::maps_harness::{Reply, Stub};
use crate::demo::check::Stage;
use crate::demo::small_pack::{TOOL, manifest_of, parsed, running, tool};

/// How the tool is called.
#[derive(Clone, Copy)]
enum Way {
    Single,
    Chain,
}

/// Where the first answer is kept.
#[derive(Clone, Copy, PartialEq)]
enum Kept {
    Nowhere,
    /// The gateway's response cache. It serves no chain step, so only the
    /// single call is a case.
    Gateway,
    /// The capability executor's own cache. Replacing a tool strands its
    /// entries, so the changed tool's old answer cannot come back from here;
    /// the refusing stage is what tells the check from that.
    Executor,
}

const CASES: &[(&str, Way, Kept)] = &[
    ("single-none.demo.test", Way::Single, Kept::Nowhere),
    ("single-gateway.demo.test", Way::Single, Kept::Gateway),
    ("single-executor.demo.test", Way::Single, Kept::Executor),
    ("chain-none.demo.test", Way::Chain, Kept::Nowhere),
    ("chain-executor.demo.test", Way::Chain, Kept::Executor),
];

/// The call's answer or error, as text.
async fn ask(meta: &MetaMcp, way: Way) -> String {
    let step = json!({ "tool": format!("demo:{TOOL}"), "arguments": { "id": "a", "q": "x" } });
    let args = match way {
        Way::Single => step,
        Way::Chain => json!({ "chain": [step] }),
    };
    let caller = allow_all_ctx_named(Some("alice"), None);
    match meta
        .code_mode_execute(&args, Some("session-1"), &caller)
        .await
    {
        Ok(answer) => answer.to_string(),
        Err(error) => error.to_string(),
    }
}

#[tokio::test]
async fn a_changed_tool_is_refused_before_the_cache() {
    let mut wrong = Vec::new();
    for &(host, way, kept) in CASES {
        let (stub, ca) = Stub::start_tls(Reply::json(r#"{"word":"heron"}"#), &[host]).await;
        let good = match kept {
            Kept::Executor => tool(host).replacen(
                "metadata:",
                "cache:\n  strategy: exact\n  ttl: 600\nmetadata:",
                1,
            ),
            Kept::Nowhere | Kept::Gateway => tool(host),
        };
        let servers = [(host, stub.port)];
        let (backend, demo) = running(manifest_of(host, &good), &[&good], &servers, &ca);
        let backend = Arc::new(backend);
        let meta = MetaMcp::with_features(
            Arc::new(crate::backend::BackendRegistry::new()),
            (kept == Kept::Gateway).then(|| Arc::new(crate::cache::ResponseCache::new())),
            None,
            None,
            Duration::from_secs(300),
        );
        meta.set_capabilities(Arc::clone(&backend));

        // The unchanged tool gets its stored answer: the second call sends
        // nothing, and the one-a-minute limit would refuse it if it tried.
        let sent = usize::from(kept != Kept::Nowhere);
        for _ in 0..2 * sent {
            let answer = ask(&meta, way).await;
            assert!(answer.contains("heron"), "premise, {host}: {answer}");
        }
        assert_eq!(stub.count(), sent, "premise, {host}: one request");
        assert_eq!(*demo.refused.lock(), Vec::<Stage>::new(), "{host}");

        let changed = good.replacen("Reads one item", "Reads another item", 1);
        assert_ne!(changed, good);
        backend
            .register_capability(parsed(&changed))
            .expect("registered");
        let answer = ask(&meta, way).await;
        if *demo.refused.lock() != [Stage::BeforeCache] {
            wrong.push(format!("{host}: not refused by the check: {answer}"));
        }
        if answer.contains("heron") || stub.count() != sent {
            wrong.push(format!("{host}: answered, or sent"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}
