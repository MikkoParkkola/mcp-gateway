// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Throwaway probe, never merged: what one 1 MiB answer costs its receipt.
//! One line per repeat: shape, action, repeat, microseconds until the answer
//! is finished, microseconds of the delivery's record, bytes held between the
//! two, and the peak above the start. Production sampling, not every k-gram.

use std::fmt::Write as _;
use std::time::Instant;

use super::*;
use crate::gateway::alloc_meter::{live_bytes, peak_bytes, restart_peak};

const SIZE: usize = 1 << 20;

fn sentence(n: usize) -> String {
    format!("Shelf {n} keeps jar {} of plum jam from the {n}th batch. ", n * 13 + 5)
}

fn one_text() -> Value {
    let (mut text, mut n) = (String::new(), 0);
    while text.len() < SIZE {
        let _ = write!(text, "{}", sentence(n));
        n += 1;
    }
    json!({ "text": text })
}

fn many_rows() -> Value {
    let (mut rows, mut size, mut n) = (Vec::new(), 0, 0);
    while size < SIZE {
        let note = sentence(n);
        size += note.len();
        rows.push(json!({ "id": n, "note": note }));
        n += 1;
    }
    json!({ "rows": rows })
}

#[tokio::test(flavor = "current_thread")]
async fn what_one_large_answer_costs_its_receipt() {
    // The default config leaves relay detection off.
    let off = crate::config_reload::LiveConfig::new(crate::config::Config::default());
    for (shape, backend) in [("one-text", one_text()), ("many-rows", many_rows())] {
        let id = RequestId::Number(1);
        let answer = crate::gateway::meta_mcp_helpers::wrap_tool_success(id, &backend, false);
        let answer = answer.result.expect("a wrapped result");
        for action in ["off", "block"] {
            for repeat in 0..15 {
                let (meta, firewall) = relay_meta();
                let in_force = match action {
                    "off" => off.generation(),
                    _ => firewall.paired_generation_for_test(),
                };
                let start = live_bytes();
                restart_peak();
                let clock = Instant::now();
                let call = async {
                    let alice = RelayKey::new("alice", true);
                    meta.stage_relay_receipt(alice, ("alpha", "read"), &backend);
                    let (stamps, wrapped) = (GatewayStamps::Legacy, AnswerShape::InvokeWrapped);
                    meta.rebuild_receipt_from_final(Some(&answer), stamps, wrapped);
                };
                let ((), staged) = meta.collecting_staged(holding(call)).await;
                let finished = clock.elapsed().as_micros();
                let held = live_bytes() - start;
                let clock = Instant::now();
                staged.commit(true, &in_force);
                let recorded = clock.elapsed().as_micros();
                let peak = peak_bytes() - start;
                println!("held-probe {shape} {action} {repeat} {finished} {recorded} {held} {peak}");
            }
        }
    }
}
