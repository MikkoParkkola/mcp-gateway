// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the load generator calls: a weighted mix of tool calls.
//!
//! A scenario file is `{"calls": [{"tool", "arguments", "weight"?, "repeat"?,
//! "expect_error"?, "pause_ms"?}]}`. In `arguments`, the text `$unique` stands for a value no
//! other call of the run carries; with `repeat: N` it cycles through N values
//! instead, so a share of the calls repeats.

use serde_json::{Value, json};

const MARK: &str = "$unique";

/// One kind of call, already cut around its unique value.
#[derive(Clone)]
struct Kind {
    /// JSON-RPC params text, split where the unique value goes.
    pieces: Vec<String>,
    weight: u64,
    repeat: u64,
    expect_error: bool,
    pause_ms: u64,
}

/// A mix of calls, ready to be written out.
#[derive(Clone)]
pub struct Scenario {
    kinds: Vec<Kind>,
    weights: u64,
}

/// What an answer must show to count.
pub struct Expected {
    /// The unique value the answer must carry back, when the call had one.
    pub token: Option<String>,
    /// Whether the tool is meant to fail.
    pub error: bool,
    /// Think time before the call is sent.
    pub pause_ms: u64,
}

/// How a tool's name reaches the gateway under test.
pub struct Naming<'a> {
    /// `{}` is the tool's own name; gateways add their own prefix.
    pub format: &'a str,
    /// Call through mcp-gateway's `gateway_invoke` for this backend instead.
    pub via_invoke: Option<&'a str>,
}

impl Scenario {
    /// Reads a scenario file's text.
    pub fn parse(text: &str, naming: &Naming<'_>) -> Result<Self, String> {
        let file: Value = serde_json::from_str(text).map_err(|e| format!("scenario: {e}"))?;
        let calls = file["calls"].as_array().ok_or("scenario: no `calls`")?;
        let kinds: Vec<Kind> = calls
            .iter()
            .map(|call| kind(call, naming))
            .collect::<Result<_, _>>()?;
        let weights = kinds.iter().map(|kind| kind.weight).sum();
        if weights == 0 {
            return Err("scenario: every weight is zero".to_owned());
        }
        Ok(Self { kinds, weights })
    }

    /// One tool, every call different.
    pub fn single(tool: &str, naming: &Naming<'_>) -> Result<Self, String> {
        let file = json!({"calls": [{"tool": tool, "arguments": {"text": MARK}}]});
        Self::parse(&file.to_string(), naming)
    }

    /// Writes the body of call `serial` into `body` and says what to expect.
    pub fn write_call(&self, serial: u64, body: &mut String) -> Expected {
        use std::fmt::Write as _;
        // A multiplicative step spreads the mix without a random generator, so
        // two runs of one scenario send the same calls in the same order.
        let mut at = serial.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        at %= self.weights;
        let mut chosen = &self.kinds[0];
        for kind in &self.kinds {
            chosen = kind;
            if at < kind.weight {
                break;
            }
            at -= kind.weight;
        }
        let value = if chosen.repeat > 0 {
            serial % chosen.repeat
        } else {
            serial
        };
        let token = format!("race-{value:012}");
        body.clear();
        let _ = write!(
            body,
            r#"{{"jsonrpc":"2.0","id":{serial},"method":"tools/call","params":"#
        );
        for (index, piece) in chosen.pieces.iter().enumerate() {
            if index > 0 {
                body.push_str(&token);
            }
            body.push_str(piece);
        }
        body.push('}');
        Expected {
            token: (chosen.pieces.len() > 1).then_some(token),
            error: chosen.expect_error,
            pause_ms: chosen.pause_ms,
        }
    }
}

fn kind(call: &Value, naming: &Naming<'_>) -> Result<Kind, String> {
    let tool = call["tool"]
        .as_str()
        .ok_or("scenario: a call names no tool")?;
    let arguments = &call["arguments"];
    let params = match naming.via_invoke {
        Some(server) => json!({
            "name": "gateway_invoke",
            "arguments": {"server": server, "tool": tool, "arguments": arguments},
        }),
        None => json!({"name": naming.format.replace("{}", tool), "arguments": arguments}),
    };
    let text = params.to_string();
    Ok(Kind {
        pieces: text.split(MARK).map(ToOwned::to_owned).collect(),
        weight: call["weight"].as_u64().unwrap_or(1),
        repeat: call["repeat"].as_u64().unwrap_or(0),
        expect_error: call["expect_error"].as_bool().unwrap_or(false),
        pause_ms: call["pause_ms"].as_u64().unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Naming<'static> = Naming {
        format: "{}",
        via_invoke: None,
    };

    #[test]
    fn every_call_of_a_single_tool_run_carries_its_own_value() {
        let scenario = Scenario::single("echo", &PLAIN).unwrap();
        let (mut first, mut second) = (String::new(), String::new());
        let expected = scenario.write_call(7, &mut first);
        scenario.write_call(8, &mut second);
        assert!(first.contains(&expected.token.unwrap()));
        assert_ne!(first, second);
        let parsed: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(parsed["params"]["name"], "echo");
        assert_eq!(parsed["id"], 7);
    }

    #[test]
    fn repeat_cycles_through_that_many_values() {
        let text = r#"{"calls":[{"tool":"lookup","arguments":{"text":"$unique"},"repeat":3}]}"#;
        let scenario = Scenario::parse(text, &PLAIN).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for serial in 0..30 {
            seen.insert(scenario.write_call(serial, &mut String::new()).token);
        }
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn weights_decide_the_share_of_each_tool() {
        let text =
            r#"{"calls":[{"tool":"a","arguments":{},"weight":3},{"tool":"b","arguments":{}}]}"#;
        let scenario = Scenario::parse(text, &PLAIN).unwrap();
        let mut body = String::new();
        let share = (0..4000)
            .filter(|serial| {
                scenario.write_call(*serial, &mut body);
                body.contains(r#""name":"a""#)
            })
            .count();
        assert!((2900..=3100).contains(&share), "{share}");
    }

    #[test]
    fn the_invoke_route_wraps_the_same_call() {
        let naming = Naming {
            format: "{}",
            via_invoke: Some("tools"),
        };
        let mut body = String::new();
        Scenario::single("echo", &naming)
            .unwrap()
            .write_call(1, &mut body);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["params"]["name"], "gateway_invoke");
        assert_eq!(parsed["params"]["arguments"]["server"], "tools");
        assert_eq!(parsed["params"]["arguments"]["tool"], "echo");
    }
}
