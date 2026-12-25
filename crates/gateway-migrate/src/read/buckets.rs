// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The token buckets of agentgateway (`localRateLimit`) as calls a minute.

use serde_json::Value;

use super::floor_u32;
use crate::model::{Fate, OldGateway};

/// Calls a minute out of the token buckets, at most what any of them gives.
pub fn limit(old: &mut OldGateway, limits: &[&Value], at: &str, share: u32) -> Option<u32> {
    let mut least: Option<f64> = None;
    for l in limits {
        if l.get("type").and_then(Value::as_str) == Some("tokens") {
            old.note(
                Fate::ByDesign,
                format!("a limit on model tokens ({at})"),
                "it counts model tokens",
                "keep it where the models are called",
            );
            continue;
        }
        let number = |k: &str| l.get(k).and_then(crate::obj::number).unwrap_or(0.0);
        let secs = l
            .get("fillInterval")
            .and_then(Value::as_str)
            .and_then(seconds)
            .unwrap_or(f64::INFINITY);
        let mut rate = (number("tokensPerFill") * 60.0 / secs)
            .min(number("maxTokens").max(number("tokensPerFill")));
        if l.get("key").is_none() {
            rate /= f64::from(share);
            if share > 1 {
                old.note(
                    Fate::Stricter,
                    format!("the shared limit of calls ({at})"),
                    format!("{share} callers shared it; here each gets an equal part"),
                    "raise rate_limit on the keys that need more",
                );
            }
        }
        least = Some(least.map_or(rate, |n| n.min(rate)));
    }
    least.map(floor_u32)
}

fn seconds(text: &str) -> Option<f64> {
    let split = text.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let n: f64 = text[..split].parse().ok()?;
    let unit = match &text[split..] {
        "ms" => 0.001,
        "s" => 1.0,
        "m" => 60.0,
        "h" => 3600.0,
        "d" => 86400.0,
        _ => return None,
    };
    (n > 0.0).then_some(n * unit)
}
