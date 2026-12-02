// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every config writer spells a backend's address `url`, in the same write:
//! a backend it adds, and one the file already spelled `url`. Other backends
//! keep the spelling the operator chose.

use crate::yaml::{Mapping, Value};

use crate::config::{Config, transport_key_for};

/// Move a serialised backend's `http_url` or `ws_url` to `url`, when its
/// value is an address of that key's scheme. Any other value keeps its
/// alias: as `url`, a ws address under `http_url` would switch transport,
/// and a value with no scheme would not load.
pub(super) fn spell_as_url(entry: &mut Mapping) {
    for alias in ["http_url", "ws_url"] {
        let literal = entry
            .get(alias)
            .and_then(Value::as_str)
            .is_some_and(|value| transport_key_for(value) == Some(alias));
        if let Some(value) = literal.then(|| entry.remove(alias)).flatten() {
            entry.insert(Value::from("url"), value);
            return;
        }
    }
}

/// Spell both sides of an edit to a backend the file spells `url` the same
/// way, so the edit lands on `url` and never adds `http_url` beside it.
pub(super) fn follow_file_spelling(file: &Mapping, old: &mut Mapping, new: &mut Mapping) {
    if file.contains_key("url") {
        spell_as_url(old);
        spell_as_url(new);
    }
}

/// `config` rendered in full, with `url` for each backend that `existing`
/// (the file's text, when there is one) does not have or spells `url`. The
/// serialiser's text is the whole new file: its buffer becomes an owner by move.
pub(super) fn render(
    config: &Config,
    existing: Option<&str>,
) -> Result<crate::wiped_bytes::WipedText, String> {
    let mut value =
        crate::yaml::to_value(config).map_err(|e| format!("Failed to serialize config: {e}"))?;
    let file: Option<Value> = existing.and_then(|text| crate::yaml::from_str(text).ok());
    let in_file = file
        .as_ref()
        .and_then(|f| f.get("backends"))
        .and_then(Value::as_mapping);
    if let Some(backends) = value.get_mut("backends").and_then(Value::as_mapping_mut) {
        for (name, entry) in backends.iter_mut() {
            let was = in_file.and_then(|b| b.get(name));
            if was.is_none_or(|w| w.get("url").is_some())
                && let Value::Mapping(entry) = entry
            {
                spell_as_url(entry);
            }
        }
    }
    leave_out_unheld_presence(&mut value, file.as_ref());
    crate::yaml::to_string(&value)
        .map(crate::wiped_bytes::WipedText::from)
        .map_err(|e| format!("Failed to serialize config: {e}"))
}

/// The env-latch rule: a rewrite never adds a presence key the file did not
/// have. A switch left unset (on only through the environment) is not written,
/// so a default presence key written beside it would keep the feature on from
/// the file once the variable goes. For each such switch, a presence key the
/// replaced text lacks whose value is still its default is left out. A key
/// the file holds, or one a write set to another value, is written.
fn leave_out_unheld_presence(value: &mut Value, file: Option<&Value>) {
    for switch in crate::config::presence::PRESENCE_SWITCHES {
        // An unset switch is the one not serialised (`skip_serializing_if = "Option::is_none"`).
        if at(value, switch.key).is_some() {
            continue;
        }
        let Some((section, _)) = switch.key.rsplit_once('.') else {
            continue;
        };
        let default = (switch.default)();
        for key in switch.presence {
            if file.and_then(|f| at(f, key)).is_some() {
                continue;
            }
            // A presence key that is the whole section is compared without its own switch.
            let field = switch
                .key
                .strip_prefix(key)
                .and_then(|r| r.strip_prefix('.'));
            let bare = |v: &Value| {
                let mut v = v.clone();
                if let (Some(field), Some(m)) = (field, v.as_mapping_mut()) {
                    m.remove(field);
                }
                v
            };
            // The key's path inside its section's default; empty when the key is the section.
            let inner = key.strip_prefix(section).map(|r| r.trim_start_matches('.'));
            let held = default.as_ref().zip(inner).and_then(|(d, inner)| {
                if inner.is_empty() {
                    Some(d)
                } else {
                    at(d, inner)
                }
            });
            if at(value, key).map(bare) == held.map(bare) {
                remove(value, key);
            }
        }
    }
}

/// The value at the dotted `key`.
fn at<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    key.split('.').try_fold(value, |node, part| node.get(part))
}

/// Removes the dotted `key` from its parent mapping.
fn remove(value: &mut Value, key: &str) {
    let (parent, last) = key
        .rsplit_once('.')
        .map_or((None, key), |(p, l)| (Some(p), l));
    let node = match parent {
        Some(parent) => parent
            .split('.')
            .try_fold(&mut *value, |node, part| node.get_mut(part)),
        None => Some(value),
    };
    if let Some(m) = node.and_then(Value::as_mapping_mut) {
        m.remove(last);
    }
}
