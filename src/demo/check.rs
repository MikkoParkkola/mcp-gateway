// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The demo's one check, asked at four points of a tool's life.

use super::manifest::Manifest;
use crate::capability::CapabilityDefinition;
use crate::{Error, Result};

/// The most a service may answer, in bytes after unpacking.
pub(crate) const MAX_ANSWER_BYTES: usize = crate::transport::DEFAULT_MAX_FRAME_BYTES;

/// When the check is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The pack is being made.
    Build,
    /// The demo is starting.
    Load,
    /// A call arrived; nothing stored was looked at yet.
    BeforeCache,
    /// The request is finished and not yet sent.
    BeforeSend,
}

/// What the check looks at.
pub(crate) enum Subject<'a> {
    /// A tool's file, as written.
    File(&'a str),
    /// A loaded tool.
    Definition(&'a CapabilityDefinition),
    /// The request as it will leave.
    Request(&'a reqwest::Request),
    /// Whether a rate limit admitted the request.
    Paced(bool),
}

/// Why a tool or a call was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) stage: Stage,
    pub(crate) tool: String,
    pub(crate) why: String,
}

/// Whether `tool` may go on at `stage`.
pub(crate) fn check(
    _manifest: &Manifest,
    _stage: Stage,
    _tool: &str,
    _subject: &Subject<'_>,
) -> std::result::Result<(), Refusal> {
    Ok(())
}

/// A request as it was handed to the HTTP client.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct Handed {
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) headers: reqwest::header::HeaderMap,
}

/// The running demo's reviewed list.
#[derive(Debug, Default)]
pub(crate) struct Demo {
    manifest: Manifest,
    /// Each refusal's stage, for the rows.
    #[cfg(test)]
    pub(crate) refused: parking_lot::Mutex<Vec<Stage>>,
    /// Each request the client got, noted above any test address map.
    #[cfg(test)]
    pub(crate) handed: parking_lot::Mutex<Vec<Handed>>,
}

impl Demo {
    /// Load `files` (tool name and text) under `manifest`. One bad tool stops
    /// the start and is named; nothing is returned to install then.
    pub(crate) fn open(
        manifest: Manifest,
        files: &[(String, String)],
    ) -> std::result::Result<(Self, Vec<CapabilityDefinition>), Refusal> {
        let mut tools = Vec::with_capacity(files.len());
        for (name, text) in files {
            check(&manifest, Stage::Load, name, &Subject::File(text))?;
            tools.push(
                crate::capability::parse_capability(text).map_err(|e| Refusal {
                    stage: Stage::Load,
                    tool: name.clone(),
                    why: e.to_string(),
                })?,
            );
        }
        let demo = Self {
            manifest,
            #[cfg(test)]
            refused: parking_lot::Mutex::default(),
            #[cfg(test)]
            handed: parking_lot::Mutex::default(),
        };
        Ok((demo, tools))
    }

    /// [`check`] for a call, as the call's error.
    pub(crate) fn admits(&self, stage: Stage, tool: &str, subject: &Subject<'_>) -> Result<()> {
        check(&self.manifest, stage, tool, subject).map_err(|refusal| {
            #[cfg(test)]
            self.refused.lock().push(refusal.stage);
            Error::Config(format!("{}: {}", refusal.tool, refusal.why))
        })
    }

    /// Note a request the HTTP client is about to get.
    #[cfg(test)]
    pub(crate) fn note_handed(&self, request: &reqwest::Request) {
        self.handed.lock().push(Handed {
            method: request.method().to_string(),
            url: request.url().to_string(),
            headers: request.headers().clone(),
        });
    }
}
