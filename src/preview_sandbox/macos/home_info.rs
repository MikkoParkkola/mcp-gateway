// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which disks the system binds to an image file, read from the plist that
//! `hdiutil info -plist` prints. This is the one source that ties a disk to
//! an image path. A read that cannot be trusted completely is `Unknown`,
//! which is never evidence and never permits a detach.

use std::path::{Path, PathBuf};

/// One attached instance of our image, as the system lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attached {
    /// The image's whole disk: the `dev-entry` of the entry's first system
    /// entity (the partition scheme, which `hdiutil` lists first), with
    /// any slice suffix dropped. A detach names it.
    pub(crate) disk: PathBuf,
    /// Every whole disk among the entry's entities, the first included.
    pub(crate) disks: Vec<PathBuf>,
    /// Every `mount-point` among the entry's entities.
    pub(crate) mounts: Vec<PathBuf>,
}

/// What the system lists for one image file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    /// The read was complete: each entry whose `image-path` is our image.
    /// Empty means the system lists our image nowhere.
    Entries(Vec<Attached>),
    /// The tool failed, ran out of time, printed too much, or printed
    /// something that does not parse or has an unexpected shape; or our
    /// own image path could not be resolved.
    Unknown,
}

impl Binding {
    /// The read was complete and binds `disk` to our image (rows only).
    #[cfg(test)]
    pub(crate) fn ties(&self, disk: &Path) -> bool {
        matches!(self, Self::Entries(entries) if entries.iter().any(|e| e.disks.iter().any(|d| d == disk)))
    }

    /// The read was complete and lists no entry for our image.
    pub(crate) fn none(&self) -> bool {
        matches!(self, Self::Entries(entries) if entries.is_empty())
    }

    /// The one entry of our image, when the read was complete and lists
    /// exactly one; None for zero entries or several.
    pub(crate) fn sole(&self) -> Option<&Attached> {
        match self {
            Self::Entries(entries) => match entries.as_slice() {
                [one] => Some(one),
                _ => None,
            },
            Self::Unknown => None,
        }
    }

    /// The one entry of our image, when the read was complete and lists
    /// exactly one, mounted at `mount` and nowhere else; None for zero
    /// entries, several, or an entry also or only mounted elsewhere.
    pub(crate) fn only_at(&self, mount: &Path) -> Option<&Attached> {
        self.sole()
            .filter(|one| matches!(one.mounts.as_slice(), [only] if only == mount))
    }

    /// [`Binding::only_at`], or our one entry attached with no mount at all
    /// (an attach cut short before it mounted): either is ours to detach.
    pub(crate) fn ours_here_or_unmounted(&self, mount: &Path) -> Option<&Attached> {
        self.only_at(mount)
            .or_else(|| self.sole().filter(|one| one.mounts.is_empty()))
    }
}

impl Attached {
    /// `disk` and, when given, the sampled `volume` disk are both among this
    /// entry's whole disks.
    pub(crate) fn holds(&self, disk: &Path, volume: Option<&Path>) -> bool {
        let has = |wanted: &Path| self.disks.iter().any(|d| d == wanted);
        has(disk) && volume.is_none_or(has)
    }
}

/// The binding of `image` in `printed`, a complete `hdiutil info -plist`
/// output. An entry is ours when its unescaped `image-path` equals `image`
/// after both are resolved (so `/tmp` and `/private/tmp` agree). An entry
/// whose path cannot be resolved is another image, unless it ends in our
/// preview folder's name and our file name: then the read is `Unknown`. Our
/// file can be gone while its disk stays attached (a failed create leaves
/// that); its resolved folder and its name then still say which path is ours.
/// Our own folder failing to resolve, an entry with no path or an empty one,
/// and anything unexpected in our own entry or in the plist's form give
/// `Unknown`; the disks of an entry that is clearly another image are not
/// read.
pub(crate) fn binding(printed: &[u8], image: &Path) -> Binding {
    let Some(image) = resolved(image) else {
        return Binding::Unknown;
    };
    let Some(Plist::Dict(top)) = parse(printed) else {
        return Binding::Unknown;
    };
    let Some(Plist::Array(images)) = lookup(&top, "images") else {
        return Binding::Unknown;
    };
    let mut ours = Vec::new();
    for entry in images {
        let Plist::Dict(entry) = entry else {
            return Binding::Unknown;
        };
        // Missing or empty, it does not say whose image this is.
        let Some(Plist::Str(path)) = lookup(entry, "image-path") else {
            return Binding::Unknown;
        };
        if path.is_empty() {
            return Binding::Unknown;
        }
        let same = Path::new(path) == image
            || match std::fs::canonicalize(path) {
                Ok(resolved) => resolved == image,
                // Unresolvable and named like ours (the same preview folder
                // name, which is random, and file name): it could be ours
                // under a path that no longer resolves, so the read is
                // untrusted. Any other name is another image.
                Err(_) if tail(Path::new(path)) == tail(&image) => return Binding::Unknown,
                Err(_) => false,
            };
        // Another image's disks are not looked at: while it is being attached
        // or detached they can be missing, which says nothing about ours.
        if !same {
            continue;
        }
        let Some(Plist::Array(entities)) = lookup(entry, "system-entities") else {
            return Binding::Unknown;
        };
        let Some(attached) = attached(entities) else {
            return Binding::Unknown;
        };
        ours.push(attached);
    }
    Binding::Entries(ours)
}

/// `image` resolved, or its resolved folder and its name when the file itself
/// does not resolve.
fn resolved(image: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(image).ok().or_else(|| {
        let folder = std::fs::canonicalize(image.parent()?).ok()?;
        Some(folder.join(image.file_name()?))
    })
}

/// A path's last two components: a preview folder's random name and the
/// image's file name.
fn tail(path: &Path) -> Vec<&std::ffi::OsStr> {
    let mut names: Vec<_> = path.iter().rev().take(2).collect();
    names.reverse();
    names
}

/// An entry's disks and mount points; None when an entity has no disk, a
/// disk name that is not one, or a mount point that is not a string.
fn attached(entities: &[Plist]) -> Option<Attached> {
    let mut disks: Vec<PathBuf> = Vec::new();
    let mut mounts = Vec::new();
    for entity in entities {
        let Plist::Dict(entity) = entity else {
            return None;
        };
        let Some(Plist::Str(dev)) = lookup(entity, "dev-entry") else {
            return None;
        };
        let whole = whole_disk(dev)?;
        if !disks.contains(&whole) {
            disks.push(whole);
        }
        match lookup(entity, "mount-point") {
            None => {}
            Some(Plist::Str(mount)) => mounts.push(PathBuf::from(mount)),
            Some(_) => return None,
        }
    }
    Some(Attached {
        disk: disks.first()?.clone(),
        disks,
        mounts,
    })
}

/// `/dev/diskN` for `/dev/diskN` or `/dev/diskNsM`; None otherwise. The one
/// disk-name reader: the listing's entries and a mounted volume's source
/// both go through it.
pub(crate) fn whole_disk(dev: &str) -> Option<PathBuf> {
    let rest = dev.strip_prefix("/dev/disk")?;
    let number = rest.split_once('s').map_or(rest, |(n, _)| n);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let slice_ok = rest.split_once('s').is_none_or(|(_, s)| digits(s));
    (digits(number) && slice_ok).then(|| PathBuf::from(format!("/dev/disk{number}")))
}

/// The plist values this reader needs; numbers, dates and booleans are
/// kept only as `Other`.
#[derive(Debug)]
enum Plist {
    Dict(Vec<(String, Plist)>),
    Array(Vec<Plist>),
    Str(String),
    Other,
}

/// The value under `key` in a dict's pairs.
fn lookup<'a>(pairs: &'a [(String, Plist)], key: &str) -> Option<&'a Plist> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// An element still open while parsing.
enum Open {
    Dict(Vec<(String, Plist)>, Option<String>),
    Array(Vec<Plist>),
    /// A `<key>`, a `<string>` or another scalar, with its text so far.
    Leaf(Leaf, String),
}

#[derive(Clone, Copy)]
enum Leaf {
    Key,
    Str,
    Other,
}

/// The one top-level value inside one complete `<plist>` envelope, or None
/// for anything this reader does not expect (a missing, repeated or
/// unclosed envelope, an element outside it, an entity other than the five
/// predefined ones, a key with no value or a key given twice in one dict,
/// text outside a scalar, a second top value).
fn parse(printed: &[u8]) -> Option<Plist> {
    use quick_xml::events::Event;
    let text = std::str::from_utf8(printed).ok()?;
    let mut reader = quick_xml::Reader::from_str(text);
    let mut open: Vec<Open> = Vec::new();
    let mut top = None;
    // Before the envelope, inside it, and after it closed.
    let mut envelope = 0u8;
    loop {
        match reader.read_event().ok()? {
            Event::Start(e) if e.name().as_ref() == "plist" => {
                if envelope != 0 {
                    return None;
                }
                envelope = 1;
            }
            Event::Start(_) | Event::Empty(_) if envelope != 1 => return None,
            Event::Start(e) => match e.name().as_ref() {
                "dict" => open.push(Open::Dict(Vec::new(), None)),
                "array" => open.push(Open::Array(Vec::new())),
                "key" => open.push(Open::Leaf(Leaf::Key, String::new())),
                "string" => open.push(Open::Leaf(Leaf::Str, String::new())),
                _ => open.push(Open::Leaf(Leaf::Other, String::new())),
            },
            Event::Empty(e) => {
                let value = match e.name().as_ref() {
                    "dict" => Plist::Dict(Vec::new()),
                    "array" => Plist::Array(Vec::new()),
                    "string" => Plist::Str(String::new()),
                    "key" | "plist" => return None,
                    _ => Plist::Other,
                };
                place(&mut open, &mut top, value)?;
            }
            Event::Text(t) => match open.last_mut() {
                Some(Open::Leaf(_, so_far)) => so_far.push_str(&t),
                _ if t.trim().is_empty() => {}
                _ => return None,
            },
            Event::GeneralRef(r) => {
                let Some(Open::Leaf(_, so_far)) = open.last_mut() else {
                    return None;
                };
                so_far.push(match &*r {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => return None,
                });
            }
            Event::End(e) => {
                if e.name().as_ref() == "plist" {
                    // The envelope closes only around one finished value.
                    if envelope != 1 || !open.is_empty() || top.is_none() {
                        return None;
                    }
                    envelope = 2;
                    continue;
                }
                let value = match open.pop()? {
                    Open::Dict(pairs, None) => Plist::Dict(pairs),
                    Open::Array(items) => Plist::Array(items),
                    Open::Leaf(Leaf::Key, key) => {
                        let Some(Open::Dict(_, pending @ None)) = open.last_mut() else {
                            return None;
                        };
                        *pending = Some(key);
                        continue;
                    }
                    Open::Leaf(Leaf::Str, text) => Plist::Str(text),
                    Open::Leaf(Leaf::Other, _) => Plist::Other,
                    Open::Dict(_, Some(_)) => return None,
                };
                place(&mut open, &mut top, value)?;
            }
            Event::Eof => break,
            Event::CData(_) => return None,
            // Declarations belong before the envelope only.
            Event::Decl(_) | Event::DocType(_) if envelope != 0 => return None,
            Event::Decl(_) | Event::DocType(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
    (envelope == 2).then_some(top).flatten()
}

/// Put a finished `value` into the innermost open container, or make it the
/// document's one top value.
fn place(open: &mut [Open], top: &mut Option<Plist>, value: Plist) -> Option<()> {
    match open.last_mut() {
        Some(Open::Dict(pairs, pending)) => {
            let key = pending.take()?;
            // A key given twice would let either value win.
            if pairs.iter().any(|(k, _)| *k == key) {
                return None;
            }
            pairs.push((key, value));
        }
        Some(Open::Array(items)) => items.push(value),
        None if top.is_none() => *top = Some(value),
        Some(Open::Leaf(..)) | None => return None,
    }
    Some(())
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "home_info_tests.rs"]
mod tests;
