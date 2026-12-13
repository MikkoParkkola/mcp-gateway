// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Opens and deletes relative to a held directory handle, for stores that
//! must never resolve an entry's path again (ADR-016: part of `win_acl`, so
//! its `unsafe` stays behind safe functions here).

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FULL_DIR_INFO, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileDispositionInfo, FileDispositionInfoEx, FileFullDirectoryInfo,
    FileFullDirectoryRestartInfo, GetFileInformationByHandleEx, READ_CONTROL, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::{ObjectKind, Sid, last, private_descriptor};

// Test seam: makes `delete_now` take the classic disposition, as a volume
// refusing POSIX semantics would, on this thread only.
#[cfg(test)]
thread_local! {
    static CLASSIC_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam: `delete_now` on this thread skips POSIX semantics while `on`.
#[cfg(test)]
pub(crate) fn classic_delete_only(on: bool) {
    CLASSIC_ONLY.with(|c| c.set(on));
}

/// What [`Relative::ListDir`] asks for: list the entries, read attributes.
const LIST_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;

/// What [`open_in`] opens a name in a held directory for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Relative<'a> {
    /// Attributes only: is the name there. A link is opened, never followed.
    Inspect,
    /// A new file under that name, owner-only (`user`) from its first instant,
    /// unshared, readable and writable, and deletable through the handle. A
    /// name already in use, link included, is `AlreadyExists`.
    CreatePrivate(&'a Sid),
    /// An existing file (never a directory, never through a link), for
    /// [`delete_now`].
    Delete,
    /// The held directory itself (the name must be empty), with the write
    /// access a directory flush needs.
    Flush,
    /// The held directory itself (the name must be empty), attributes only
    /// and sharing everything: it keeps the directory's file id from reuse
    /// without stopping anyone renaming or removing it.
    HoldSelf,
    /// An existing file for reading (never a directory). A reparse point is
    /// opened as itself, never followed: the caller refuses it by attributes.
    ReadFile,
    /// An existing subdirectory for listing (never a file). A reparse point
    /// is opened as itself, never followed: the caller refuses it.
    ListDir,
}

/// Open `name` relative to the held directory `dir` (`NtCreateFile` with
/// `RootDirectory`): the name is looked up in that directory object, so no
/// path is resolved again and a junction swapped in at the directory's path
/// is never crossed. `name` is one component; the caller has refused
/// separators, `:` and NUL. Case-insensitive, as Win32 path opens are, so the
/// entry and its `file:` reference name the same file. The handle is
/// synchronous, so `File` reads, writes and flushes work as on any `File`.
pub(crate) fn open_in(dir: &File, name: &str, how: Relative<'_>) -> io::Result<File> {
    let all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let (access, share, disposition, options, mut sd) = match how {
        Relative::Inspect | Relative::HoldSelf => (
            FILE_READ_ATTRIBUTES,
            all,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT,
            None,
        ),
        Relative::CreatePrivate(user) => (
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            Some(private_descriptor(ObjectKind::File, user)?),
        ),
        Relative::Delete => (
            DELETE | FILE_READ_ATTRIBUTES,
            all,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        ),
        Relative::Flush => (
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            None,
        ),
        Relative::ReadFile | Relative::ListDir => {
            let (access, kind) = if matches!(how, Relative::ReadFile) {
                (GENERIC_READ, FILE_NON_DIRECTORY_FILE)
            } else {
                (LIST_ACCESS, FILE_DIRECTORY_FILE)
            };
            (access, all, FILE_OPEN, kind | FILE_OPEN_REPARSE_POINT, None)
        }
    };
    if name.is_empty() != matches!(how, Relative::Flush | Relative::HoldSelf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only the held directory itself is opened by the empty name",
        ));
    }
    let mut units: Vec<u16> = name.encode_utf16().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name contains NUL",
        ));
    }
    // UNICODE_STRING counts BYTES, not UTF-16 units, and holds at most u16.
    let bytes = units
        .len()
        .checked_mul(2)
        .and_then(|b| u16::try_from(b).ok())
        .filter(|b| *b <= u16::MAX - 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "name too long"))?;
    // NT needs no terminator, but user-mode hooks (antivirus, EDR) that scan
    // for one are real: the buffer always ends in a NUL past `Length`, and
    // an empty name points at that one NUL rather than at no buffer.
    units.push(0);
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes + 2,
        Buffer: units.as_ptr().cast_mut(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: dir.as_raw_handle(),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: sd
            .as_mut()
            .map_or(std::ptr::null(), |sd| sd.as_ptr().cast_const().cast()),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut raw: HANDLE = std::ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: contract 1/5/6.
    // - Handle validity: `dir` is a live directory handle borrowed for the
    //   call, so `RootDirectory` cannot be closed or reused underneath it.
    // - Name buffer lifetime: `units` (the name plus one NUL past `Length`)
    //   and `object` pointing at it live on this frame until the call
    //   returns, and NT reads exactly `Length` bytes from `Buffer`.
    // - `Length` is the name's size in BYTES (units * 2) and `MaximumLength`
    //   two more for the NUL, checked to fit u16 above; an empty name has
    //   length 0 over a one-NUL buffer (the directory itself).
    // - `attrs`, `sd` (when present) and the out-pointers live on this frame;
    //   the NTSTATUS is checked before `raw` is used.
    let status = unsafe {
        NtCreateFile(
            &raw mut raw,
            access | SYNCHRONIZE,
            &raw const attrs,
            &raw mut status_block,
            std::ptr::null(),
            0,
            share,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: a pure status-code translation; no pointers.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(
            i32::try_from(code).unwrap_or(i32::MAX),
        ));
    }
    // SAFETY: contract 1 — NT_SUCCESS gave a valid handle, owned exactly once.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(raw) }))
}

/// One entry of a directory listed through its handle: the name, exactly as
/// stored (unpaired UTF-16 kept), and the `FILE_ATTRIBUTE_*` bits the listing
/// reported.
pub(crate) struct Listed {
    pub(crate) name: std::ffi::OsString,
    pub(crate) attributes: u32,
}

/// List at most `max` entries of the directory `dir` (opened with
/// [`Relative::ListDir`]) through its handle (`GetFileInformationByHandleEx`,
/// `FileFullDirectoryInfo`): no path is resolved, so a junction swapped in at
/// the directory's path is never crossed. `.` and `..` are left out. The flag
/// is true when the directory held more than `max`: nothing past `max` is kept,
/// so a wide directory never buffers past the caller's budget. A record that
/// does not fit the buffer is an error, never a silent end of the listing.
pub(crate) fn list_dir(dir: &File, max: usize) -> io::Result<(Vec<Listed>, bool)> {
    use std::os::windows::ffi::OsStringExt as _;
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed directory record");
    // 64 KiB per call, aligned for FILE_FULL_DIR_INFO (u64 fields).
    let mut buffer = vec![0u64; 8 * 1024];
    let bytes = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
    let mut listed = Vec::new();
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: contract 1/5.
        // - `dir` is a live directory handle borrowed for the call.
        // - `buffer` is `bytes` long, 8-aligned, and lives on this frame.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                bytes,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            // ERROR_NO_MORE_FILES (18): the listing is complete.
            if error.raw_os_error() == Some(18) {
                return Ok((listed, false));
            }
            return Err(error);
        }
        class = FileFullDirectoryInfo;
        let base: *const u8 = buffer.as_ptr().cast();
        let limit = buffer.len() * 8;
        let header = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
        let mut offset = 0usize;
        loop {
            if offset + header > limit {
                return Err(malformed());
            }
            // SAFETY: contract 5. `offset + header` is within `buffer`, checked
            // above; `read_unaligned` needs no alignment.
            let info: FILE_FULL_DIR_INFO =
                unsafe { std::ptr::read_unaligned(base.add(offset).cast()) };
            let name_bytes = info.FileNameLength as usize;
            if offset + header + name_bytes > limit {
                return Err(malformed());
            }
            let units: Vec<u16> = (0..name_bytes / 2)
                .map(|i| {
                    // SAFETY: contract 5. Each unit lies within the entry's
                    // name, checked in bounds above.
                    unsafe {
                        std::ptr::read_unaligned(base.add(offset + header + i * 2).cast::<u16>())
                    }
                })
                .collect();
            let dot = units == [u16::from(b'.')] || units == [u16::from(b'.'), u16::from(b'.')];
            if !dot {
                if listed.len() == max {
                    return Ok((listed, true));
                }
                listed.push(Listed {
                    name: std::ffi::OsString::from_wide(&units),
                    attributes: info.FileAttributes,
                });
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
}

/// Delete the file `file` names, through that handle (opened with `DELETE`):
/// nothing is looked up by name, so only this very file can go. With POSIX
/// semantics the name goes when this deleting handle closes, even if others
/// keep the file open; where the volume refuses them, the classic
/// disposition keeps the name, delete-pending, until the last handle closes.
pub(crate) fn delete_now(file: &File) -> io::Result<()> {
    #[cfg(test)]
    if CLASSIC_ONLY.with(std::cell::Cell::get) {
        return mark_deleted(file);
    }
    let mark = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO_EX>()).unwrap_or(u32::MAX);
    // SAFETY: contract 1/6 — a live handle; `mark` outlives the call and its
    // exact size is passed; BOOL checked.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const mark).cast(),
            size,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    mark_deleted(file)
}

/// Set the delete disposition on `file`, opened with `DELETE`.
pub(super) fn mark_deleted(file: &File) -> io::Result<()> {
    let mark = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(u32::MAX);
    // SAFETY: contract 1/6 — a live handle; `mark` outlives the call and its
    // exact size is passed; BOOL checked.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const mark).cast(),
            size,
        )
    };
    if ok == 0 { Err(last()) } else { Ok(()) }
}
