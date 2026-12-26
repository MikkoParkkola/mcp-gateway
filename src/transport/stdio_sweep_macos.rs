// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS [`ProcessTable`]: libproc for the tree, the start times and the
//! process state; signals by pid after an identity re-read. ADR-030 allows
//! `unsafe` here, for `proc_listallpids`, `proc_pidinfo` and, by its
//! amendments, `proc_pid_rusage` (the preview's memory watchdog), `sysctl`
//! and `dlsym` (the preview's escapee scan) only.
//!
//! macOS has no pidfd, so the sweep reaches every process by bare pid: it stops
//! the process first, re-reads its identity, and only then kills (the sweep's
//! order, pinned by its rows). The start time has microsecond resolution.
//! `pbi_comm` and `pbi_name` are never read: no command line leaves this file.
//!
//! The arithmetic that guards the buffers and the field decoding is plain
//! functions with no platform types, so its rows run on every host.
#![allow(unsafe_code)]

#[cfg(target_os = "macos")]
use super::{Handle, ProcessTable, Rescue, Sig, SignalError, by_pid_gate, is_stray_stop};
use super::{Identity, Listing, ProcState};

/// `p_stat` values from `<sys/proc.h>`.
const SSTOP: u32 = 4;
const SZOMB: u32 = 5;

/// The most pid slots one listing may use: far above any real process table, so
/// a lying size call cannot make the sweep allocate without bound.
const SLOT_CAP: usize = 1 << 20;
/// How often a listing that keeps outgrowing its buffer is retried.
#[cfg(target_os = "macos")]
const LIST_ATTEMPTS: u32 = 4;

/// What `pbi_status` says the process is doing.
fn status_of(status: u32) -> ProcState {
    match status {
        SSTOP => ProcState::Stopped,
        SZOMB => ProcState::Zombie,
        _ => ProcState::Running,
    }
}

/// The start time in microseconds; `None` when the microsecond part is not a
/// fraction of a second or the total does not fit.
fn start_micros(sec: u64, usec: u64) -> Option<u64> {
    if usec >= 1_000_000 {
        return None;
    }
    sec.checked_mul(1_000_000)?.checked_add(usec)
}

/// Pid slots for a fill and the byte length handed to the kernel for them, from
/// the pid count the size call reported: the count plus a quarter and a fixed
/// margin, since processes start between the calls. One source for both, so the
/// buffer and the length it is told can never disagree.
fn slots_for(estimate: i32) -> Option<(usize, i32)> {
    let estimate = usize::try_from(estimate).ok().filter(|count| *count > 0)?;
    let slots = estimate
        .checked_add(estimate / 4)?
        .checked_add(64)?
        .min(SLOT_CAP);
    let bytes = i32::try_from(slots.checked_mul(size_of::<i32>())?).ok()?;
    Some((slots, bytes))
}

/// How a fill ended.
#[derive(Debug, PartialEq, Eq)]
enum Fill {
    /// This many pids are valid.
    Complete(usize),
    /// The buffer was full: the table may have grown past it, list again.
    Again,
    Failed,
}

/// Judge a fill's return value against the buffer it was given. The kernel's
/// count is never trusted past the buffer: a count that reaches the slot count
/// is a full buffer, however large it claims to be.
fn judge_fill(returned: i32, slots: usize) -> Fill {
    let Ok(count) = usize::try_from(returned) else {
        return Fill::Failed;
    };
    if count == 0 {
        Fill::Failed
    } else if count >= slots {
        Fill::Again
    } else {
        Fill::Complete(count)
    }
}

/// The process record as the table reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Info {
    ppid: u32,
    start: u64,
    state: ProcState,
}

/// Why a record could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Miss {
    /// No such process: an exit, which the table may believe.
    Gone,
    /// Not ours to read (another user's process): it cannot be a descendant the
    /// gateway may signal, so it is left out rather than called a failure.
    Foreign,
    /// Any other failure: says nothing about whether the process exists.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Lookup {
    Found(Info),
    Missing(Miss),
}

/// `errno` values of `ESRCH` and `EPERM` (the same on macOS and Linux).
const ESRCH: i32 = 3;
const EPERM: i32 = 1;

fn miss_of(errno: Option<i32>) -> Miss {
    match errno {
        Some(ESRCH) => Miss::Gone,
        Some(EPERM) => Miss::Foreign,
        _ => Miss::Failed,
    }
}

/// Decode the fields of a `proc_bsdinfo` record the kernel returned for
/// `asked`. A record that names another pid, or whose start time does not fit,
/// is a failure, never a process.
fn decode(asked: u32, named: u32, parent: u32, status: u32, sec: u64, usec: u64) -> Lookup {
    if named != asked {
        return Lookup::Missing(Miss::Failed);
    }
    match start_micros(sec, usec) {
        Some(start) => Lookup::Found(Info {
            ppid: parent,
            start,
            state: status_of(status),
        }),
        None => Lookup::Missing(Miss::Failed),
    }
}

/// What the table needs from libproc: the real calls on macOS, a script in rows.
trait Probe {
    /// Every pid, or `None` when the listing failed.
    fn list(&mut self) -> Option<Vec<u32>>;
    fn info(&mut self, pid: u32) -> Lookup;
}

/// The whole table. A failed listing or a failed entry makes it incomplete: the
/// sweep must not read absence from it as an exit.
fn table_read(probe: &mut dyn Probe) -> Listing {
    let Some(pids) = probe.list() else {
        return Listing {
            rows: Vec::new(),
            complete: false,
            unreadable: Vec::new(),
            gone: Vec::new(),
            settled: true,
        };
    };
    let mut listing = Listing {
        rows: Vec::new(),
        complete: true,
        unreadable: Vec::new(),
        gone: Vec::new(),
        settled: true,
    };
    for pid in pids {
        match probe.info(pid) {
            Lookup::Found(info) => listing.rows.push((
                Identity {
                    pid,
                    start: info.start,
                },
                info.ppid,
            )),
            Lookup::Missing(Miss::Gone) => {}
            // Not ours to read: left out of the rows, but a member among them
            // is not pruned for being absent.
            Lookup::Missing(Miss::Foreign) => listing.unreadable.push(pid),
            Lookup::Missing(Miss::Failed) => {
                listing.complete = false;
                listing.unreadable.push(pid);
            }
        }
    }
    listing
}

/// A member's state. A read that failed, or that is not ours to make, is not an
/// exit: it is `Unknown`.
fn table_state(probe: &mut dyn Probe, id: Identity) -> ProcState {
    match probe.info(id.pid) {
        Lookup::Found(info) if info.start == id.start => info.state,
        Lookup::Found(_) | Lookup::Missing(Miss::Gone) => ProcState::Gone,
        Lookup::Missing(Miss::Foreign | Miss::Failed) => ProcState::Unknown,
    }
}

/// libproc itself.
#[cfg(target_os = "macos")]
struct Libproc;

#[cfg(target_os = "macos")]
impl Probe for Libproc {
    fn list(&mut self) -> Option<Vec<u32>> {
        for _ in 0..LIST_ATTEMPTS {
            // SAFETY: contract 1 and 6: a null buffer with a zero length is the
            // documented size query; it writes nothing and returns a count.
            let estimate = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
            let (slots, bytes) = slots_for(estimate)?;
            let mut pids = vec![0_i32; slots];
            // SAFETY: contract 1 and 2: `pids` is a live, writable buffer of
            // exactly `bytes` bytes, 4-byte aligned as an `i32` slice, and the
            // kernel writes at most `bytes` into it.
            let returned = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
            match judge_fill(returned, slots) {
                Fill::Complete(count) => {
                    return Some(
                        pids[..count]
                            .iter()
                            .filter_map(|pid| u32::try_from(*pid).ok().filter(|pid| *pid > 0))
                            .collect(),
                    );
                }
                Fill::Again => {}
                Fill::Failed => return None,
            }
        }
        None
    }

    fn info(&mut self, pid: u32) -> Lookup {
        let Some((asked, size)) = i32::try_from(pid)
            .ok()
            .zip(i32::try_from(size_of::<libc::proc_bsdinfo>()).ok())
        else {
            return Lookup::Missing(Miss::Failed);
        };
        let mut record = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        // SAFETY: contract 1 and 3: `record` is a live, writable, properly
        // aligned `proc_bsdinfo` of exactly `size` bytes, and the kernel writes
        // at most `size`.
        let returned = unsafe {
            libc::proc_pidinfo(
                asked,
                libc::PROC_PIDTBSDINFO,
                0,
                record.as_mut_ptr().cast(),
                size,
            )
        };
        if returned != size {
            return Lookup::Missing(miss_of(std::io::Error::last_os_error().raw_os_error()));
        }
        // SAFETY: contract 3: the call returned the full record size, so every
        // field was written; the type is plain integers and arrays, for which
        // the zeroed start state is valid in any case.
        let record = unsafe { record.assume_init() };
        decode(
            pid,
            record.pbi_pid,
            record.pbi_ppid,
            record.pbi_status,
            record.pbi_start_tvsec,
            record.pbi_start_tvusec,
        )
    }
}

/// One sweep's table.
#[cfg(target_os = "macos")]
pub(in crate::transport::stdio) struct MacTable {
    origin: std::time::Instant,
}

#[cfg(target_os = "macos")]
impl MacTable {
    pub(in crate::transport::stdio) fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }

    /// The pid with the start time that tells it from a later process.
    pub(in crate::transport::stdio) fn identity_of(pid: u32) -> Option<Identity> {
        match Libproc.info(pid) {
            Lookup::Found(info) => Some(Identity {
                pid,
                start: info.start,
            }),
            Lookup::Missing(_) => None,
        }
    }

    /// Whether process group `pgid` still holds a member that is not a zombie:
    /// read after a group kill answers EPERM, which macOS's killpg gives for a
    /// group of zombies, so the kill is told apart from one that failed.
    /// `None` when the pid listing fails.
    pub(in crate::transport::stdio) fn group_has_live_member(pgid: u32) -> Option<bool> {
        group_members(pgid).map(|members| !members.is_empty())
    }
}

/// When `pid` started, in microseconds; `None` when it cannot be read. The
/// preview's watchdog compares it pass by pass, so a group id whose leader's
/// pid was taken by a later process is never killed as the preview's.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(any(test, feature = "sandbox-fixtures")),
    expect(
        dead_code,
        reason = "the macOS preview's memory watchdog reads it once the preview is wired"
    )
)]
pub(crate) fn leader_start(pid: u32) -> Option<u64> {
    MacTable::identity_of(pid).map(|id| id.start)
}

/// The members of process group `pgid` that are not zombies, `None` when the
/// pid listing fails. A group lives in one session, so another session's
/// process (getpgid refused) is never a member; a member we may not read
/// (another user's) counts as live.
#[cfg(target_os = "macos")]
pub(crate) fn group_members(pgid: u32) -> Option<Vec<u32>> {
    let group = i32::try_from(pgid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)?;
    let mut members = Vec::new();
    for pid in Libproc.list()? {
        let Some(member) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        else {
            continue;
        };
        if rustix::process::getpgid(Some(member)) != Ok(group) {
            continue;
        }
        match Libproc.info(pid) {
            Lookup::Found(info) if matches!(info.state, ProcState::Zombie) => {}
            Lookup::Missing(Miss::Gone) => {}
            Lookup::Found(_) | Lookup::Missing(Miss::Foreign | Miss::Failed) => {
                members.push(pid);
            }
        }
    }
    Some(members)
}

/// A process's physical footprint in bytes (`ri_phys_footprint`: resident
/// plus compressed and swapped pages, so it cannot be held low by having
/// pages compressed); `None` when it cannot be read. ADR-030's amendment for
/// the preview's memory watchdog: the one libproc call added.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the macOS preview's memory watchdog reads it once the preview is wired"
    )
)]
pub(crate) fn footprint(pid: u32) -> Option<u64> {
    let pid = i32::try_from(pid).ok()?;
    let mut record = std::mem::MaybeUninit::<libc::rusage_info_v0>::zeroed();
    let buffer = record.as_mut_ptr().cast();
    // SAFETY: contract 1 and 8: `buffer` is `record`'s address, a live,
    // writable, properly aligned `rusage_info_v0`, the record flavor
    // `RUSAGE_INFO_V0` names, so the kernel writes at most its size; libc
    // types the buffer as a pointer to `rusage_info_t`, hence the cast.
    let returned = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V0, buffer) };
    if returned != 0 {
        return None;
    }
    // SAFETY: contract 8: the call returned 0, so the record was filled; it
    // is plain integers and a byte array, for which the zeroed start state is
    // valid in any case.
    let record = unsafe { record.assume_init() };
    Some(record.ri_phys_footprint)
}

/// The most bytes one argument record may hold: macOS's `ARG_MAX`.
#[cfg(target_os = "macos")]
const PROCARGS_CAP: usize = 1 << 20;

/// The slots the escapee scan's list leaves under the kernel's own cap.
#[cfg(target_os = "macos")]
const UNDER_CAP: usize = 10;

/// The pid list for the escapee scan, from one size query and one fill. The
/// size query answers the kernel's cap, `nprocs + 20`, and the fill applies
/// that cap again; the buffer is ten slots smaller, so it binds first and a
/// fill that uses every slot is `MaybeCut`. The kernel's cap can bite first
/// only if more than ten processes ended between the two calls and a burst
/// of starts followed (ADR-027's named limit). `None` when either fails.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the escapee scan lists through it once wired")
)]
pub(crate) fn listing() -> Option<crate::transport::procargs::Listed> {
    use crate::transport::procargs::Listed;
    // SAFETY: contract 1 and 6: a null buffer with a zero length is the
    // documented size query; it writes nothing and returns a count.
    let cap = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let slots = usize::try_from(cap)
        .ok()?
        .checked_sub(UNDER_CAP)
        .filter(|slots| *slots > 0)?
        .min(SLOT_CAP);
    let bytes = i32::try_from(slots.checked_mul(size_of::<i32>())?).ok()?;
    let mut pids = vec![0_i32; slots];
    // SAFETY: contract 1 and 2: `pids` is a live, writable buffer of
    // exactly `bytes` bytes, 4-byte aligned as an `i32` slice, and the
    // kernel writes at most `bytes` into it.
    let returned = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    let (count, whole) = match judge_fill(returned, slots) {
        Fill::Complete(count) => (count, true),
        Fill::Again => (slots, false),
        Fill::Failed => return None,
    };
    let listed = pids[..count]
        .iter()
        .filter_map(|pid| u32::try_from(*pid).ok().filter(|pid| *pid > 0))
        .collect();
    Some(if whole {
        Listed::Whole(listed)
    } else {
        Listed::MaybeCut(listed)
    })
}

/// `proc_pidinfo`'s flavour that returns `proc_bsdinfo` and the process's
/// unique identity together (`PROC_PIDT_BSDINFOWITHUNIQID`).
#[cfg(target_os = "macos")]
const BSDINFO_WITH_UNIQID: i32 = 18;

/// `struct proc_uniqidentifierinfo`, which libc does not define; the
/// kernel writes every field, the scan reads the two ids.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "an FFI record: the kernel fills fields the scan never reads"
)]
#[allow(
    clippy::struct_field_names,
    reason = "the kernel's own field names, kept for matching the header"
)]
struct UniqIdentifierInfo {
    p_uuid: [u8; 16],
    p_uniqueid: u64,
    p_puniqueid: u64,
    p_idversion: i32,
    p_orig_ppidversion: i32,
    p_reserve2: u64,
    p_reserve3: u64,
}
const _: () = assert!(size_of::<UniqIdentifierInfo>() == 56);
const _: () = assert!(std::mem::offset_of!(UniqIdentifierInfo, p_uniqueid) == 16);
const _: () = assert!(std::mem::offset_of!(UniqIdentifierInfo, p_idversion) == 32);

/// `struct proc_bsdinfowithuniqid`: the record flavour 18 writes.
#[cfg(target_os = "macos")]
#[repr(C)]
struct BsdInfoWithUniqId {
    pbsd: libc::proc_bsdinfo,
    p_uniqidentifier: UniqIdentifierInfo,
}

/// `pid`'s identity for the escapee scan: unique id, pid version, real and
/// effective user, and whether it is a zombie (zombies are asked for).
/// Read under contracts 1, 3 and 10.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(any(test, feature = "sandbox-fixtures")),
    expect(dead_code, reason = "the escapee scan reads identities once wired")
)]
pub(crate) fn identity(pid: u32) -> crate::transport::procargs::Ident {
    use crate::transport::procargs::Ident;
    let (Ok(asked), Ok(size)) = (
        i32::try_from(pid),
        i32::try_from(size_of::<BsdInfoWithUniqId>()),
    ) else {
        return Ident::Failed;
    };
    let mut record = std::mem::MaybeUninit::<BsdInfoWithUniqId>::zeroed();
    // SAFETY: contract 1, 3 and 10: `record` is a live, writable, properly
    // aligned `proc_bsdinfowithuniqid` of exactly `size` bytes, the record
    // flavour 18 names, and the kernel writes at most `size`; the nonzero
    // argument asks for zombies too.
    let returned = unsafe {
        libc::proc_pidinfo(
            asked,
            BSDINFO_WITH_UNIQID,
            1,
            record.as_mut_ptr().cast(),
            size,
        )
    };
    if returned <= 0 {
        return match miss_of(std::io::Error::last_os_error().raw_os_error()) {
            Miss::Gone => Ident::Gone,
            Miss::Foreign => Ident::Denied,
            Miss::Failed => Ident::Failed,
        };
    }
    if returned != size {
        return Ident::Failed;
    }
    // SAFETY: contract 3: the call returned the full record's size, so every
    // field was written; the record is plain integers and arrays, for which
    // the zeroed start state is valid in any case.
    let record = unsafe { record.assume_init() };
    if record.pbsd.pbi_pid != pid {
        return Ident::Failed;
    }
    Ident::Known {
        uniqueid: record.p_uniqidentifier.p_uniqueid,
        idversion: record.p_uniqidentifier.p_idversion.cast_unsigned(),
        ruid: record.pbsd.pbi_ruid,
        euid: record.pbsd.pbi_uid,
        zombie: record.pbsd.pbi_status == SZOMB,
    }
}

/// `audit_token_t`, eight 32-bit words. The kernel's lookup reads only
/// `val[5]` (the pid) and `val[7]` (the pid version).
#[repr(C)]
struct AuditToken {
    val: [u32; 8],
}
const _: () = assert!(size_of::<AuditToken>() == 32);

/// The token for one identity: pid and pid version, every other word zero.
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(dead_code, reason = "the escapee scan kills through it once wired")
)]
fn token(pid: u32, idversion: u32) -> AuditToken {
    let mut val = [0; 8];
    val[5] = pid;
    val[7] = idversion;
    AuditToken { val }
}

/// libproc.h: `int proc_signal_with_audittoken(audit_token_t *, int)`.
#[cfg(target_os = "macos")]
type SignalWithToken = unsafe extern "C" fn(*mut AuditToken, libc::c_int) -> libc::c_int;

/// The kill-by-identity call, looked up once at run time: it exists from
/// macOS 14.4 on, and a binary that linked it would not start on older ones.
#[cfg(target_os = "macos")]
fn signal_with_token() -> Option<SignalWithToken> {
    static FOUND: std::sync::OnceLock<Option<SignalWithToken>> = std::sync::OnceLock::new();
    *FOUND.get_or_init(|| {
        // `RTLD_DEFAULT` on Darwin is `(void *)-2`: search every loaded image.
        let every_image = std::ptr::without_provenance_mut::<libc::c_void>(usize::MAX - 1);
        // SAFETY: contract 10: `every_image` is Darwin's search-everything
        // handle and the name is a NUL-terminated literal; dlsym only reads
        // them and returns the symbol's address or null.
        let address = unsafe { libc::dlsym(every_image, c"proc_signal_with_audittoken".as_ptr()) };
        if address.is_null() {
            return None;
        }
        // SAFETY: contract 10: a non-null address dlsym returned for this
        // name is libproc's function of exactly the `SignalWithToken` type.
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, SignalWithToken>(address) })
    })
}

/// Whether this macOS has the kill by identity; without it macOS previews
/// are refused, never killed by pid.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(any(test, feature = "sandbox-fixtures")),
    expect(dead_code, reason = "the macOS launch path asks it once wired")
)]
pub(crate) fn kill_available() -> bool {
    signal_with_token().is_some()
}

/// SIGKILL to the process with this pid and pid version, or to nobody: the
/// kernel looks the identity up and answers ESRCH when no such one exists.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the escapee scan kills through it once wired")
)]
pub(crate) fn kill_identity(pid: u32, idversion: u32) -> crate::transport::procargs::Killed {
    use crate::transport::procargs::Killed;
    let Some(signal) = signal_with_token() else {
        return Killed::Failed;
    };
    let mut token = token(pid, idversion);
    // SAFETY: contract 10: `token` is a live `audit_token_t` the call only
    // reads; `signal` is the function `signal_with_token` found.
    let returned = unsafe { signal(&raw mut token, libc::SIGKILL) };
    if returned == 0 {
        return Killed::Sent;
    }
    // libproc answers -1 with errno set, or the errno itself.
    let errno = if returned == -1 {
        std::io::Error::last_os_error().raw_os_error()
    } else {
        Some(returned)
    };
    if errno == Some(ESRCH) {
        Killed::NoSuchIdentity
    } else {
        Killed::Failed
    }
}

/// Whether `pid`'s start-time environment holds `marker` as a whole entry.
/// ADR-030's amendment for the preview's escapee scan: the one `sysctl`
/// call added. The record holds the process's command line and
/// environment; neither leaves this function (contract 9). `record` is the
/// one buffer the caller keeps for a whole scan: it is sized here and wiped
/// again before this returns, so no read's bytes outlive it.
#[cfg(target_os = "macos")]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the macOS preview's escapee scan reads it once the preview is wired"
    )
)]
pub(crate) fn marked(
    pid: u32,
    marker: &[u8],
    record: &mut Vec<u8>,
) -> crate::transport::procargs::Mark {
    use crate::transport::procargs::{Mark, decode};
    let Ok(pid) = libc::c_int::try_from(pid) else {
        return Mark::Unreadable;
    };
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    record.clear();
    record.resize(PROCARGS_CAP, 0);
    let mut len: libc::size_t = record.len();
    // SAFETY: contract 1 and 9: `name` is a live array of the three ints
    // the call is told; `record` is a Rust-owned, initialised buffer of
    // exactly `len` bytes, so the kernel writes at most its length and
    // stores the bytes it wrote in `len`; no new value is set.
    let returned = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            3,
            record.as_mut_ptr().cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    let mark = match record.get(..len) {
        Some(bytes) if returned == 0 && !bytes.is_empty() && len < record.len() => {
            decode(bytes, marker)
        }
        _ => Mark::Unreadable,
    };
    // Wiped after every read, in a way the compiler keeps; the length and
    // capacity stay for the scan's next read.
    zeroize::Zeroize::zeroize(record.as_mut_slice());
    mark
}

/// One reading for the sweep: the whole table, with the seeds a complete scan
/// does not list named in `gone` (the full-scan tables' shared rule).
fn scan_for(probe: &mut dyn Probe, walk: &[Identity], stat_only: &[Identity]) -> Listing {
    let mut listing = table_read(probe);
    let seeds: Vec<Identity> = walk.iter().chain(stat_only).copied().collect();
    listing.gone = super::full_scan_gone(&seeds, &listing);
    listing
}

#[cfg(target_os = "macos")]
impl ProcessTable for MacTable {
    fn read(
        &mut self,
        walk: &[Identity],
        stat_only: &[Identity],
        _until: std::time::Duration,
    ) -> Listing {
        scan_for(&mut Libproc, walk, stat_only)
    }

    fn state(&mut self, id: Identity) -> ProcState {
        table_state(&mut Libproc, id)
    }

    /// By pid only: there is no handle to hold. The identity is re-read
    /// immediately before the signal; the sweep stops a process before it kills.
    fn signal(&mut self, id: Identity, sig: Sig, _held: bool) -> Result<Handle, SignalError> {
        use rustix::process::{Pid, Signal, kill_process};
        let pid = i32::try_from(id.pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(SignalError::Failed)?;
        let gate = match Libproc.info(id.pid) {
            Lookup::Found(info) if info.start == id.start => by_pid_gate(sig, info.state)?,
            Lookup::Found(_) | Lookup::Missing(Miss::Gone) => return Err(SignalError::Mismatch),
            Lookup::Missing(Miss::Foreign) => return Err(SignalError::Denied),
            Lookup::Missing(Miss::Failed) => return Err(SignalError::Failed),
        };
        // A zombie is sent nothing (`by_pid_gate`).
        if gate == super::Gate::Done {
            return Ok(Handle::ByPid);
        }
        let signal = match sig {
            Sig::Stop => Signal::STOP,
            Sig::Cont => Signal::CONT,
            Sig::Kill => Signal::KILL,
        };
        kill_process(pid, signal)
            .map(|()| Handle::ByPid)
            .map_err(|err| match err {
                rustix::io::Errno::SRCH => SignalError::Mismatch,
                rustix::io::Errno::PERM => SignalError::Denied,
                _ => SignalError::Failed,
            })
    }

    fn now(&mut self) -> std::time::Duration {
        self.origin.elapsed()
    }

    fn idle(&mut self, pause: std::time::Duration) {
        std::thread::sleep(pause);
    }

    fn rescue(&mut self, member: Identity) -> Rescue {
        use rustix::process::{Pid, Signal, kill_process};
        match Libproc.info(member.pid) {
            Lookup::Found(info)
                if is_stray_stop(
                    member,
                    Identity {
                        pid: member.pid,
                        start: info.start,
                    },
                    info.state,
                ) =>
            {
                match i32::try_from(member.pid)
                    .ok()
                    .and_then(Pid::from_raw)
                    .map(|pid| kill_process(pid, Signal::CONT))
                {
                    Some(Ok(())) => Rescue::Resumed,
                    _ => Rescue::Failed,
                }
            }
            Lookup::Missing(Miss::Failed | Miss::Foreign) => Rescue::Failed,
            Lookup::Found(_) | Lookup::Missing(Miss::Gone) => Rescue::NothingToDo,
        }
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_sweep_macos_tests.rs"]
mod tests;
