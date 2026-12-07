//! Global state and routing helpers for the namespace grate.
//!
//! This module contains:
//!   - The prefix condition
//!   - What the clamp keeps per cage of the program: its working directory and the
//!     mappings made through the clamped grates (the fd table is in fdtables)
//!   - Helpers for reading paths from cage memory and for forwarding calls
//!
//! Which cages belong to the program, and how a call reaches the clamped grates, is
//! `grate_rs::clamp`'s business.

use grate_rs::constants::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use grate_rs::{clamp, copy_data_between_cages, getcageid};

pub const SYS_LINKAT_NR: u64 = 265;

// These are all the calls that the fs-namespace grate cares about. All of the
// following calls from the program go through the grate, whether or not a
// clamped grate handles them.
pub const FS_CALLS: [u64; 60] = [
    SYS_OPEN,
    SYS_OPENAT,
    SYS_XSTAT,
    SYS_LSTAT,
    SYS_ACCESS,
    SYS_UNLINK,
    SYS_LINK,
    SYS_LINKAT_NR,
    SYS_MKDIR,
    SYS_MKDIRAT,
    SYS_RMDIR,
    SYS_RENAME,
    SYS_RENAMEAT,
    SYS_RENAMEAT2,
    SYS_TRUNCATE,
    SYS_CHMOD,
    SYS_CHOWN,
    SYS_LCHOWN,
    SYS_CHDIR,
    SYS_MKNOD,
    SYS_SYMLINK,
    SYS_SYMLINKAT,
    SYS_READLINK,
    SYS_UNLINKAT,
    SYS_READLINKAT,
    SYS_STATFS,
    SYS_GETDENTS,
    // FD-based
    SYS_READ,
    SYS_WRITE,
    SYS_CLOSE,
    SYS_READV,
    SYS_WRITEV,
    SYS_PREAD,
    SYS_PWRITE,
    SYS_PREADV,
    SYS_PWRITEV,
    SYS_LSEEK,
    SYS_FXSTAT,
    SYS_NEWFSTATAT,
    SYS_STATX,
    SYS_FACCESSAT,
    SYS_FCNTL,
    SYS_FTRUNCATE,
    SYS_FCHMOD,
    SYS_FCHMODAT,
    SYS_FCHOWNAT,
    SYS_FCHDIR,
    SYS_UTIMENSAT,
    SYS_READV,
    SYS_WRITEV,
    SYS_FSYNC,
    SYS_FDATASYNC,
    SYS_FSTATFS,
    SYS_SYNC_FILE_RANGE,
    SYS_MMAP,
    SYS_MUNMAP,
    // FD-based with fd-tracking side effects
    SYS_DUP,
    SYS_DUP2,
    SYS_DUP3,
    // Answered from the cwd the grate tracks
    SYS_GETCWD,
];

// =====================================================================
//  Global state
// =====================================================================

pub struct NSClampState {
    /// The path prefix condition for routing.
    routing_prefix: Option<String>,

    /// Best-effort lexical current working directory per cage.
    cwd_by_cage: Option<HashMap<u64, String>>,
}

impl NSClampState {
    pub fn new(prefix: String) -> Self {
        Self {
            routing_prefix: Some(prefix),
            cwd_by_cage: None,
        }
    }
}

pub static CLAMP_STATE: Mutex<Option<NSClampState>> = Mutex::new(None);
static LOGGING_ENABLED: AtomicBool = AtomicBool::new(false);

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        if $crate::helpers::logging_enabled() {
            println!("[ns-grate] {}", format_args!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        if $crate::helpers::logging_enabled() {
            eprintln!("[ns-grate] {}", format_args!($($arg)*));
        }
    };
}

/// Initialize all global state. Called once at startup.
pub fn init_globals(prefix: String, logging_enabled: bool) {
    *CLAMP_STATE.lock().unwrap() = Some(NSClampState::new(prefix));
    LOGGING_ENABLED.store(logging_enabled, Ordering::Relaxed);
}

// =====================================================================
//  Accessors
// =====================================================================

pub fn get_routing_prefix() -> String {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .routing_prefix
        .as_ref()
        .unwrap()
        .clone()
}

pub fn logging_enabled() -> bool {
    LOGGING_ENABLED.load(Ordering::Relaxed)
}

// =====================================================================
//  Per-cage state
// =====================================================================

pub fn get_cage_cwd(cage_id: u64) -> String {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|s| s.cwd_by_cage.as_ref())
        .and_then(|m| m.get(&cage_id))
        .cloned()
        .unwrap_or_else(|| "/".to_string())
}

pub fn set_cage_cwd(cage_id: u64, cwd: String) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    s.cwd_by_cage
        .get_or_insert_with(HashMap::new)
        .insert(cage_id, normalize_path(&cwd));
}

pub fn clone_cage_cwd(parent: u64, child: u64) {
    let cwd = get_cage_cwd(parent);
    set_cage_cwd(child, cwd);
}

pub fn remove_cage_state(cage_id: u64) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    if let Some(cwds) = s.cwd_by_cage.as_mut() {
        cwds.remove(&cage_id);
    }
}

// =====================================================================
//  Helpers for handlers
// =====================================================================

const MAX_PATH_LEN: usize = 4096;

/// Read a null-terminated path string from a cage's address space.
pub fn read_path_from_cage(path_ptr: u64, path_cage: u64) -> Option<String> {
    let ns_cage = getcageid();
    let mut buf = vec![0u8; MAX_PATH_LEN];

    match copy_data_between_cages(
        ns_cage,
        path_cage,
        path_ptr,
        path_cage,
        buf.as_mut_ptr() as u64,
        ns_cage,
        MAX_PATH_LEN as u64,
        1,
    ) {
        Ok(_) => {}
        Err(_) => return None,
    }

    let len = buf.iter().position(|&b| b == 0).unwrap_or(MAX_PATH_LEN);
    String::from_utf8(buf[..len].to_vec()).ok()
}

pub fn normalize_path(path: &str) -> String {
    let mut components: Vec<&str> = Vec::new();

    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            _ => components.push(component),
        }
    }

    if components.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", components.join("/"))
    }
}

pub fn resolve_path_for_cage(current_cage: u64, path: &str) -> String {
    if path.starts_with('/') {
        normalize_path(path)
    } else {
        let cwd = get_cage_cwd(current_cage);
        normalize_path(&format!("{}/{}", cwd.trim_end_matches('/'), path))
    }
}

pub fn resolve_path_from_cage(current_cage: u64, path_ptr: u64, path_cage: u64) -> Option<String> {
    read_path_from_cage(path_ptr, path_cage).map(|path| resolve_path_for_cage(current_cage, &path))
}

/// Check whether a path matches the routing prefix condition.
pub fn path_matches_prefix(path: &str) -> bool {
    path.starts_with(&get_routing_prefix())
}

/// Forward a call past the clamped grates, to whatever is outside the clamp.
pub fn do_syscall(callingcage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    clamp::to_outer(callingcage, nr, args, arg_cages)
}

/// Forward a call to the clamped grates.
///
/// It reaches them as a call of the program would without the clamp: the last grate of
/// the block first, and one that no grate of the block handles ends up outside the clamp.
pub fn to_stack(callingcage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    clamp::to_stack(callingcage, nr, args, arg_cages)
}

/// Forward a call to the clamped grates if `clamped`, past them otherwise.
pub fn route(
    clamped: bool,
    callingcage: u64,
    nr: u64,
    args: &[u64; 6],
    arg_cages: &[u64; 6],
) -> i64 {
    if clamped {
        to_stack(callingcage, nr, args, arg_cages)
    } else {
        do_syscall(callingcage, nr, args, arg_cages)
    }
}

#[derive(Clone, Copy, Debug)]
struct ClampedMmapRange {
    start: u64,
    end: u64,
}

static CLAMPED_MMAPS: OnceLock<Mutex<HashMap<u64, Vec<ClampedMmapRange>>>> = OnceLock::new();

fn clamped_mmaps() -> &'static Mutex<HashMap<u64, Vec<ClampedMmapRange>>> {
    CLAMPED_MMAPS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn record_clamped_mmap(cageid: u64, addr: u64, len: u64) {
    if len == 0 {
        return;
    }

    let Some(end) = addr.checked_add(len) else {
        return;
    };

    let mut maps = clamped_mmaps().lock().unwrap();
    maps.entry(cageid)
        .or_default()
        .push(ClampedMmapRange { start: addr, end });
}

pub fn is_clamped_mmap(cageid: u64, addr: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }

    let Some(end) = addr.checked_add(len) else {
        return false;
    };

    let maps = clamped_mmaps().lock().unwrap();

    maps.get(&cageid)
        .map(|ranges| ranges.iter().any(|r| addr < r.end && end > r.start))
        .unwrap_or(false)
}

pub fn remove_clamped_mmap(cageid: u64, addr: u64, len: u64) {
    if len == 0 {
        return;
    }

    let Some(end) = addr.checked_add(len) else {
        return;
    };

    let mut maps = clamped_mmaps().lock().unwrap();

    let Some(ranges) = maps.get_mut(&cageid) else {
        return;
    };

    let mut new_ranges = Vec::with_capacity(ranges.len());

    for r in ranges.drain(..) {
        // No overlap.
        if end <= r.start || addr >= r.end {
            new_ranges.push(r);
            continue;
        }

        // Left remainder.
        if addr > r.start {
            new_ranges.push(ClampedMmapRange {
                start: r.start,
                end: addr,
            });
        }

        // Right remainder.
        if end < r.end {
            new_ranges.push(ClampedMmapRange {
                start: end,
                end: r.end,
            });
        }
    }

    *ranges = new_ranges;

    if ranges.is_empty() {
        maps.remove(&cageid);
    }
}
