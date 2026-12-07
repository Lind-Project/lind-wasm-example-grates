//! Global state and routing helpers for the namespace grate.
//!
//! This module contains:
//!   - Global routing table: (cage_id, syscall_nr) → alt syscall number
//!   - Clamp phase flag and prefix condition
//!   - Per-cage clamped status tracking
//!   - Helpers for reading paths from cage memory and making syscalls

use grate_rs::constants::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use grate_rs::{GrateError, copy_data_between_cages, make_threei_call};

pub const SYS_LINKAT_NR: u64 = 265;

/// clone3. Since lind-wasm #1434 fork arrives as this number instead of SYS_CLONE (56).
pub const SYS_CLONE3: u64 = 435;

// These are all the calls that the fs-namespace grate cares about. All of the
// following calls from the target must be routed through the grate regardless
// of whether the clamp interposed on them.
pub const FS_CALLS: [u64; 57] = [
    SYS_OPEN,
    SYS_OPENAT,
    SYS_XSTAT,
    SYS_LSTAT,
    SYS_ACCESS,
    SYS_UNLINK,
    SYS_LINK,
    SYS_LINKAT_NR,
    SYS_MKDIR,
    SYS_RMDIR,
    SYS_RENAME,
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
    // Lifecycle — interpose so we track child cages
    SYS_GETCWD,
];

// =====================================================================
//  Global state
// =====================================================================

pub struct NSClampState {
    /// Routing table: (cage_id, syscall_nr) → alt syscall number.
    /// When a clamped grate registers a handler, we store the alt number here.
    routes: Option<HashMap<(u64, u64), u64>>,

    /// The namespace grate's own cage ID.
    ns_cage_id: u64,

    /// Cage ID captured at the clamp entry point.
    clamp_entry_cage: u64,

    /// Lexical nesting depth of `%{ ... %}` blocks currently being traversed.
    ///
    /// The outer clamp managed by fs-routing-clamp starts at depth 1. Nested grates may introduce
    /// additional `%{ ... %}` pairs that fs-routing-clamp must pass through without consuming.
    clamp_depth: usize,

    /// The path prefix condition for routing.
    routing_prefix: Option<String>,

    /// Set of cage IDs that are inside the clamp.
    clamped_cages: Option<HashMap<u64, ()>>,

    /// Best-effort lexical current working directory per cage.
    cwd_by_cage: Option<HashMap<u64, String>>,

    /// Alt syscall number allocator — starts well above Lind's 1001-1003 range.
    /// Each intercepted register_handler call gets a unique alt number.
    alt_allocator: u64,

    /// Recorded inner-grate handler registrations as
    /// `(target_cage, syscall_nr, grate_id, handler_fn_ptr)`.
    interposition_map: Vec<(u64, u64, u64, u64)>,
}

impl NSClampState {
    pub fn new(ns_cage_id: u64, prefix: String) -> Self {
        Self {
            routes: None,
            ns_cage_id: ns_cage_id,
            clamp_entry_cage: 0,
            clamp_depth: 1,
            routing_prefix: Some(prefix),
            clamped_cages: None,
            cwd_by_cage: None,
            alt_allocator: 3000,
            interposition_map: Vec::new(),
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
pub fn init_globals(ns_cage_id: u64, prefix: String, logging_enabled: bool) {
    *CLAMP_STATE.lock().unwrap() = Some(NSClampState::new(ns_cage_id, prefix));
    LOGGING_ENABLED.store(logging_enabled, Ordering::Relaxed);
}

// =====================================================================
//  Accessors
// =====================================================================

/// Return the namespace grate's own cage ID.
pub fn get_ns_cage_id() -> u64 {
    CLAMP_STATE.lock().unwrap().as_ref().unwrap().ns_cage_id
}

/// Return the cage ID saved at the clamp entry point.
pub fn get_clamp_entry() -> u64 {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .clamp_entry_cage
}

pub fn get_clamp_depth() -> usize {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .expect("CLAMP_STATE not initialized")
        .clamp_depth
}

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

/// Allocate the next available alt syscall number.
pub fn alloc_alt_syscall() -> u64 {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().unwrap();

    let nr = s.alt_allocator;
    s.alt_allocator += 1;
    nr
}

pub fn logging_enabled() -> bool {
    LOGGING_ENABLED.load(Ordering::Relaxed)
}

// =====================================================================
//  Cage tracking
// =====================================================================

pub fn set_clamp_entry(cage_id: u64) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    s.clamp_entry_cage = cage_id;
}

pub fn enter_nested_clamp() -> usize {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    s.clamp_depth += 1;
    s.clamp_depth
}

pub fn exit_nested_clamp() -> usize {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    if s.clamp_depth > 0 {
        s.clamp_depth -= 1;
    }

    s.clamp_depth
}

pub fn register_clamped_cage(cage_id: u64) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    s.clamped_cages
        .get_or_insert_with(HashMap::new)
        .insert(cage_id, ());
    s.cwd_by_cage
        .get_or_insert_with(HashMap::new)
        .entry(cage_id)
        .or_insert_with(|| "/".to_string());
}

pub fn deregister_clamped_cage(cage_id: u64) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    if let Some(cages) = s.clamped_cages.as_mut() {
        cages.remove(&cage_id);
    }
}

pub fn is_cage_clamped(cage_id: u64) -> bool {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|s| s.clamped_cages.as_ref())
        .map(|c| c.contains_key(&cage_id))
        .unwrap_or(false)
}

pub fn push_interposition_request(request: (u64, u64, u64, u64)) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    s.interposition_map.push(request);
}

pub fn get_interposition_request(target_cage: u64, fs_syscall: u64) -> Option<(u64, u64)> {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .expect("CLAMP_STATE not initialized")
        .interposition_map
        .iter()
        .rfind(|(child_cage, syscall_number, _, _)| {
            *child_cage == target_cage && *syscall_number == fs_syscall
        })
        .map(|(_, _, grate_id, handler_fn)| (*grate_id, *handler_fn))
}

// =====================================================================
//  Route table
// =====================================================================

pub fn set_route(cage_id: u64, syscall_nr: u64, alt_nr: u64) -> bool {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    s.routes
        .get_or_insert_with(HashMap::new)
        .insert((cage_id, syscall_nr), alt_nr)
        .is_some()
}

pub fn get_route(cage_id: u64, syscall_nr: u64) -> Option<u64> {
    CLAMP_STATE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|s| s.routes.as_ref())
        .and_then(|r| r.get(&(cage_id, syscall_nr)).copied())
}

pub fn clone_cage_routes(parent: u64, child: u64) {
    let mut state = CLAMP_STATE.lock().unwrap();
    let s = state.as_mut().expect("CLAMP_STATE not initialized");

    if let Some(map) = s.routes.as_mut() {
        let parent_routes: Vec<(u64, u64)> = map
            .iter()
            .filter(|&(&(cid, _), _)| cid == parent)
            .map(|(&(_, nr), &alt)| (nr, alt))
            .collect();

        for (nr, alt) in parent_routes {
            map.insert((child, nr), alt);
        }
    }
}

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

    if let Some(routes) = s.routes.as_mut() {
        routes.retain(|&(cid, _), _| cid != cage_id);
    }

    if let Some(cages) = s.clamped_cages.as_mut() {
        cages.remove(&cage_id);
    }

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
    let ns_cage = get_ns_cage_id();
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

/// Make a syscall via threei with the standard 6-arg pattern.
///
/// Uses ns_cage as the source cage for routing, and callingcage as the targetcage.
pub fn do_syscall(callingcage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    let ns_cage = get_ns_cage_id();
    match make_threei_call(
        nr as u32,
        0,
        ns_cage,
        callingcage,
        args[0],
        arg_cages[0],
        args[1],
        arg_cages[1],
        args[2],
        arg_cages[2],
        args[3],
        arg_cages[3],
        args[4],
        arg_cages[4],
        args[5],
        arg_cages[5],
        0,
    ) {
        Ok(ret) => ret as i64,
        Err(GrateError::MakeSyscallError(ret)) => ret as i64,
        _ => -1,
    }
}

/// Make a syscall via threei, using the saved clamp-entry cage as source.
pub fn do_clamp_syscall(callingcage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    match make_threei_call(
        nr as u32,
        0,
        get_clamp_entry(),
        callingcage,
        args[0],
        arg_cages[0],
        args[1],
        arg_cages[1],
        args[2],
        arg_cages[2],
        args[3],
        arg_cages[3],
        args[4],
        arg_cages[4],
        args[5],
        arg_cages[5],
        0,
    ) {
        Ok(ret) => ret as i64,
        Err(GrateError::MakeSyscallError(ret)) => ret as i64,
        _ => -1,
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
