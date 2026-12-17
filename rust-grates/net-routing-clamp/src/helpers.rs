//! Global state and routing helpers for the net namespace grate.
//!
//! Mirrors the FS namespace grate's helpers.rs but routes by port range
//! instead of path prefix.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use grate_rs::constants::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_DUP, SYS_DUP2, SYS_DUP3,
    SYS_FCNTL, SYS_GETPPID, SYS_SOCKET,
};
use grate_rs::{GrateError, copy_data_between_cages, getcageid, make_threei_call};

/// clone3. Since lind-wasm #1434 fork arrives as this number instead of SYS_CLONE (56);
/// grate-rs has no constant for it yet.
pub const SYS_CLONE3: u64 = 435;

/// The calls that decide whether a socket is clamped, or hand that status to another fd.
/// The program's cage always gets the clamp's handler for these, whether or not a clamped
/// grate registered them. Otherwise a grate that only handles `write` would never have
/// any socket marked, and the port policy would apply to nothing.
pub const TRACKED_CALLS: [u64; 10] = [
    SYS_SOCKET,
    SYS_BIND,
    SYS_CONNECT,
    SYS_ACCEPT,
    SYS_ACCEPT4,
    SYS_CLOSE,
    SYS_DUP,
    SYS_DUP2,
    SYS_DUP3,
    SYS_FCNTL,
];

// =====================================================================
//  Global state
// =====================================================================

/// Routing table: (cage_id, syscall_nr) -> alt syscall number.
static ROUTES: Mutex<Option<HashMap<(u64, u64), u64>>> = Mutex::new(None);

/// Port range for routing: (low, high) inclusive.
static PORT_RANGE: Mutex<(u16, u16)> = Mutex::new((0, 0));

/// Set of cage IDs inside the clamp.
static CLAMPED_CAGES: Mutex<Option<HashSet<u64>>> = Mutex::new(None);

/// Cages that have their inheritance: the routes and fd status of the cage they were forked
/// from. Cage ids are not reused, so a cage stays here after it exits.
///
/// The lock is also held across every fdtables access the clamp makes, so that a check and
/// the update that depends on it cannot be split by another cage's handler.
static SETTLED: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

/// Alt syscall number allocator — starts above Lind's 1001-1003 range.
static ALT_ALLOCATOR: Mutex<u64> = Mutex::new(2000);

/// Initialize all global state. Called once at startup.
pub fn init_globals(port_low: u16, port_high: u16) {
    *ROUTES.lock().unwrap() = Some(HashMap::new());
    *CLAMPED_CAGES.lock().unwrap() = Some(HashSet::new());
    *PORT_RANGE.lock().unwrap() = (port_low, port_high);
    // The clamp has nothing to inherit. Every cage it routes for descends from it, so this
    // is where `settle` stops walking up.
    SETTLED.lock().unwrap().insert(getcageid());
}

// =====================================================================
//  Accessors
// =====================================================================

pub fn get_ns_cage_id() -> u64 {
    getcageid()
}

pub fn get_port_range() -> (u16, u16) {
    *PORT_RANGE.lock().unwrap()
}

pub fn alloc_alt_syscall() -> u64 {
    let mut next = ALT_ALLOCATOR.lock().unwrap();
    let nr = *next;
    *next += 1;
    nr
}

// =====================================================================
//  Cage tracking
// =====================================================================

pub fn register_clamped_cage(cage_id: u64) {
    let mut cages = CLAMPED_CAGES.lock().unwrap();
    cages.as_mut().unwrap().insert(cage_id);
}

pub fn deregister_clamped_cage(cage_id: u64) {
    let mut cages = CLAMPED_CAGES.lock().unwrap();
    cages.as_mut().unwrap().remove(&cage_id);
}

pub fn is_cage_clamped(cage_id: u64) -> bool {
    CLAMPED_CAGES
        .lock()
        .unwrap()
        .as_ref()
        .map(|c| c.contains(&cage_id))
        .unwrap_or(false)
}

// =====================================================================
//  Route table
// =====================================================================

pub fn set_route(cage_id: u64, syscall_nr: u64, alt_nr: u64) -> bool {
    let mut routes = ROUTES.lock().unwrap();
    routes
        .as_mut()
        .unwrap()
        .insert((cage_id, syscall_nr), alt_nr)
        .is_some()
}

pub fn get_route(cage_id: u64, syscall_nr: u64) -> Option<u64> {
    settle(cage_id);
    ROUTES
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|r| r.get(&(cage_id, syscall_nr)).copied())
}

fn clone_cage_routes(parent: u64, child: u64) {
    let mut routes = ROUTES.lock().unwrap();
    if let Some(map) = routes.as_mut() {
        let parent_routes: Vec<(u64, u64)> = map
            .iter()
            .filter(|&(&(cid, _), _)| cid == parent)
            .map(|(&(_, nr), &alt)| (nr, alt))
            .collect();
        for (nr, alt) in parent_routes {
            map.entry((child, nr)).or_insert(alt);
        }
    }
}

/// Give `child` the routes and fd status of `parent`, the cage it was forked from.
///
/// Every fork gets this, including forks of the program after `%}`: the child inherits the
/// clamp's handlers through its 3i handler table, and without the routes and the fd status
/// those handlers would send everything straight to the kernel.
///
/// Runs once per child, whichever side asks first: the parent's fork handler when the fork
/// returns, or the child itself when it makes a call before that (see `settle`). Nothing is
/// added to the child afterwards, so a descriptor it has closed since is not put back.
pub fn inherit_cage_state(parent: u64, child: u64) {
    settle(parent);

    let mut settled = SETTLED.lock().unwrap();
    if !settled.insert(child) {
        return;
    }

    clone_cage_routes(parent, child);
    if fdtables::check_cage_exists(parent) && !fdtables::check_cage_exists(child) {
        let _ = fdtables::copy_fdtable_for_cage(parent, child);
    }
}

/// Make sure `cage_id` has its inheritance before its routes or fds are looked at.
///
/// A forked child can run before its parent's fork handler has returned. Its inherited
/// sockets would then look unclamped and its first calls would go past the clamped grate.
/// Such a cage takes the state from its own parent itself. The parent is still inside its
/// fork handler at that point, so what it holds is what it held at the fork.
fn settle(cage_id: u64) {
    if SETTLED.lock().unwrap().contains(&cage_id) {
        return;
    }

    let parent = do_syscall(cage_id, SYS_GETPPID, &[0; 6], &[cage_id; 6]);
    if parent > 0 && parent as u64 != cage_id {
        inherit_cage_state(parent as u64, cage_id);
    } else {
        SETTLED.lock().unwrap().insert(cage_id);
    }
}

pub fn remove_cage_state(cage_id: u64) {
    if let Some(routes) = ROUTES.lock().unwrap().as_mut() {
        routes.retain(|&(cid, _), _| cid != cage_id);
    }
    if let Some(cages) = CLAMPED_CAGES.lock().unwrap().as_mut() {
        cages.remove(&cage_id);
    }

    let _guard = SETTLED.lock().unwrap();
    fdtables::remove_cage_from_fdtable(cage_id);
}

// =====================================================================
//  Per-fd clamp status
//
//  fdtables is used as a per-cage map from fd number to "this socket is
//  bound or connected to a clamped port" (perfdinfo != 0). Fds map to
//  themselves; nothing is virtualized.
// =====================================================================

/// Take the fd lock for a cage that has its inheritance, creating the cage's table if it
/// inherited none. A cage reaches our handlers through its inherited handler table even
/// when we missed its fork, and fdtables panics on a cage it does not know.
fn lock_fds(cage_id: u64) -> MutexGuard<'static, BTreeSet<u64>> {
    settle(cage_id);

    let guard = SETTLED.lock().unwrap();
    if !fdtables::check_cage_exists(cage_id) {
        fdtables::init_empty_cage(cage_id);
    }
    guard
}

/// Whether `fd` is a socket bound or connected to a clamped port.
pub fn fd_is_clamped(cage_id: u64, fd: u64) -> bool {
    let _guard = lock_fds(cage_id);
    fdtables::translate_virtual_fd(cage_id, fd)
        .map(|entry| entry.perfdinfo != 0)
        .unwrap_or(false)
}

/// Record `fd` with the given status, replacing whatever was recorded for that number.
pub fn track_fd(cage_id: u64, fd: u64, clamped: bool) {
    let _guard = lock_fds(cage_id);
    let _ = fdtables::get_specific_virtual_fd(cage_id, fd, 0, fd, false, clamped as u64);
}

/// Forget `fd`, so that the next descriptor to reuse the number starts unclamped.
pub fn untrack_fd(cage_id: u64, fd: u64) {
    let _guard = lock_fds(cage_id);
    let _ = fdtables::close_virtualfd(cage_id, fd);
}

// =====================================================================
//  Port matching
// =====================================================================

/// Check whether a port falls in the clamped range.
pub fn port_in_range(port: u16) -> bool {
    let (low, high) = get_port_range();
    port >= low && port <= high
}

/// Extract the port from a sockaddr buffer. Handles AF_INET (family=2)
/// and AF_INET6 (family=10). Returns None for other families or if
/// the buffer is too short.
pub fn extract_port_from_sockaddr(buf: &[u8]) -> Option<u16> {
    if buf.len() < 4 {
        return None;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    match family {
        2 | 10 => Some(u16::from_be_bytes([buf[2], buf[3]])),
        _ => None,
    }
}

const MAX_PATH_LEN: usize = 4096;

/// Read a null-terminated path string from a cage's address space.
/// Used by exec_handler to detect the %} boundary.
pub fn read_path_from_cage(path_ptr: u64, path_cage: u64) -> Option<String> {
    let ns_cage = get_ns_cage_id();
    let mut buf = vec![0u8; MAX_PATH_LEN];

    match copy_data_between_cages(
        ns_cage, path_cage,
        path_ptr, path_cage,
        buf.as_mut_ptr() as u64, ns_cage,
        MAX_PATH_LEN as u64, 0,
    ) {
        Ok(_) => {}
        Err(_) => return None,
    }

    let len = buf.iter().position(|&b| b == 0).unwrap_or(MAX_PATH_LEN);
    String::from_utf8(buf[..len].to_vec()).ok()
}

/// Read a sockaddr from cage memory and extract the port.
pub fn read_port_from_cage(addr_ptr: u64, addr_cage: u64, addrlen: u64) -> Option<u16> {
    let ns_cage = get_ns_cage_id();
    let len = std::cmp::min(addrlen as usize, 128);
    let mut buf = vec![0u8; len];

    match copy_data_between_cages(
        ns_cage, addr_cage,
        addr_ptr, addr_cage,
        buf.as_mut_ptr() as u64, ns_cage,
        len as u64, 0,
    ) {
        Ok(_) => extract_port_from_sockaddr(&buf),
        Err(_) => None,
    }
}

/// Whether the sockaddr at `addr_ptr` names a port in the clamped range.
pub fn addr_in_range(addr_ptr: u64, addr_cage: u64, addrlen: u64) -> bool {
    addr_ptr != 0
        && read_port_from_cage(addr_ptr, addr_cage, addrlen)
            .map(port_in_range)
            .unwrap_or(false)
}

/// Whether a sendmsg call names a destination port in the clamped range.
///
/// Lind's glibc hands the runtime a host-layout `struct msghdr`: `msg_name` is a 64-bit
/// pointer at offset 0 and `msg_namelen` a 32-bit length at offset 8.
pub fn msg_name_in_range(msg_ptr: u64, msg_cage: u64) -> bool {
    let ns_cage = get_ns_cage_id();
    let mut head = [0u8; 12];

    if copy_data_between_cages(
        ns_cage, msg_cage,
        msg_ptr, msg_cage,
        head.as_mut_ptr() as u64, ns_cage,
        head.len() as u64, 0,
    )
    .is_err()
    {
        return false;
    }

    let name = u64::from_le_bytes(head[0..8].try_into().unwrap());
    let namelen = u32::from_le_bytes(head[8..12].try_into().unwrap());

    namelen != 0 && addr_in_range(name, msg_cage, namelen as u64)
}

// =====================================================================
//  Syscall forwarding
// =====================================================================

/// Forward a syscall through the clamp's own handler table. A failing call returns its
/// negative errno unchanged: the program must see EINPROGRESS or EAGAIN as such.
pub fn do_syscall(callingcage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    let ns_cage = get_ns_cage_id();
    match make_threei_call(
        nr as u32, 0, ns_cage, callingcage,
        args[0], arg_cages[0], args[1], arg_cages[1], args[2], arg_cages[2],
        args[3], arg_cages[3], args[4], arg_cages[4], args[5], arg_cages[5], 0,
    ) {
        Ok(ret) => ret,
        Err(GrateError::MakeSyscallError(ret)) => ret,
        Err(_) => -1,
    }
}
