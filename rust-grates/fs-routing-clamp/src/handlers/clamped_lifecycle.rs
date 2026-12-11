//! What the clamp keeps for each cage of the program, and when.
//!
//! `grate_rs::clamp` runs the clamped grates and the program, and calls these when the
//! program starts, when one of its cages forks, and when one exits. A cage needs nothing
//! here to be routed: a forked child has its parent's handlers from 3i, and the clamped
//! grates are reached the same way for every cage. What is kept per cage is what the
//! handlers in `ns_handlers.rs` decide with: the fd table and the working directory.

use std::collections::HashSet;

use grate_rs::{getcageid, register_default_fd_handlers_except};

use crate::helpers::{self, FS_CALLS};
use crate::log;

/// The program's first cage, before it execs the program.
///
/// Returns false if the cage could not be set up; the program is then not started.
pub fn program_start(cage: u64) -> bool {
    fdtables::init_empty_cage(cage);
    for fd in 0..3u64 {
        let _ = fdtables::get_specific_virtual_fd(cage, fd, 0, fd, false, 0);
    }
    helpers::set_cage_cwd(cage, "/".to_string());

    // Descriptors are virtual for every call of the program, so the calls the clamp does
    // not route still need theirs translated.
    if let Err(e) = register_default_fd_handlers_except(
        cage,
        getcageid(),
        Some(FS_CALLS.into_iter().collect::<HashSet<u64>>()),
    ) {
        log!("failed to register default fd handlers: {:?}", e);
        return false;
    }
    true
}

/// A cage forked from a cage of the program: it starts with its parent's descriptors
/// and working directory.
pub fn program_fork(parent: u64, child: u64) {
    let _ = fdtables::copy_fdtable_for_cage(parent, child);
    helpers::clone_cage_cwd(parent, child);
}

/// A cage of the program has exited.
pub fn program_exit(cage: u64) {
    helpers::remove_cage_state(cage);
    fdtables::remove_cage_from_fdtable(cage);
}
