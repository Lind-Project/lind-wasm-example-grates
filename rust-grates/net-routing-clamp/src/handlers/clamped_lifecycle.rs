//! Lifecycle handlers: register_handler, exec, fork, exit.
//! Port routing itself is handled in ns_handlers.rs; this file decides which
//! cages get those handlers and keeps the per-cage state alive across fork.

use grate_rs::{
    SyscallHandler,
    constants::{SYS_CLONE, SYS_EXEC, SYS_EXIT_GROUP, SYS_REGISTER_HANDLER},
    copy_data_between_cages, is_thread_clone, register_handler,
};

use crate::handlers::get_ns_handler;
use crate::helpers::{self, SYS_CLONE3, TRACKED_CALLS};

pub extern "C" fn register_handler_handler(
    _cageid: u64,
    target_cage: u64, syscall_nr: u64,
    _arg2: u64, grate_id: u64,
    handler_fn_ptr: u64, _arg3cage: u64,
    _arg4: u64, _arg4cage: u64,
    _arg5: u64, _arg5cage: u64,
    _arg6: u64, _arg6cage: u64,
) -> i64 {
    let ns_cage = helpers::get_ns_cage_id();

    if !helpers::is_cage_clamped(grate_id) {
        return helpers::do_syscall(
            grate_id,
            SYS_REGISTER_HANDLER,
            &[target_cage, 0, handler_fn_ptr, 0, 0, 0],
            &[syscall_nr, grate_id, 0, 0, 0, 0],
        );
    }

    let already_registered = helpers::get_route(target_cage, syscall_nr).is_some();

    if !already_registered {
        if let Some(ns_handler) = get_ns_handler(syscall_nr) {
            let alt_nr = helpers::alloc_alt_syscall();

            let ret = helpers::do_syscall(
                grate_id,
                SYS_REGISTER_HANDLER,
                &[ns_cage, 0, handler_fn_ptr, 0, 0, 0],
                &[alt_nr, grate_id, 0, 0, 0, 0],
            );

            let _ = helpers::set_route(target_cage, syscall_nr, alt_nr);

            if ret != 0 {
                return ret;
            }

            match register_handler(target_cage, syscall_nr, ns_cage, ns_handler) {
                Ok(_) => {}
                Err(_) => return -1,
            }
        } else {
            return helpers::do_syscall(
                grate_id,
                SYS_REGISTER_HANDLER,
                &[target_cage, 0, handler_fn_ptr, 0, 0, 0],
                &[syscall_nr, grate_id, 0, 0, 0, 0],
            );
        }
    }

    helpers::register_clamped_cage(target_cage);
    0
}

/// Install the clamp's handler for every call in `TRACKED_CALLS` on the program's cage.
///
/// `register_handler_handler` only installs a handler for the calls a clamped grate
/// registers. That is enough to route, but not to know what to route: a grate that
/// handles `write` and nothing else would leave `socket`, `bind` and `connect` unseen,
/// no descriptor would ever be marked, and its `write` handler would never be reached.
/// A call with no route is forwarded as it is, so this changes nothing else.
fn install_tracking_handlers(cage_id: u64) -> i64 {
    let ns_cage = helpers::get_ns_cage_id();

    for syscall_nr in TRACKED_CALLS {
        let Some(handler) = get_ns_handler(syscall_nr) else {
            continue;
        };
        if register_handler(cage_id, syscall_nr, ns_cage, handler).is_err() {
            eprintln!(
                "[net-ns] failed to track syscall {} on cage {}",
                syscall_nr, cage_id
            );
            return -1;
        }
    }
    0
}

pub extern "C" fn exec_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,
    arg2: u64, arg2cage: u64,
    arg3: u64, arg3cage: u64,
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let ns_cage = helpers::get_ns_cage_id();

    if let Some(path) = helpers::read_path_from_cage(arg1, arg1cage) {
        if path == "%}" {
            helpers::deregister_clamped_cage(arg1cage);

            // This cage becomes the program. Refuse to start it without the tracking
            // handlers: it would run with the port policy silently off.
            let ret = install_tracking_handlers(arg1cage);
            if ret != 0 {
                return ret;
            }

            const PTR_SIZE: usize = 8;
            let mut real_ptr = [0u8; PTR_SIZE];
            let argv1_addr = arg2 + PTR_SIZE as u64;

            match copy_data_between_cages(
                ns_cage, arg2cage,
                argv1_addr, arg2cage,
                real_ptr.as_mut_ptr() as u64, ns_cage,
                8, 0,
            ) {
                Ok(_) => {}
                Err(_) => return -2,
            };

            let real_path = u64::from_le_bytes(real_ptr);

            return helpers::do_syscall(
                arg2cage, SYS_EXEC,
                &[real_path, argv1_addr, arg3, arg4, arg5, arg6],
                &[arg2cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
            );
        }
    }

    helpers::do_syscall(
        arg1cage, SYS_EXEC,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

/// clone / clone3: forward the fork, then give the child its parent's routes and fd status.
///
/// The child needs nothing registered here: fork copies the parent's 3i handler table,
/// so it already has every handler its parent had, these lifecycle ones included.
pub extern "C" fn fork_handler<const NR: u64>(
    _cageid: u64,
    arg1: u64, arg1cage: u64,
    arg2: u64, arg2cage: u64,
    arg3: u64, arg3cage: u64,
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];
    let is_thread = is_thread_clone(arg1, arg1cage);

    let ret = helpers::do_syscall(arg1cage, NR, &args, &arg_cages);

    if ret > 0 && !is_thread {
        helpers::inherit_cage_state(arg1cage, ret as u64);
    }
    ret
}

/// exit_group: the process is gone, drop its state. A thread leaving with plain `exit`
/// is not handled here, because the cage and its sockets live on.
pub extern "C" fn exit_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,
    arg2: u64, arg2cage: u64,
    arg3: u64, arg3cage: u64,
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    helpers::remove_cage_state(arg1cage);

    helpers::do_syscall(
        arg1cage, SYS_EXIT_GROUP,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

pub fn register_lifecycle_handlers(cage_id: u64) {
    let ns_cage = helpers::get_ns_cage_id();

    let handlers: &[(u64, SyscallHandler)] = &[
        (SYS_EXEC, exec_handler),
        (SYS_CLONE, fork_handler::<SYS_CLONE>),
        (SYS_CLONE3, fork_handler::<SYS_CLONE3>),
        (SYS_EXIT_GROUP, exit_handler),
        (SYS_REGISTER_HANDLER, register_handler_handler),
    ];

    for &(syscall_nr, handler) in handlers {
        let _ = register_handler(cage_id, syscall_nr, ns_cage, handler);
    }
}
