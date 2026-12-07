use grate_rs::{
    SyscallHandler, constants::*, copy_data_between_cages, getcageid, is_thread_clone,
    register_handler, register_default_fd_handlers_except,
};

use fdtables;

use crate::handlers::get_ns_handler;
use crate::helpers::{self, FS_CALLS, SYS_CLONE3};
use crate::log;

use std::collections::HashSet;

// =====================================================================
//  1. LIFECYCLE HANDLERS
// =====================================================================

/// Handler for syscall 1001 (register_handler).
///
/// Records each inner-grate registration so the target cage can be rewired
/// after the `%}` boundary, then forwards the original registration call.
pub extern "C" fn register_handler_handler(
    _cageid: u64,
    target_cage: u64,
    syscall_nr: u64,
    _arg2: u64,
    grate_id: u64,
    handler_fn_ptr: u64,
    arg3cage: u64,
    _arg4: u64,
    arg4cage: u64,
    _arg5: u64,
    arg5cage: u64,
    _arg6: u64,
    arg6cage: u64,
) -> i64 {
    // Record the interposition request. This table is read later before execing the target cage to
    // register clamped syscall handlers.
    //.push((target_cage, syscall_nr, grate_id, handler_fn_ptr));

    helpers::push_interposition_request((target_cage, syscall_nr, grate_id, handler_fn_ptr));

    helpers::do_syscall(
        grate_id,
        SYS_REGISTER_HANDLER,
        &[target_cage, 0, handler_fn_ptr, 0, 0, 0],
        &[syscall_nr, grate_id, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

pub fn register_target_handlers(target_cage: u64) -> i64 {
    let ns_cage = getcageid();

    // Reinstall namespace-grate handlers for the syscall set we clamp.
    //
    // Two cases are possible:
    //  1. The `entry` grate for the clamp interposed on this syscall. In this case, the alternate
    //     path is to route the call to that handler.
    //  2. The `entry` grate does not interpose on this syscall. In this case, the alternate path
    //     is to route the call with (self_cageid=entry_grate, calling_cageid=target_cage).
    //
    //  The rationale for this can be seen with the following example:
    //
    //  namespace --prefix /tmp %{ interpose-open-write interpose-open %} target
    //
    //  target calls: open("/tmp",...); write(fd, ...);
    //
    //  For open, the call goes the namespace grate and then to the handler in interpose-open.
    //
    //  For write, the call goes to the namespace grate and is determined to be a clamped FD. Since
    //  interpose-open does not have a handler for write, using (self_cageid=entry_grate) ensures
    //  that the call still goes to interpose-open-write.
    //
    //  The routing logic is handled in the `ns_handlers.rs` helpers.
    for fs_syscall in FS_CALLS {
        let ns_handler = get_ns_handler(fs_syscall);

        // Find Interposition Requests aimed at the child_cage.
        if let Some((grate_id, handler_fn)) =
            helpers::get_interposition_request(target_cage, fs_syscall)
        {
            // Handler for this syscall exists...

            // ... Allocate alt syscall...
            let alt_nr = helpers::alloc_alt_syscall();

            // ... Register that to the namespace grate...
            let ret = helpers::do_syscall(
                grate_id,
                SYS_REGISTER_HANDLER,
                &[ns_cage, 0, handler_fn, 0, 0, 0],
                &[alt_nr, grate_id, 0, 0, 0, 0],
            );

            if ret != 0 {
                return ret;
            }

            // ... Add to routing table.
            let _ = helpers::set_route(target_cage, fs_syscall, alt_nr);
        }
        
        // The visible handler on the target cage always points at ns-grate.
        match register_handler(target_cage, fs_syscall, ns_cage, ns_handler.unwrap()) {
            Ok(_) => {}
            Err(e) => {
                log!("failed to register ns handler: {:?}", e);
                return -1;
            }
        }
    }

    match register_default_fd_handlers_except(
        target_cage,
        ns_cage,
        Some(FS_CALLS.into_iter().collect::<HashSet<u64>>()),
    ) {
        Ok(_) => {}
        Err(e) => {
            log!("failed to register default fd handlers: {:?}", e);
            return -1;
        }
    }

    0
}

/// Handler for syscall 59 (exec).
///
/// Detects `%{` / `%}` sentinels in the exec path while respecting nested clamp blocks.
///
/// When `%{` belongs to a nested inner grate, fs-routing-clamp increments its nesting depth and
/// forwards the exec unchanged.
///
/// When `%}` belongs to a nested inner grate, fs-routing-clamp decrements its nesting depth and
/// forwards the exec unchanged.
///
/// When `%}` closes fs-routing-clamp's own outer block, it:
///   1. Ends the clamp phase
///   2. Rewrites the exec to skip past `%}` and run the real program
///
/// For all other exec calls, passes through unchanged.
///
/// Arguments: arg1 = path_ptr, arg2 = argv_ptr
pub extern "C" fn exec_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    arg4: u64,
    arg4cage: u64,
    arg5: u64,
    arg5cage: u64,
    arg6: u64,
    arg6cage: u64,
) -> i64 {
    let ns_cage = helpers::get_ns_cage_id();

    // Read the exec path from the cage's memory so boundary markers can be detected.
    if let Some(path) = helpers::read_path_from_cage(arg1, arg1cage) {
        if path == "%{" {
            helpers::enter_nested_clamp();

            return helpers::do_syscall(
                arg1cage,
                SYS_EXEC,
                &[arg1, arg2, arg3, arg4, arg5, arg6],
                &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
            );
        }

        if path == "%}" {
            if helpers::get_clamp_depth() > 1 {
                helpers::exit_nested_clamp();

                return helpers::do_syscall(
                    arg1cage,
                    SYS_EXEC,
                    &[arg1, arg2, arg3, arg4, arg5, arg6],
                    &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
                );
            }

            // This cage is going to be the target cage, register the fs-clamped routing syscalls
            // to this cage_id.
            register_target_handlers(arg1cage);

            helpers::deregister_clamped_cage(arg1cage);
            helpers::exit_nested_clamp();

            // We've detected the clamp boundary, we need to left shift all argv[] and update the
            // path to the binary to be argv[1].
            //
            // Current state: { "%}", {...argv[]...} }
            // Desired state: { argv[1], {...argv[1]...} }

            // argv[] pointers are stored as host-coded u64 pointers.
            const PTR_SIZE: usize = 8;

            // This stores the value in argv[1]
            let mut real_ptr = [0u8; PTR_SIZE];

            // Address to argv[1]
            let argv1_addr = arg2 + PTR_SIZE as u64;

            // Copy argv[1] into real_ptr
            match copy_data_between_cages(
                ns_cage,
                arg2cage,
                argv1_addr,
                arg2cage,
                real_ptr.as_mut_ptr() as u64,
                ns_cage,
                8,
                0,
            ) {
                Ok(_) => {}
                Err(_) => {
                    log!("Invalid command line arguments detected.");
                    return -2;
                }
            };

            // Convert real_ptr bytes to address.
            let real_path = u64::from_le_bytes(real_ptr) as u64;

            // Call exec with updated arguments.
            let ret = helpers::do_syscall(
                arg2cage,
                SYS_EXEC,
                &[real_path, argv1_addr, arg3, arg4, arg5, arg6],
                &[arg2cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
            );
            // let ptr = real_path as *const u8;

            // unsafe {
            //     let bytes = slice::from_raw_parts(ptr, 8);
            //     let s = str::from_utf8(bytes).expect("invalid UTF-8");
                
            // }
            
            // println!("[ns-grate] execing real binary: path={}, ret={}", path, ret);
            return ret;
        } else {
            // Track the outer clamp's entry grate as the last non-marker exec seen at depth 1.
            // Nested clamp bodies must not overwrite this, or routed calls would bypass the outer
            // grate and jump straight into an inner one.
            if helpers::get_clamp_depth() == 1 {
                helpers::set_clamp_entry(arg1cage);
            }

            // In any other case, call exec without argument management.
            let ret = helpers::do_syscall(
                arg1cage,
                SYS_EXEC,
                &[arg1, arg2, arg3, arg4, arg5, arg6],
                &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
            );
            // let path_print = helpers::resolve_path_from_cage(arg2cage, arg1, arg1cage).unwrap_or_default();
            // println!("[ns-grate] execing binary: path={}, ret={}", path, ret);
            return ret;
        }
    }

    panic!("[ns-grate] unable to read execve path");
}

/// Handler for syscall 57 (fork).
///
/// Forwards the fork, then if the parent was clamped:
///   - Clones the routing table to the child cage
///   - Clones the fdtables state to the child cage
pub extern "C" fn fork_handler<const NR: u64>(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    arg4: u64,
    arg4cage: u64,
    arg5: u64,
    arg5cage: u64,
    arg6: u64,
    arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];
    let is_thread = is_thread_clone(arg1, arg1cage);

    // Forward the fork to the runtime. Returns child cage ID to parent, 0 to child.
    let child_cage_id = helpers::do_syscall(arg1cage, NR, &args, &arg_cages) as u64;

    if !is_thread {
        // Copy fdtables — child always needs an entry for inner grates
        // to track fds, regardless of clamp status.
        let _ = fdtables::copy_fdtable_for_cage(arg1cage, child_cage_id);

        // If the forking cage is inside the clamp, clone routes too.
        if helpers::is_cage_clamped(arg1cage) {
            helpers::clone_cage_routes(arg1cage, child_cage_id);
        }

        helpers::clone_cage_cwd(arg1cage, child_cage_id);
    }

    child_cage_id as i64
}

/// Handler for syscall 60 (exit).
///
/// Cleans up routing and fd state for the exiting cage, then forwards the exit.
pub extern "C" fn exit_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    arg4: u64,
    arg4cage: u64,
    arg5: u64,
    arg5cage: u64,
    arg6: u64,
    arg6cage: u64,
) -> i64 {
    // Remove this cage's routing table entries.
    helpers::remove_cage_state(arg1cage);

    // Remove this cage's fd table.
    fdtables::remove_cage_from_fdtable(arg1cage);

    // Forward exit to the runtime.
    helpers::do_syscall(
        arg1cage,
        SYS_EXIT_GROUP,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

/// Register the four lifecycle handlers on a cage.
///
/// Called on the initial child cage at startup.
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
        match register_handler(cage_id, syscall_nr, ns_cage, handler) {
            Ok(_) => {}
            Err(e) => {
                log!(
                    "failed to register lifecycle handler {} on cage {}: {:?}",
                    syscall_nr,
                    cage_id,
                    e
                );
            }
        }
    }
}
