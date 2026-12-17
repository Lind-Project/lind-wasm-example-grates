//! Network namespace syscall handlers.
//!
//! Routes network syscalls based on port number. A socket that binds or connects
//! to a port in the clamped range is marked as clamped; so is every descriptor
//! that then comes from it (accept, dup, fcntl). I/O on a clamped descriptor goes
//! to the clamped grate's handler when that grate registered one for the call.
//!
//! The handlers in `helpers::TRACKED_CALLS` keep the marks up to date. They are
//! installed on the program whatever the clamped grates registered, and forward
//! unchanged when there is no handler to route to.

use crate::helpers::{self, SYS_CLONE3};
use grate_rs::constants::error::{EINPROGRESS, EINTR};
use grate_rs::constants::fs::{F_DUPFD, F_DUPFD_CLOEXEC};
use grate_rs::{SyscallHandler, constants::*, is_thread_clone};

/// The syscall number to forward to: the clamped grate's handler if the call belongs to
/// the clamp and that grate registered one, otherwise the call itself.
fn route(cage: u64, nr: u64, clamped: bool) -> u64 {
    if clamped {
        helpers::get_route(cage, nr).unwrap_or(nr)
    } else {
        nr
    }
}

// =====================================================================
//  FD-BASED ROUTING (generic)
//
//  For syscalls where arg1 is an fd. Routes to alt if fd is clamped.
// =====================================================================

macro_rules! fd_route_handler {
    ($name:ident, $sysno:expr) => {
        pub extern "C" fn $name(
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

            let nr = route(arg1cage, $sysno, helpers::fd_is_clamped(arg1cage, arg1));
            helpers::do_syscall(arg1cage, nr, &args, &arg_cages)
        }
    };
}

// I/O on clamped sockets
fd_route_handler!(ns_read_handler, SYS_READ);
fd_route_handler!(ns_write_handler, SYS_WRITE);
fd_route_handler!(ns_readv_handler, SYS_READV);
fd_route_handler!(ns_writev_handler, SYS_WRITEV);
fd_route_handler!(ns_recvmsg_handler, SYS_RECVMSG);
fd_route_handler!(ns_listen_handler, SYS_LISTEN);
fd_route_handler!(ns_shutdown_handler, SYS_SHUTDOWN);
fd_route_handler!(ns_recvfrom_handler, SYS_RECVFROM);

// =====================================================================
//  SOCKET — passthrough, just track the fd
// =====================================================================

/// socket(): always forward, record the fd as unclamped.
/// We can't know the port yet — clamping happens at bind/connect.
pub extern "C" fn ns_socket_handler(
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

    // Route through alt if child grate registered for SYS_SOCKET.
    let nr = route(arg1cage, SYS_SOCKET, true);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    if ret >= 0 {
        helpers::track_fd(arg1cage, ret as u64, false);
    }
    ret
}

// =====================================================================
//  BIND — addr-based routing + fd clamping
// =====================================================================

/// bind(fd, addr, addrlen): read sockaddr, extract port.
/// If port is in clamped range, mark fd as clamped and route to alt.
pub extern "C" fn ns_bind_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,    // fd
    arg2: u64, arg2cage: u64,    // addr
    arg3: u64, arg3cage: u64,    // addrlen
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let in_range = helpers::addr_in_range(arg2, arg2cage, arg3);
    let nr = route(arg1cage, SYS_BIND, in_range);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    // On successful bind to a clamped port, mark the fd.
    if in_range && ret >= 0 {
        helpers::track_fd(arg1cage, arg1, true);
    }
    ret
}

// =====================================================================
//  CONNECT — addr-based routing + fd clamping
// =====================================================================

/// connect(fd, addr, addrlen): same pattern as bind.
///
/// A non-blocking connect reports EINPROGRESS and an interrupted one EINTR; in both the
/// connection goes on being established, so the fd is marked as for a completed connect.
pub extern "C" fn ns_connect_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,    // fd
    arg2: u64, arg2cage: u64,    // addr
    arg3: u64, arg3cage: u64,    // addrlen
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let in_range = helpers::addr_in_range(arg2, arg2cage, arg3);
    let nr = route(arg1cage, SYS_CONNECT, in_range);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    let connecting = ret >= 0 || ret == -(EINPROGRESS as i64) || ret == -(EINTR as i64);
    if in_range && connecting {
        helpers::track_fd(arg1cage, arg1, true);
    }
    ret
}

// =====================================================================
//  ACCEPT / ACCEPT4 — fd-based routing + new fd inherits clamped status
// =====================================================================

/// accept(fd, addr, addrlen[, flags]): if the listening socket is clamped,
/// the accepted connection fd inherits that status.
pub extern "C" fn ns_accept_handler<const NR: u64>(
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

    let clamped = helpers::fd_is_clamped(arg1cage, arg1);
    let nr = route(arg1cage, NR, clamped);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    if ret >= 0 {
        helpers::track_fd(arg1cage, ret as u64, clamped);
    }
    ret
}

// =====================================================================
//  SENDTO / SENDMSG — fd- or addr-based routing (for UDP)
// =====================================================================

/// sendto(fd, buf, len, flags, addr, addrlen): route to alt if the fd is clamped,
/// or if a destination is given and its port is in range.
pub extern "C" fn ns_sendto_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,    // fd
    arg2: u64, arg2cage: u64,    // buf
    arg3: u64, arg3cage: u64,    // len
    arg4: u64, arg4cage: u64,    // flags
    arg5: u64, arg5cage: u64,    // addr
    arg6: u64, arg6cage: u64,    // addrlen
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let clamped = helpers::fd_is_clamped(arg1cage, arg1)
        || helpers::addr_in_range(arg5, arg5cage, arg6);

    let nr = route(arg1cage, SYS_SENDTO, clamped);
    helpers::do_syscall(arg1cage, nr, &args, &arg_cages)
}

/// sendmsg(fd, msg, flags): as sendto, with the destination taken from `msg_name`.
pub extern "C" fn ns_sendmsg_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,    // fd
    arg2: u64, arg2cage: u64,    // msg
    arg3: u64, arg3cage: u64,    // flags
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let clamped = helpers::fd_is_clamped(arg1cage, arg1)
        || helpers::msg_name_in_range(arg2, arg2cage);

    let nr = route(arg1cage, SYS_SENDMSG, clamped);
    helpers::do_syscall(arg1cage, nr, &args, &arg_cages)
}

// =====================================================================
//  CLOSE — fd-based routing + cleanup
// =====================================================================

pub extern "C" fn ns_close_handler(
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

    let nr = route(arg1cage, SYS_CLOSE, helpers::fd_is_clamped(arg1cage, arg1));
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    helpers::untrack_fd(arg1cage, arg1);
    ret
}

// =====================================================================
//  DUP / DUP2 / DUP3 / FCNTL — the new fd inherits clamped status
// =====================================================================

pub extern "C" fn ns_dup_handler(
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

    let clamped = helpers::fd_is_clamped(arg1cage, arg1);
    let nr = route(arg1cage, SYS_DUP, clamped);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    if ret >= 0 {
        helpers::track_fd(arg1cage, ret as u64, clamped);
    }
    ret
}

/// dup2(oldfd, newfd) and dup3(oldfd, newfd, flags): newfd takes oldfd's status, in
/// either direction. A clamped socket duplicated over an unclamped fd stays clamped.
pub extern "C" fn ns_dup2_handler<const NR: u64>(
    _cageid: u64,
    arg1: u64, arg1cage: u64,    // oldfd
    arg2: u64, arg2cage: u64,    // newfd
    arg3: u64, arg3cage: u64,
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let clamped = helpers::fd_is_clamped(arg1cage, arg1);
    let nr = route(arg1cage, NR, clamped);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    if ret >= 0 {
        helpers::track_fd(arg1cage, arg2, clamped);
    }
    ret
}

/// fcntl(fd, cmd, arg): F_DUPFD and F_DUPFD_CLOEXEC return a duplicate, which takes
/// the status of `fd`. Every other command is only routed.
pub extern "C" fn ns_fcntl_handler(
    _cageid: u64,
    arg1: u64, arg1cage: u64,    // fd
    arg2: u64, arg2cage: u64,    // cmd
    arg3: u64, arg3cage: u64,    // arg
    arg4: u64, arg4cage: u64,
    arg5: u64, arg5cage: u64,
    arg6: u64, arg6cage: u64,
) -> i64 {
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let clamped = helpers::fd_is_clamped(arg1cage, arg1);
    let nr = route(arg1cage, SYS_FCNTL, clamped);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    let cmd = arg2 as i32;
    if ret >= 0 && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
        helpers::track_fd(arg1cage, ret as u64, clamped);
    }
    ret
}

// =====================================================================
//  CLONE / CLONE3 — route through alt + hand the clamp state to the child
// =====================================================================

/// clone/fork when a clamped grate registered a handler for it: route through that
/// handler, then give the child its parent's routes and fd status. The grate's handler
/// normally forwards to our lifecycle fork handler, which does the same; whichever of
/// the two runs first does the work.
pub extern "C" fn ns_clone_handler<const NR: u64>(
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

    let nr = route(arg1cage, NR, true);
    let ret = helpers::do_syscall(arg1cage, nr, &args, &arg_cages);

    if ret > 0 && !is_thread {
        helpers::inherit_cage_state(arg1cage, ret as u64);
    }
    ret
}

// =====================================================================
//  HANDLER LOOKUP
// =====================================================================

pub fn get_ns_handler(syscall_nr: u64) -> Option<SyscallHandler> {
    match syscall_nr {
        // Socket lifecycle
        SYS_SOCKET => Some(ns_socket_handler),
        SYS_BIND => Some(ns_bind_handler),
        SYS_CONNECT => Some(ns_connect_handler),
        SYS_LISTEN => Some(ns_listen_handler),
        SYS_ACCEPT => Some(ns_accept_handler::<SYS_ACCEPT>),
        SYS_ACCEPT4 => Some(ns_accept_handler::<SYS_ACCEPT4>),
        SYS_SHUTDOWN => Some(ns_shutdown_handler),

        // I/O
        SYS_READ => Some(ns_read_handler),
        SYS_WRITE => Some(ns_write_handler),
        SYS_READV => Some(ns_readv_handler),
        SYS_WRITEV => Some(ns_writev_handler),
        SYS_SENDTO => Some(ns_sendto_handler),
        SYS_RECVFROM => Some(ns_recvfrom_handler),
        SYS_SENDMSG => Some(ns_sendmsg_handler),
        SYS_RECVMSG => Some(ns_recvmsg_handler),

        // FD management
        SYS_CLOSE => Some(ns_close_handler),
        SYS_DUP => Some(ns_dup_handler),
        SYS_DUP2 => Some(ns_dup2_handler::<SYS_DUP2>),
        SYS_DUP3 => Some(ns_dup2_handler::<SYS_DUP3>),
        SYS_FCNTL => Some(ns_fcntl_handler),

        // Lifecycle — interpose so we track child cages
        SYS_CLONE => Some(ns_clone_handler::<SYS_CLONE>),
        SYS_CLONE3 => Some(ns_clone_handler::<SYS_CLONE3>),

        _ => None,
    }
}
