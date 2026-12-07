use crate::helpers;
use grate_rs::constants::error::{EBADF, EFAULT, EINVAL, EMFILE, EXDEV};
use grate_rs::constants::fs::{F_DUPFD, F_DUPFD_CLOEXEC, F_SETFD, FD_CLOEXEC, O_CLOEXEC};
use grate_rs::constants::mman::MAP_ANON;
use grate_rs::{
    SyscallHandler, clamp_handler, constants::*, copy_data_between_cages, getcageid,
};

const AT_FDCWD_I64: i64 = -100;

// =====================================================================
//  PATH-BASED SYSCALL HANDLERS
//
//  These handle syscalls where arg1 is a pointer to a path string in the
//  calling cage's memory. The handler reads the path, checks if it starts
//  with the clamped prefix, and either:
//    - Routes to the clamped grates (prefix matches → they handle it)
//    - Passes through to kernel (no match → kernel handles it)
// =====================================================================
macro_rules! define_path_handler {
    ($name:ident, $sysno:expr) => {
        pub extern "C" fn $name(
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

            let matches = helpers::resolve_path_from_cage(arg1cage, arg1, arg1cage)
                .map(|path| helpers::path_matches_prefix(&path))
                .unwrap_or(false);

            helpers::route(matches, arg1cage, $sysno, &args, &arg_cages)
        }
    };
}

define_path_handler!(ns_stat_handler, SYS_XSTAT);
define_path_handler!(ns_lstat_handler, SYS_LSTAT);
define_path_handler!(ns_access_handler, SYS_ACCESS);
define_path_handler!(ns_unlink_handler, SYS_UNLINK);
define_path_handler!(ns_mkdir_handler, SYS_MKDIR);
define_path_handler!(ns_rmdir_handler, SYS_RMDIR);
define_path_handler!(ns_truncate_handler, SYS_TRUNCATE);
define_path_handler!(ns_chmod_handler, SYS_CHMOD);
define_path_handler!(ns_chown_handler, SYS_CHOWN);
define_path_handler!(ns_lchown_handler, SYS_LCHOWN);
define_path_handler!(ns_mknod_handler, SYS_MKNOD);
define_path_handler!(ns_readlink_handler, SYS_READLINK);
define_path_handler!(ns_statfs_handler, SYS_STATFS);

// =====================================================================
//  SPECIAL PATH-BASED HANDLERS
//
//  These still resolve routing off a pathname, but need extra state
//  management beyond the simple define_path_handler! passthrough.
// =====================================================================

fn prepare_at_path_route(
    cage_id: u64,
    dirfd: u64,
    path_ptr: u64,
    path_cage: u64,
    args: &mut [u64; 6],
    dirfd_arg_index: usize,
) -> Result<bool, i32> {
    let is_at_fdcwd = (dirfd as i64) == AT_FDCWD_I64;
    let path = helpers::read_path_from_cage(path_ptr, path_cage).unwrap_or_default();

    if path.starts_with('/') {
        return Ok(helpers::path_matches_prefix(&helpers::normalize_path(
            &path,
        )));
    }

    let mut dirfd_clamped = false;
    if !is_at_fdcwd {
        let fd_entry =
            fdtables::translate_virtual_fd(cage_id, dirfd).map_err(|_| -(EBADF as i32))?;
        dirfd_clamped = fd_entry.perfdinfo != 0;
        if !dirfd_clamped {
            args[dirfd_arg_index] = fd_entry.underfd;
        }
    }

    let should_clamp = if path.is_empty() {
        dirfd_clamped
    } else if is_at_fdcwd {
        helpers::path_matches_prefix(&helpers::resolve_path_for_cage(cage_id, &path))
    } else {
        dirfd_clamped
    };

    Ok(should_clamp)
}

pub extern "C" fn ns_symlink_handler(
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

    let matches = helpers::read_path_from_cage(arg2, arg2cage)
        .map(|path| helpers::path_matches_prefix(&helpers::resolve_path_for_cage(arg1cage, &path)))
        .unwrap_or(false);

    helpers::route(matches, arg1cage, SYS_SYMLINK, &args, &arg_cages)
}

pub extern "C" fn ns_symlinkat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg2, arg3, arg3cage, &mut args, 1) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_SYMLINKAT, &args, &arg_cages)
}

pub extern "C" fn ns_readlinkat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_READLINKAT, &args, &arg_cages)
}

pub extern "C" fn ns_unlinkat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_UNLINKAT, &args, &arg_cages)
}

pub extern "C" fn ns_faccessat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_FACCESSAT, &args, &arg_cages)
}

pub extern "C" fn ns_statx_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_STATX, &args, &arg_cages)
}

pub extern "C" fn ns_fchmodat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_FCHMODAT, &args, &arg_cages)
}

pub extern "C" fn ns_fchownat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_FCHOWNAT, &args, &arg_cages)
}

pub extern "C" fn ns_utimensat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = if arg2 == 0 {
        if (arg1 as i64) == AT_FDCWD_I64 {
            false
        } else {
            match fdtables::translate_virtual_fd(arg1cage, arg1) {
                Ok(entry) => {
                    args[0] = entry.underfd;
                    entry.perfdinfo != 0
                }
                Err(_) => return -(EBADF as i64),
            }
        }
    } else {
        match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
            Ok(v) => v,
            Err(e) => return e as i64,
        }
    };

    helpers::route(should_clamp, arg1cage, SYS_UTIMENSAT, &args, &arg_cages)
}

/// Send a call that names two paths where both of them live.
///
/// The clamped grates and whatever is outside the clamp are two filesystems to the
/// program, and neither can act on a path of the other. A call with one path on each side
/// fails with `EXDEV`, as it does across a mount point.
fn route_two_paths(
    old_clamped: bool,
    new_clamped: bool,
    cage: u64,
    nr: u64,
    args: &[u64; 6],
    arg_cages: &[u64; 6],
) -> i64 {
    if old_clamped != new_clamped {
        return -(EXDEV as i64);
    }
    helpers::route(old_clamped, cage, nr, args, arg_cages)
}

/// `rename(old, new)` and `link(old, new)`.
macro_rules! define_two_path_handler {
    ($name:ident, $sysno:expr) => {
        pub extern "C" fn $name(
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

            let clamped = |ptr: u64, cage: u64| {
                helpers::resolve_path_from_cage(arg1cage, ptr, cage)
                    .map(|path| helpers::path_matches_prefix(&path))
            };
            let (Some(old_clamped), Some(new_clamped)) =
                (clamped(arg1, arg1cage), clamped(arg2, arg2cage))
            else {
                return -(EFAULT as i64);
            };

            route_two_paths(old_clamped, new_clamped, arg1cage, $sysno, &args, &arg_cages)
        }
    };
}

define_two_path_handler!(ns_rename_handler, SYS_RENAME);
define_two_path_handler!(ns_link_handler, SYS_LINK);

/// `renameat(olddirfd, old, newdirfd, new)`, `renameat2(..., flags)` and
/// `linkat(olddirfd, old, newdirfd, new, flags)`.
macro_rules! define_two_path_at_handler {
    ($name:ident, $sysno:expr) => {
        pub extern "C" fn $name(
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
            let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
            let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

            let old_clamped =
                match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
                    Ok(v) => v,
                    Err(e) => return e as i64,
                };
            let new_clamped =
                match prepare_at_path_route(arg1cage, arg3, arg4, arg4cage, &mut args, 2) {
                    Ok(v) => v,
                    Err(e) => return e as i64,
                };

            route_two_paths(old_clamped, new_clamped, arg1cage, $sysno, &args, &arg_cages)
        }
    };
}

define_two_path_at_handler!(ns_renameat_handler, SYS_RENAMEAT);
define_two_path_at_handler!(ns_renameat2_handler, SYS_RENAMEAT2);
define_two_path_at_handler!(ns_linkat_handler, helpers::SYS_LINKAT_NR);

/// `mkdirat(dirfd, path, mode)`.
pub extern "C" fn ns_mkdirat_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let should_clamp = match prepare_at_path_route(arg1cage, arg1, arg2, arg2cage, &mut args, 0) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    helpers::route(should_clamp, arg1cage, SYS_MKDIRAT, &args, &arg_cages)
}

pub extern "C" fn ns_chdir_handler(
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

    let ns_cage = getcageid();
    let mut buf = vec![0u8; 4096];

    match copy_data_between_cages(
        ns_cage,
        arg1cage,
        arg1,
        arg1cage,
        buf.as_mut_ptr() as u64,
        ns_cage,
        4096,
        1,
    ) {
        Ok(_) => {}
        Err(_) => {
            return -14;
        }
    };

    let len = buf.iter().position(|&b| b == 0).unwrap_or(4096);
    let pathstr = match String::from_utf8(buf[..len].to_vec()).ok() {
        Some(v) => v,
        None => {
            return -14;
        }
    };

    let resolved_path: String = helpers::resolve_path_for_cage(arg1cage, &pathstr);

    let matches: bool = helpers::path_matches_prefix(&resolved_path);

    let ret = helpers::route(matches, arg1cage, SYS_CHDIR, &args, &arg_cages);

    if ret == 0 {
        helpers::set_cage_cwd(arg1cage, resolved_path.clone());
    }

    // println!(
    //     "[ns_handlers|chdir] cageid={} path={} resolved_path={} clamped={} routed_to={} ret={}",
    //     arg1cage,
    //     pathstr,
    //     resolved_path,
    //     if matches { "clamped grate" } else { "kernel" },
    //     if nr == SYS_CHDIR { "kernel" } else { "clamped grate" },
    //     ret,
    // );
    ret
}

// =====================================================================
//  FD-BASED SYSCALL HANDLERS
//
//  These handle syscalls where arg1 is a file descriptor. The handler
//  checks fdtables to see if the fd was opened under the clamped prefix
//  (perfdinfo == 1). If so, it routes to the clamped grates. Otherwise it
//  passes through to kernel.
//
//  Some handlers (open, close, dup) also update fdtables as a side effect.
// =====================================================================

macro_rules! fd_route_handler {
    ($name:ident, $sysno:expr) => {
        pub extern "C" fn $name(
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
            let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
            let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

            let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
                Ok(entry) => entry,
                Err(_) => {
                    // println!(
                    //     "[ns_handlers|{}] cageid={} fd={} invalid virtual fd, ret=EBADF",
                    //     stringify!($name),
                    //     arg1cage,
                    //     arg1,
                    // );
                    return -(EBADF as i64);
                }
            };

            let perfdinfo = old_fd_entry.perfdinfo != 0;

            args[0] = old_fd_entry.underfd; // replace virtual fd with underfd for the syscall

            helpers::route(perfdinfo, arg1cage, $sysno, &args, &arg_cages)
        }
    };
}

fd_route_handler!(ns_getdents_handler, SYS_GETDENTS);
fd_route_handler!(ns_read_handler, SYS_READ);
fd_route_handler!(ns_write_handler, SYS_WRITE);
fd_route_handler!(ns_pread_handler, SYS_PREAD);
fd_route_handler!(ns_pwrite_handler, SYS_PWRITE);
fd_route_handler!(ns_preadv_handler, SYS_PREADV);
fd_route_handler!(ns_readv_handler, SYS_READV);
fd_route_handler!(ns_writev_handler, SYS_WRITEV);
fd_route_handler!(ns_pwritev_handler, SYS_PWRITEV);
fd_route_handler!(ns_lseek_handler, SYS_LSEEK);
fd_route_handler!(ns_fstat_handler, SYS_FXSTAT);
fd_route_handler!(ns_ftruncate_handler, SYS_FTRUNCATE);
fd_route_handler!(ns_fchmod_handler, SYS_FCHMOD);
fd_route_handler!(ns_fchdir_handler, SYS_FCHDIR);
fd_route_handler!(ns_fsync_handler, SYS_FSYNC);
fd_route_handler!(ns_fdatasync_handler, SYS_FDATASYNC);
fd_route_handler!(ns_fstatfs_handler, SYS_FSTATFS);
fd_route_handler!(ns_sync_file_range_handler, SYS_SYNC_FILE_RANGE);

// =====================================================================
//  SPECIAL FD-BASED HANDLERS
//
//  These route using fdtables state but also update fdtables or maintain
//  additional namespace-grate state as a side effect.
// =====================================================================

/// open (syscall 2): open a file by path.
///
/// This is both path-based (checks prefix) AND updates fdtables:
/// after a successful open, records the new fd with perfdinfo=1 if the
/// path matched the prefix, or perfdinfo=0 if it didn't.
pub extern "C" fn ns_open_handler(
    cageid: u64,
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

    // Check if the path matches the clamped prefix.
    let matches = helpers::resolve_path_from_cage(arg2cage, arg1, arg1cage)
        .map(|p| helpers::path_matches_prefix(&p))
        .unwrap_or(false);

    // Route to the clamped grates if the prefix matches, otherwise pass through.
    let ret = helpers::route(matches, arg1cage, SYS_OPEN, &args, &arg_cages);

    // On success, record the fd in fdtables with the clamped flag.
    // perfdinfo=1 means "this fd was opened under the clamped prefix."
    if ret >= 0 {
        let clamped = if matches { 1u64 } else { 0 };
        match fdtables::get_unused_virtual_fd(
            arg1cage, 0,          // fdkind (unused)
            ret as u64, // underfd = same (identity mapping)
            false,      // should_cloexec
            clamped,    // perfdinfo: 1=clamped, 0=not
        ) {
            Ok(vfd) => {
                // println!("[ns_handlers|open] cageid={} path={} underfd={} clamped={} virtualfd={}",
                //     arg1cage,
                //     helpers::read_path_from_cage(arg1, arg1cage).unwrap_or_default(),
                //     ret,
                //     if clamped != 0 { "clamped grate" } else { "kernel" },
                //     vfd,
                // );
                return vfd as i64;
            }
            Err(_) => {
                let close_args = [ret as u64, 0, 0, 0, 0, 0];
                let close_cages = [arg1cage, arg1cage, arg1cage, arg1cage, arg1cage, arg1cage];
                let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);
                return -(EMFILE as i64);
            }
        };
    }

    ret
}

/// close (syscall 3): close a file descriptor.
///
/// Routes based on fdtables (is this fd clamped?), then removes the fd
/// from fdtables regardless of the result.
pub extern "C" fn ns_close_handler(
    cageid: u64,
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let mut arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
        Ok(entry) => entry,
        Err(_) => {
            // println!(
            //     "[ns_handlers|close] fd={} invalid virtual fd, ret=EBADF",
            //     arg1,
            // );
            return -(EBADF as i64);
        }
    };

    let is_clamped = old_fd_entry.perfdinfo != 0;

    args[0] = old_fd_entry.underfd; // replace virtual fd with underfd for the syscall

    let ret = helpers::route(is_clamped, arg1cage, SYS_CLOSE, &args, &arg_cages);

    if ret >= 0 {
        let _ = fdtables::close_virtualfd(arg1cage, arg1);
    }

    // println!(
    //     "[ns_handlers|close] cageid={} fd={} underfd={} clamped={} ret={}",
    //     arg1cage,
    //     arg1,
    //     old_fd_entry.underfd,
    //     if is_clamped { "clamped grate" } else { "kernel" },
    //     ret,
    // );
    ret
}

/// mmap (syscall 9): map file or anonymous memory.
///
/// Routing decision is based on arg5, the file descriptor.
/// For MAP_ANONYMOUS / MAP_ANON, fd is ignored and should not trigger fd-based routing.
pub extern "C" fn ns_mmap_handler(
    _cageid: u64,
    arg1: u64, // addr
    arg1cage: u64,
    arg2: u64, // length
    arg2cage: u64,
    arg3: u64, // prot
    arg3cage: u64,
    arg4: u64, // flags
    arg4cage: u64,
    arg5: u64, // fd
    arg5cage: u64,
    arg6: u64, // offset
    arg6cage: u64,
) -> i64 {
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    /*
     * MAP_ANONYMOUS means fd is ignored.
     * Do not route based on fd in that case, because fd may be -1.
     */
    let is_anonymous = (arg4 & MAP_ANON as u64) != 0;

    let mut fd = arg5;
    if !is_anonymous {
        let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, fd) {
            Ok(entry) => entry,
            Err(_) => {
                return -(EBADF as i64);
            }
        };

        let perfdinfo = old_fd_entry.perfdinfo;

        args[4] = old_fd_entry.underfd; // replace virtual fd with underfd for the syscall

        if perfdinfo != 0 {
            let ret = helpers::to_stack(arg1cage, SYS_MMAP, &args, &arg_cages);
            if ret >= 0 {
                helpers::record_clamped_mmap(arg1cage, ret as u64, arg2);
            }
            return ret;
        }
    }

    let ret = helpers::do_syscall(arg1cage, SYS_MMAP, &args, &arg_cages);

    if ret != -1 && !is_anonymous {
        args[4] = fd; // restore original fd in args
    }

    ret
}

/// munmap (syscall 11): unmap memory.
///
/// munmap has no fd argument, so fd-based routing is impossible here.
/// Instead, route if the addr/len overlaps a range previously returned by a
/// clamped mmap. This lets clamped grates such as imfs decrement mmap_refs.
pub extern "C" fn ns_munmap_handler(
    _cageid: u64,
    arg1: u64, // addr
    arg1cage: u64,
    arg2: u64, // length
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

    if helpers::is_clamped_mmap(arg1cage, arg1, arg2) {
        let ret = helpers::to_stack(arg1cage, SYS_MUNMAP, &args, &arg_cages);

        if ret == 0 {
            helpers::remove_clamped_mmap(arg1cage, arg1, arg2);
        }

        return ret;
    }

    helpers::do_syscall(arg1cage, SYS_MUNMAP, &args, &arg_cages)
}

pub extern "C" fn ns_fcntl_handler(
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
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let mut arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
        Ok(entry) => entry,
        Err(_) => {
            // println!(
            //     "[ns_handlers|fcntl] cageid={} fd={} invalid virtual fd, ret=EBADF",
            //     arg1cage,
            //     arg1,
            // );
            return -(EBADF as i64);
        }
    };

    let perfdinfo = old_fd_entry.perfdinfo;

    args[0] = old_fd_entry.underfd; // replace virtual fd with underfd for the syscall

    let ret = helpers::route(perfdinfo != 0, arg1cage, SYS_FCNTL, &args, &arg_cages);

    if ret >= 0 {
        let cmd = arg2;

        if cmd == F_DUPFD as u64 || cmd == F_DUPFD_CLOEXEC as u64 {
            let cloexec = cmd == F_DUPFD_CLOEXEC as u64;

            match fdtables::get_unused_virtual_fd_from_startfd(
                arg1cage, 0, ret as u64, cloexec, perfdinfo, arg3, // startfd
            ) {
                Ok(vfd) => {
                    // println!(
                    //     "[ns_handlers|fcntl] cageid={} cmd={} old_fd={} underfd={} clamped={} new_virtualfd={}",
                    //     arg1cage,
                    //     if cloexec { "F_DUPFD_CLOEXEC" } else { "F_DUPFD" },
                    //     arg1,
                    //     old_fd_entry.underfd,
                    //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
                    //     vfd,
                    // );
                    return vfd as i64;
                }
                Err(_) => return -(EMFILE as i64),
            };
        }
    }

    // println!(
    //     "[ns_handlers|fcntl] cageid={} fd={} underfd={} cmd={} clamped={} routed_to={} ret={}",
    //     arg1cage,
    //     arg1,
    //     old_fd_entry.underfd,
    //     arg2,
    //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
    //     if nr == SYS_FCNTL { "kernel" } else { "clamped grate" },
    //     ret,
    // );

    ret
}

// potential bug: may escape the path isolation. can be handled by checking in the individual namespace grates
pub extern "C" fn ns_fstatat_handler(
    _cageid: u64,
    arg1: u64, // dirfd
    arg1cage: u64,
    arg2: u64, // pathname
    arg2cage: u64,
    arg3: u64, // statbuf
    arg3cage: u64,
    arg4: u64, // flags
    arg4cage: u64,
    arg5: u64,
    arg5cage: u64,
    arg6: u64,
    arg6cage: u64,
) -> i64 {
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    let is_at_fdcwd = (arg1 as i64) == AT_FDCWD_I64;

    let path = helpers::read_path_from_cage(arg2, arg2cage).unwrap_or_default();

    let mut dirfd_clamped = false;

    /*
     * If dirfd is not AT_FDCWD and path is relative/empty, translate virtual
     * dirfd -> underlying kernel fd. Absolute paths ignore dirfd on Linux.
     */
    if !is_at_fdcwd && (path.is_empty() || !path.starts_with('/')) {
        let fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
            Ok(entry) => entry,
            Err(_) => {
                // println!(
                //     "[ns_handlers|fstatat] cageid={} dirfd={} invalid virtual fd, ret=EBADF",
                //     arg1cage,
                //     arg1,
                // );
                return -(EBADF as i64);
            }
        };

        dirfd_clamped = fd_entry.perfdinfo != 0;
        if !dirfd_clamped {
            args[0] = fd_entry.underfd;
        }
    }

    /*
     * Routing decision:
     *
     * - empty path: usually AT_EMPTY_PATH; route by dirfd only.
     * - absolute path: dirfd is ignored, route by absolute path prefix.
     * - AT_FDCWD + relative path: resolve relative to caller cage cwd.
     * - real dirfd + relative path: route by dirfd's clamped status.
     */
    let should_clamp = if path.is_empty() {
        dirfd_clamped
    } else if path.starts_with('/') {
        let resolved = helpers::normalize_path(&path);
        helpers::path_matches_prefix(&resolved)
    } else if is_at_fdcwd {
        helpers::resolve_path_from_cage(arg2cage, arg2, arg2cage)
            .map(|resolved| helpers::path_matches_prefix(&resolved))
            .unwrap_or(false)
    } else {
        dirfd_clamped
    };

    helpers::route(should_clamp, arg1cage, SYS_NEWFSTATAT, &args, &arg_cages)
}

pub extern "C" fn ns_openat_handler(
    cageid: u64,
    arg1: u64, // dirfd
    arg1cage: u64,
    arg2: u64, // pathname
    arg2cage: u64,
    arg3: u64, // flags
    arg3cage: u64,
    arg4: u64, // mode
    arg4cage: u64,
    arg5: u64,
    arg5cage: u64,
    arg6: u64,
    arg6cage: u64,
) -> i64 {
    let mut args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let arg_cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];

    // Linux AT_FDCWD = -100.
    let is_at_fdcwd = (arg1 as i64) == -100;

    let path = helpers::read_path_from_cage(arg2, arg2cage).unwrap_or_default();

    let mut dirfd_clamped = false;

    /*
     * If dirfd is not AT_FDCWD and path is relative, translate virtual fd ->
     * kernel fd. Absolute paths ignore dirfd on Linux.
     */
    if !is_at_fdcwd && !path.starts_with('/') {
        let fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
            Ok(entry) => entry,
            Err(_) => {
                // println!(
                //     "[ns_handlers|fstatat] cageid={} dirfd={} invalid virtual fd, ret=EBADF",
                //     arg1cage,
                //     arg1,
                // );
                return -(EBADF as i64);
            }
        };

        dirfd_clamped = fd_entry.perfdinfo != 0;
        if !dirfd_clamped {
            args[0] = fd_entry.underfd;
        }
    }

    /*
     * Routing decision:
     *
     * 1. If dirfd is clamped, relative openat should route to the clamped grate.
     * 2. If path is absolute or dirfd is AT_FDCWD, resolve by cage cwd and check prefix.
     * 3. Otherwise, if dirfd is not clamped and path is relative, pass through kernel.
     */
    let path_matches = if !path.is_empty() {
        if path.starts_with("/") || is_at_fdcwd {
            helpers::resolve_path_from_cage(arg2cage, arg2, arg1cage)
                .map(|p| helpers::path_matches_prefix(&p))
                .unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };

    let should_clamp = dirfd_clamped || path_matches;

    let ret = helpers::route(should_clamp, arg1cage, SYS_OPENAT, &args, &arg_cages);

    /*
     * On success, record returned kernel fd as a virtual fd.
     * perfdinfo=1 means fd belongs to clamped namespace/grate.
     */
    if ret >= 0 {
        let clamped = if should_clamp { 1u64 } else { 0u64 };

        match fdtables::get_unused_virtual_fd(
            arg1cage, 0,          // fdkind
            ret as u64, // underfd
            false,      // should_cloexec; openat O_CLOEXEC handling not tracked here
            clamped,    // perfdinfo
        ) {
            Ok(vfd) => {
                // println!(
                //     "[ns_handlers|openat] cageid={} dirfd={} path={} underfd={} clamped={} virtualfd={}",
                //     arg1cage,
                //     arg1,
                //     path,
                //     ret,
                //     if clamped != 0 { "clamped grate" } else { "kernel" },
                //     vfd,
                // );
                return vfd as i64;
            }
            Err(_) => {
                // Avoid leaking the kernel fd if we cannot allocate a virtual fd.
                let close_args = [ret as u64, 0, 0, 0, 0, 0];
                let close_cages = [arg1cage, arg1cage, arg1cage, arg1cage, arg1cage, arg1cage];
                let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);

                return -(EMFILE as i64);
            }
        }
    }
    ret
}

/// dup (syscall 32): duplicate fd to the lowest-numbered unused fd.
///
/// It should allocate a fresh virtual fd for the newly duplicated underfd.
pub extern "C" fn ns_dup_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    _arg2: u64,
    _arg2cage: u64,
    _arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
        Ok(entry) => entry,
        Err(_) => {
            return -(EBADF as i64);
        }
    };

    let perfdinfo = old_fd_entry.perfdinfo;

    let dup_args = [old_fd_entry.underfd, 0, 0, 0, 0, 0];
    let dup_cages = [arg1cage; 6];

    let ret = helpers::route(perfdinfo != 0, arg1cage, SYS_DUP, &dup_args, &dup_cages);

    if ret < 0 {
        return ret;
    }

    let new_underfd = ret as u64;

    // Allocate a fresh unused virtual fd for the new underfd.
    match fdtables::get_unused_virtual_fd(arg1cage, 0, new_underfd, false, perfdinfo) {
        Ok(new_virtual_fd) => {
            // println!(
            //     "[ns_handlers|dup] cageid={} old_fd={} underfd={} clamped={} new_underfd={} new_virtual_fd={}",
            //     arg1cage,
            //     arg1,
            //     old_fd_entry.underfd,
            //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
            //     new_underfd,
            //     new_virtual_fd,
            // );
            new_virtual_fd as i64
        }

        Err(errno) => {
            // If fdtable installation fails, close the duplicated underfd
            // to avoid leaking a real fd.
            let close_args = [new_underfd, 0, 0, 0, 0, 0];
            let close_cages = [arg1cage; 6];
            let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);

            -(errno as i64)
        }
    }
}

/// dup2 (syscall 33): duplicate oldfd to the specific guest-visible newfd.
///
/// oldfd = arg1
/// newfd = arg2
///
/// Important:
/// - arg1/arg2 are guest virtual fds.
/// - underlying syscall must operate on underfds.
/// - we should not pass guest newfd directly to kernel/grate dup2.
pub extern "C" fn ns_dup2_handler(
    cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    _arg2cage: u64,
    _arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
        Ok(entry) => entry,
        Err(_) => {
            return -(EBADF as i64);
        }
    };

    let perfdinfo = old_fd_entry.perfdinfo;

    // dup2 special case:
    // If oldfd == newfd, dup2 returns newfd without closing/replacing it.
    if arg1 == arg2 {
        return arg2 as i64;
    }

    // If the target virtual fd already exists, close its underlying fd
    // and remove the virtual fd mapping first.
    //
    // This implements the guest-visible dup2 behavior:
    // newfd is atomically replaced from the guest's perspective.
    if let Ok(new_fd_entry) = fdtables::translate_virtual_fd(arg1cage, arg2) {
        let close_args = [new_fd_entry.underfd, 0, 0, 0, 0, 0];
        let close_cages = [arg1cage; 6];

        let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);
        let _ = fdtables::close_virtualfd(arg1cage, arg2);
    }

    // Duplicate the underlying old fd.
    //
    // We intentionally use SYS_DUP instead of SYS_DUP2 here, because arg2 is
    // a guest virtual fd, not a kernel/grate fd number.
    let dup_args = [old_fd_entry.underfd, 0, 0, 0, 0, 0];
    let dup_cages = [arg1cage; 6];

    let ret = helpers::route(perfdinfo != 0, arg1cage, SYS_DUP, &dup_args, &dup_cages);

    if ret < 0 {
        return ret;
    }

    let new_underfd = ret as u64;

    // Install the newly duplicated underfd at the requested guest virtual fd.
    match fdtables::get_specific_virtual_fd(arg1cage, arg2, 0, new_underfd, false, perfdinfo) {
        Ok(_) => {
            // println!(
            //     "[ns_handlers|dup2] cageid={} old_fd={} underfd={} clamped={} new_underfd={} new_virtual_fd={}",
            //     arg1cage,
            //     arg1,
            //     old_fd_entry.underfd,
            //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
            //     new_underfd,
            //     arg2,
            // );
            arg2 as i64
        }

        Err(errno) => {
            // If fdtable installation fails, close the duplicated underfd
            // to avoid leaking a real fd.
            let close_args = [new_underfd, 0, 0, 0, 0, 0];
            let close_cages = [arg1cage; 6];

            let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);

            // println!(
            //     "[ns_handlers|dup2] cageid={} old_fd={} underfd={} clamped={} new_underfd={} failed to install new_virtual_fd={}, errno={}",
            //     arg1cage,
            //     arg1,
            //     old_fd_entry.underfd,
            //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
            //     new_underfd,
            //     arg2,
            //      errno,
            // );

            -(errno as i64)
        }
    }
}

/// dup3 (syscall 292): duplicate oldfd to the specific guest-visible newfd
/// with flags.
///
/// oldfd = arg1
/// newfd = arg2
/// flags = arg3
///
/// Important:
/// - arg1/arg2 are guest virtual fds.
/// - underlying syscalls must operate on underfds.
/// - do not pass guest newfd directly to kernel/grate dup3.
pub extern "C" fn ns_dup3_handler(
    cageid: u64,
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
    let old_fd_entry = match fdtables::translate_virtual_fd(arg1cage, arg1) {
        Ok(entry) => entry,
        Err(_) => {
            return -(EBADF as i64);
        }
    };

    let perfdinfo = old_fd_entry.perfdinfo;

    // dup3(oldfd, oldfd, flags) returns EINVAL.
    if arg1 == arg2 {
        return -(EINVAL as i64);
    }

    // Linux dup3 only accepts flags == 0 or O_CLOEXEC.
    if arg3 & !(O_CLOEXEC as u64) != 0 {
        return -(EINVAL as i64);
    }

    let cloexec = (arg3 & (O_CLOEXEC as u64)) != 0;

    // If the target virtual fd already exists, close its underlying fd
    // and remove the virtual mapping.
    if let Ok(new_fd_entry) = fdtables::translate_virtual_fd(arg1cage, arg2) {
        let close_args = [new_fd_entry.underfd, 0, 0, 0, 0, 0];
        let close_cages = [arg1cage; 6];

        let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);
        let _ = fdtables::close_virtualfd(arg1cage, arg2);
    }

    // Duplicate old underfd to a fresh real fd.
    //
    // We intentionally use SYS_DUP instead of SYS_DUP3 because arg2 is a
    // guest virtual fd, not an underfd target.
    let dup_args = [old_fd_entry.underfd, 0, 0, 0, 0, 0];
    let dup_cages = [arg1cage; 6];

    let ret = helpers::route(perfdinfo != 0, arg1cage, SYS_DUP, &dup_args, &dup_cages);

    if ret < 0 {
        return ret;
    }

    let new_underfd = ret as u64;

    // If O_CLOEXEC was requested, set FD_CLOEXEC on the newly duplicated underfd
    if cloexec {
        let fcntl_args = [new_underfd, F_SETFD as u64, FD_CLOEXEC as u64, 0, 0, 0];
        let fcntl_cages = [arg1cage; 6];

        let fcntl_ret = helpers::do_syscall(arg1cage, SYS_FCNTL, &fcntl_args, &fcntl_cages);

        if fcntl_ret < 0 {
            let close_args = [new_underfd, 0, 0, 0, 0, 0];
            let close_cages = [arg1cage; 6];

            let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);

            // println!(
            //     "[ns_handlers|dup3] cageid={} old_fd={} underfd={} clamped={} new_underfd={} failed to set CLOEXEC, errno={}",
            //     arg1cage,
            //     arg1,
            //     old_fd_entry.underfd,
            //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
            //     new_underfd,
            //     -fcntl_ret,
            // );

            return fcntl_ret;
        }
    }

    // Install the new underfd at the requested guest virtual fd.
    match fdtables::get_specific_virtual_fd(arg1cage, arg2, 0, new_underfd, cloexec, perfdinfo) {
        Ok(_) => {
            // println!(
            //     "[ns_handlers|dup3] cageid={} old_fd={} underfd={} clamped={} new_underfd={} new_virtual_fd={}",
            //     arg1cage,
            //     arg1,
            //     old_fd_entry.underfd,
            //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
            //     new_underfd,
            //     arg2,
            // );
            arg2 as i64
        }

        Err(errno) => {
            // If fdtable installation fails, close the duplicated underfd
            // to avoid leaking a real fd.
            let close_args = [new_underfd, 0, 0, 0, 0, 0];
            let close_cages = [arg1cage; 6];

            let _ = helpers::do_syscall(arg1cage, SYS_CLOSE, &close_args, &close_cages);

            // println!(
            //     "[ns_handlers|dup3] cageid={} old_fd={} underfd={} clamped={} new_underfd={} failed to install new_virtual_fd={}, errno={}",
            //     arg1cage,
            //     arg1,
            //     old_fd_entry.underfd,
            //     if perfdinfo != 0 { "clamped grate" } else { "kernel" },
            //     new_underfd,
            //     arg2,
            //      errno,
            // );

            -(errno as i64)
        }
    }
}

pub extern "C" fn ns_getcwd_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    _arg2: u64,
    arg2cage: u64,
    _arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let ns_cage = getcageid();

    let cwd = helpers::get_cage_cwd(arg2cage);

    let cwd_bytes = cwd.as_bytes();
    let mut buf = cwd_bytes.to_vec();
    buf.push(0);

    match copy_data_between_cages(
        ns_cage,
        arg1cage,
        buf.as_ptr() as u64,
        ns_cage,
        arg1,
        arg1cage,
        4096,
        1,
    ) {
        Ok(_) => {
            return arg1cage as i64;
        }
        Err(_) => return -14,
    }
}

// =====================================================================
//  HANDLER LOOKUP
//
//  Maps syscall numbers to the handlers the clamp installs on the program.
//  Each is wrapped in clamp_handler!, so the calling cage has its fd table
//  and cwd before the handler looks at them.
// =====================================================================

pub fn get_ns_handler(syscall_nr: u64) -> Option<SyscallHandler> {
    match syscall_nr {
        // Path-based and path-derived
        SYS_OPEN => Some(clamp_handler!(ns_open_handler)),
        SYS_OPENAT => Some(clamp_handler!(ns_openat_handler)),
        SYS_XSTAT => Some(clamp_handler!(ns_stat_handler)),
        SYS_LSTAT => Some(clamp_handler!(ns_lstat_handler)),
        SYS_GETCWD => Some(clamp_handler!(ns_getcwd_handler)),
        SYS_ACCESS => Some(clamp_handler!(ns_access_handler)),
        SYS_UNLINK => Some(clamp_handler!(ns_unlink_handler)),
        SYS_LINK => Some(clamp_handler!(ns_link_handler)),
        helpers::SYS_LINKAT_NR => Some(clamp_handler!(ns_linkat_handler)),
        SYS_MKDIR => Some(clamp_handler!(ns_mkdir_handler)),
        SYS_MKDIRAT => Some(clamp_handler!(ns_mkdirat_handler)),
        SYS_RMDIR => Some(clamp_handler!(ns_rmdir_handler)),
        SYS_RENAME => Some(clamp_handler!(ns_rename_handler)),
        SYS_RENAMEAT => Some(clamp_handler!(ns_renameat_handler)),
        SYS_RENAMEAT2 => Some(clamp_handler!(ns_renameat2_handler)),
        SYS_TRUNCATE => Some(clamp_handler!(ns_truncate_handler)),
        SYS_CHMOD => Some(clamp_handler!(ns_chmod_handler)),
        SYS_CHOWN => Some(clamp_handler!(ns_chown_handler)),
        SYS_LCHOWN => Some(clamp_handler!(ns_lchown_handler)),
        SYS_CHDIR => Some(clamp_handler!(ns_chdir_handler)),
        SYS_MKNOD => Some(clamp_handler!(ns_mknod_handler)),
        SYS_SYMLINK => Some(clamp_handler!(ns_symlink_handler)),
        SYS_SYMLINKAT => Some(clamp_handler!(ns_symlinkat_handler)),
        SYS_READLINK => Some(clamp_handler!(ns_readlink_handler)),
        SYS_UNLINKAT => Some(clamp_handler!(ns_unlinkat_handler)),
        SYS_READLINKAT => Some(clamp_handler!(ns_readlinkat_handler)),
        SYS_STATFS => Some(clamp_handler!(ns_statfs_handler)),
        SYS_GETDENTS => Some(clamp_handler!(ns_getdents_handler)),

        // FD-based
        SYS_READ => Some(clamp_handler!(ns_read_handler)),
        SYS_WRITE => Some(clamp_handler!(ns_write_handler)),
        SYS_CLOSE => Some(clamp_handler!(ns_close_handler)),
        SYS_WRITEV => Some(clamp_handler!(ns_writev_handler)),
        SYS_READV => Some(clamp_handler!(ns_readv_handler)),
        SYS_PREAD => Some(clamp_handler!(ns_pread_handler)),
        SYS_PWRITE => Some(clamp_handler!(ns_pwrite_handler)),
        SYS_PREADV => Some(clamp_handler!(ns_preadv_handler)),
        SYS_PWRITEV => Some(clamp_handler!(ns_pwritev_handler)),
        SYS_LSEEK => Some(clamp_handler!(ns_lseek_handler)),
        SYS_FXSTAT => Some(clamp_handler!(ns_fstat_handler)),
        SYS_NEWFSTATAT => Some(clamp_handler!(ns_fstatat_handler)),
        SYS_STATX => Some(clamp_handler!(ns_statx_handler)),
        SYS_FACCESSAT => Some(clamp_handler!(ns_faccessat_handler)),
        SYS_FCNTL => Some(clamp_handler!(ns_fcntl_handler)),
        SYS_FTRUNCATE => Some(clamp_handler!(ns_ftruncate_handler)),
        SYS_FCHMOD => Some(clamp_handler!(ns_fchmod_handler)),
        SYS_FCHMODAT => Some(clamp_handler!(ns_fchmodat_handler)),
        SYS_FCHOWNAT => Some(clamp_handler!(ns_fchownat_handler)),
        SYS_FCHDIR => Some(clamp_handler!(ns_fchdir_handler)),
        SYS_UTIMENSAT => Some(clamp_handler!(ns_utimensat_handler)),
        SYS_FSYNC => Some(clamp_handler!(ns_fsync_handler)),
        SYS_FDATASYNC => Some(clamp_handler!(ns_fdatasync_handler)),
        SYS_FSTATFS => Some(clamp_handler!(ns_fstatfs_handler)),
        SYS_SYNC_FILE_RANGE => Some(clamp_handler!(ns_sync_file_range_handler)),
        SYS_MMAP => Some(clamp_handler!(ns_mmap_handler)),
        SYS_MUNMAP => Some(clamp_handler!(ns_munmap_handler)),

        // FD-based with fd-tracking side effects
        SYS_DUP => Some(clamp_handler!(ns_dup_handler)),
        SYS_DUP2 => Some(clamp_handler!(ns_dup2_handler)),
        SYS_DUP3 => Some(clamp_handler!(ns_dup3_handler)),

        _ => None,
    }
}
