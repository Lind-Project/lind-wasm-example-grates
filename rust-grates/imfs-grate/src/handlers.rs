//! Syscall handler functions for the IMFS grate.
//!
//! Each handler is an extern "C" function with the standard grate signature.
//! Handlers that deal with path arguments copy the path from cage memory
//! using copy_data_between_cages. Handlers that deal with buffers (read/write)
//! copy data to/from the cage similarly.

use grate_rs::constants::*;
use grate_rs::ffi::{iovec, stat};
use crate::cageid::getcageid;
use grate_rs::{GrateError, copy_data_between_cages, is_thread_clone, make_threei_call};

use crate::imfs;

const MAX_PATH_LEN: usize = 256;
const IOV_MAX: usize = 1024;
const LIND_AT_EMPTY_PATH: i32 = 0x1000;
const LIND_AT_SYMLINK_NOFOLLOW: i32 = 0x100;

fn with_imfs_i64(operation: impl FnOnce(&mut imfs::ImfsState) -> i32) -> i64 {
    imfs::with_imfs(operation) as i64
}

/// Copy a null-terminated path string from a cage's address space into a local buffer.
fn copy_path_from_cage(path_ptr: u64, path_cage: u64) -> Option<String> {
    let this_cage = getcageid();
    let mut buf = vec![0u8; MAX_PATH_LEN];

    // copytype=1 means strncpy (stops at null terminator).
    match copy_data_between_cages(
        this_cage,
        path_cage,
        path_ptr,
        path_cage,
        buf.as_mut_ptr() as u64,
        this_cage,
        MAX_PATH_LEN as u64,
        1,
    ) {
        Ok(_) => {}
        Err(_) => return None,
    }

    let len = buf.iter().position(|&b| b == 0).unwrap_or(MAX_PATH_LEN);
    String::from_utf8(buf[..len].to_vec()).ok()
}

/// Copy `len` bytes at `ptr` in `cage` into a local buffer. Copy errors are
/// ignored, as the stdio passthrough always did.
fn copy_buf_from_cage(ptr: u64, cage: u64, len: usize) -> Vec<u8> {
    let this_cage = getcageid();
    let mut buf = vec![0u8; len];
    let _ = copy_data_between_cages(
        this_cage,
        cage,
        ptr,
        cage,
        buf.as_mut_ptr() as u64,
        this_cage,
        len as u64,
        0,
    );
    buf
}

fn copy_iovecs_from_cage(iov_ptr: u64, iov_cage: u64, iovcnt: usize) -> Result<Vec<iovec>, i32> {
    if iovcnt > IOV_MAX {
        return Err(-22); // EINVAL
    }

    let this_cage = getcageid();
    let mut iovecs = vec![iovec::default(); iovcnt];
    let bytes = iovcnt
        .checked_mul(std::mem::size_of::<iovec>())
        .ok_or(-22)?;

    match copy_data_between_cages(
        this_cage,
        iov_cage,
        iov_ptr,
        iov_cage,
        iovecs.as_mut_ptr() as u64,
        this_cage,
        bytes as u64,
        0,
    ) {
        Ok(_) => Ok(iovecs),
        Err(_) => Err(-14), // EFAULT
    }
}

fn total_iovec_len(iovecs: &[iovec]) -> Result<usize, i32> {
    iovecs.iter().try_fold(0usize, |acc, iov| {
        let len = usize::try_from(iov.iov_len).map_err(|_| -22)?;
        acc.checked_add(len).ok_or(-22)
    })
}

pub extern "C" fn enosys_handler(
    _cageid: u64,
    _arg1: u64,
    _arg1cage: u64,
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
    -38 // ENOSYS
}

// =====================================================================
//  open (syscall 2)
//
//  arg1 = pathname ptr, arg1cage = cage that owns the path
//  arg2 = flags, arg3 = mode
// =====================================================================

pub extern "C" fn open_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    // This represents the calling cage, i.e. the cage that initially called open. Since arg1,
    // arg1cage represents a path pointer, it might represent the cageid of a transient grate
    // that modified this pointer.
    //
    // We therefore use arg2cage since that represents the `flag` which is an integer and won't be
    // translated.
    let cage_id = arg2cage;

    // Copy the pathname from the cage's memory.
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14, // EFAULT
    };

    let flags = arg2 as i32;
    let mode = arg3 as u32;

    with_imfs_i64(|state| state.open(cage_id, &pathname, flags, mode))
}

pub extern "C" fn openat_handler(
    _cageid: u64,
    arg1: u64,
    _arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg3cage;
    let dirfd = arg1 as i32;

    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14, // EFAULT
    };

    let flags = arg3 as i32;
    let mode = arg4 as u32;

    with_imfs_i64(|state| state.openat(cage_id, dirfd, &pathname, flags, mode))
}

pub extern "C" fn getcwd_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    if arg1 == 0 {
        return -14; // EFAULT
    }

    let cwd = match imfs::with_imfs(|state| state.getcwd(arg2cage)) {
        Ok(cwd) => cwd,
        Err(e) => return e as i64,
    };

    let mut buf = cwd.into_bytes();
    buf.push(0);

    if buf.len() > arg2 as usize {
        return -34; // ERANGE
    }

    let this_cage = getcageid();
    match copy_data_between_cages(
        this_cage,
        arg1cage,
        buf.as_ptr() as u64,
        this_cage,
        arg1,
        arg1cage,
        buf.len() as u64,
        0,
    ) {
        Ok(_) => buf.len() as i64,
        Err(_) => -14,
    }
}

pub extern "C" fn access_handler(
    _cageid: u64,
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
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.access(arg1cage, &pathname, arg2 as i32))
}

pub extern "C" fn faccessat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.accessat(arg1cage, arg1 as i32, &pathname, arg3 as i32))
}

// =====================================================================
//  close (syscall 3)
//
//  arg1 = fd, arg1cage = cage_id
// =====================================================================

pub extern "C" fn close_handler(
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
    with_imfs_i64(|state| state.close(arg1cage, arg1))
}

pub extern "C" fn dup_handler(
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
    with_imfs_i64(|state| state.dup(arg1cage, arg1))
}

pub extern "C" fn dup2_handler(
    _cageid: u64,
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
    with_imfs_i64(|state| state.dup2(arg1cage, arg1, arg2, false))
}

pub extern "C" fn dup3_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    _arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    if arg1 == arg2 {
        return -22;
    }

    let cloexec = (arg3 as i32 & grate_rs::constants::fs::O_CLOEXEC) != 0;
    with_imfs_i64(|state| state.dup2(arg1cage, arg1, arg2, cloexec))
}

// =====================================================================
//  read (syscall 0)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = buf ptr, arg2cage = cage that owns the buffer
//  arg3 = count
// =====================================================================

pub extern "C" fn read_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let count = arg3 as usize;

    if arg2 == 0 && count > 0 {
        return -14; // EFAULT
    }

    // Host standard streams (and anything dup'd from them) read from the real fd.
    if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        let this_cage = getcageid();
        let mut buf = vec![0u8; count];
        let ret = unsafe { libc::read(hfd, buf.as_mut_ptr() as *mut _, count) as i64 };
        if ret > 0 {
            let _ = copy_data_between_cages(
                this_cage,
                arg2cage,
                buf.as_ptr() as u64,
                this_cage,
                arg2,
                arg2cage,
                ret as u64,
                0, // copytype=0 means raw memcpy
            );
        }
        return ret;
    }

    // Copy file data straight into the cage's buffer.
    let buf = imfs::CageBuf {
        addr: arg2,
        cage: arg2cage,
        len: count,
    };
    with_imfs_i64(|state| state.read_to_cage(cage_id, fd, buf))
}

// =====================================================================
//  write (syscall 1)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = buf ptr, arg2cage = cage that owns the buffer
//  arg3 = count
// =====================================================================

pub extern "C" fn write_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let count = arg3 as usize;

    // Host standard streams (and anything dup'd from them) pass through to the real fd.
    // A std fd that bash redirected to an IMFS file resolves to that file instead.
    if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        let buf = copy_buf_from_cage(arg2, arg2cage, count);
        unsafe {
            let ret = libc::write(hfd, buf.as_ptr() as *const _, count);
            return ret as i64;
        }
    }

    // Copy the cage's data straight into the file.
    let buf = imfs::CageBuf {
        addr: arg2,
        cage: arg2cage,
        len: count,
    };
    with_imfs_i64(|state| state.write_from_cage(cage_id, fd, buf))
}

// =====================================================================
//  lseek (syscall 8)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = offset, arg3 = whence
// =====================================================================

pub extern "C" fn lseek_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    _arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let offset = arg2 as i64;
    let whence = arg3 as i32;

    with_imfs_i64(|state| state.lseek(arg1cage, arg1, offset, whence))
}

// =====================================================================
//  fcntl (syscall 72)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = op, arg3 = arg
// =====================================================================

pub extern "C" fn fcntl_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    _arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let op = arg2 as i32;
    let arg = arg3 as i32;

    with_imfs_i64(|state| state.fcntl(arg1cage, arg1, op, arg))
}

// =====================================================================
//  getdents (syscall 78)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = dirent buffer ptr, arg2cage = cage that owns the buffer
//  arg3 = count
// =====================================================================

pub extern "C" fn getdents_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let count = arg3 as usize;
    let this_cage = getcageid();
    let mut buf = vec![0u8; count];

    let ret = with_imfs_i64(|state| state.getdents(cage_id, fd, &mut buf));

    if ret > 0 && arg2 != 0 {
        let _ = copy_data_between_cages(
            this_cage,
            arg2cage,
            buf.as_ptr() as u64,
            this_cage,
            arg2,
            arg2cage,
            ret as u64,
            0,
        );
    }

    ret
}

// =====================================================================
//  fstat / fxstat (syscall 5)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = stat buffer ptr, arg2cage = cage that owns the buffer
// =====================================================================

pub extern "C" fn chmod_handler(
    _cageid: u64,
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
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14, // EFAULT
    };

    let mode = arg2 as u32;

    with_imfs_i64(|state| state.chmod(arg1cage, &pathname, mode))
}

pub extern "C" fn fchmodat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let supported_flags = LIND_AT_SYMLINK_NOFOLLOW | LIND_AT_EMPTY_PATH;
    if (arg4 as i32) & !supported_flags != 0 {
        return -22;
    }

    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.chmodat(arg1cage, arg1 as i32, &pathname, arg3 as u32))
}

pub extern "C" fn chown_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    _arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.chown(arg1cage, &pathname, arg2 as u32, arg3 as u32))
}

pub extern "C" fn lchown_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    _arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.lchown(arg1cage, &pathname, arg2 as u32, arg3 as u32))
}

pub extern "C" fn fchownat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let supported_flags = LIND_AT_SYMLINK_NOFOLLOW | LIND_AT_EMPTY_PATH;
    if (arg5 as i32) & !supported_flags != 0 {
        return -22;
    }

    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| {
        state.chownat(
            arg1cage,
            arg1 as i32,
            &pathname,
            arg3 as u32,
            arg4 as u32,
            arg5 as i32,
        )
    })
}

pub extern "C" fn truncate_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14, // EFAULT
    };

    with_imfs_i64(|state| state.truncate(arg2cage, &pathname, arg2 as i64))
}

pub extern "C" fn ftruncate_handler(
    _cageid: u64,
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
    with_imfs_i64(|state| state.ftruncate(arg1cage, arg1, arg2 as i64))
}

pub extern "C" fn stat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    if arg2 == 0 {
        return -14;
    }

    let mut statbuf = stat::default();

    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let ret = with_imfs_i64(|state| state.stat(arg1cage, &pathname, &mut statbuf));

    if ret < 0 {
        return ret;
    }

    let this_cage = getcageid();
    let _ = copy_data_between_cages(
        this_cage,
        arg2cage,
        &statbuf as *const stat as u64,
        this_cage,
        arg2,
        arg2cage,
        std::mem::size_of::<stat>() as u64,
        0,
    );

    ret
}

pub extern "C" fn lstat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    if arg2 == 0 {
        return -14;
    }

    let mut statbuf = stat::default();

    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let ret = with_imfs_i64(|state| state.lstat(arg1cage, &pathname, &mut statbuf));

    if ret < 0 {
        return ret;
    }

    let this_cage = getcageid();
    let _ = copy_data_between_cages(
        this_cage,
        arg2cage,
        &statbuf as *const stat as u64,
        this_cage,
        arg2,
        arg2cage,
        std::mem::size_of::<stat>() as u64,
        0,
    );

    ret
}

pub extern "C" fn fstatat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    if arg3 == 0 {
        return -14;
    }

    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    let mut statbuf = stat::default();
    let ret = with_imfs_i64(|state| {
        state.statat(arg1cage, arg1 as i32, &pathname, &mut statbuf, arg4 as i32)
    });

    if ret < 0 {
        return ret;
    }

    let this_cage = getcageid();
    let _ = copy_data_between_cages(
        this_cage,
        arg3cage,
        &statbuf as *const stat as u64,
        this_cage,
        arg3,
        arg3cage,
        std::mem::size_of::<stat>() as u64,
        0,
    );

    ret
}

pub extern "C" fn fstat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    if arg2 == 0 {
        return -14; // EFAULT
    }

    let mut statbuf = stat::default();
    let ret = with_imfs_i64(|state| state.fstat(arg1cage, arg1, &mut statbuf));

    if ret < 0 {
        return ret;
    }

    let this_cage = getcageid();
    let _ = copy_data_between_cages(
        this_cage,
        arg2cage,
        &statbuf as *const stat as u64,
        this_cage,
        arg2,
        arg2cage,
        std::mem::size_of::<stat>() as u64,
        0,
    );

    ret
}

pub extern "C" fn statfs_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    if arg2 == 0 {
        return -14; // EFAULT
    }

    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let mut statbuf = imfs::FsData::default();
    let ret = with_imfs_i64(|state| state.statfs(arg1cage, &pathname, &mut statbuf));

    if ret < 0 {
        return ret;
    }

    let this_cage = getcageid();
    let _ = copy_data_between_cages(
        this_cage,
        arg2cage,
        &statbuf as *const imfs::FsData as u64,
        this_cage,
        arg2,
        arg2cage,
        std::mem::size_of::<imfs::FsData>() as u64,
        0,
    );

    ret
}

pub extern "C" fn fstatfs_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    if arg2 == 0 {
        return -14; // EFAULT
    }

    let mut statbuf = imfs::FsData::default();
    let ret = with_imfs_i64(|state| state.fstatfs(arg1cage, arg1, &mut statbuf));

    if ret < 0 {
        return ret;
    }

    let this_cage = getcageid();
    let _ = copy_data_between_cages(
        this_cage,
        arg2cage,
        &statbuf as *const imfs::FsData as u64,
        this_cage,
        arg2,
        arg2cage,
        std::mem::size_of::<imfs::FsData>() as u64,
        0,
    );

    ret
}

// =====================================================================
//  unlink (syscall 87)
//
//  arg1 = pathname ptr, arg1cage = cage_id
// =====================================================================

pub extern "C" fn unlink_handler(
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
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.unlink(arg1cage, &pathname))
}

pub extern "C" fn unlinkat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.unlinkat(arg1cage, arg1 as i32, &pathname, arg3 as i32))
}

pub extern "C" fn link_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    let oldpath = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let newpath = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.link(arg1cage, &oldpath, &newpath))
}

pub extern "C" fn linkat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    arg4cage: u64,
    arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let oldpath = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    let newpath = match copy_path_from_cage(arg4, arg4cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| {
        state.linkat(
            arg1cage,
            arg1 as i32,
            &oldpath,
            arg3 as i32,
            &newpath,
            arg5 as i32,
        )
    })
}

pub extern "C" fn symlink_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    let target = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let linkpath = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.symlink(arg2cage, &target, &linkpath))
}

pub extern "C" fn symlinkat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let target = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let linkpath = match copy_path_from_cage(arg3, arg3cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.symlinkat(arg2cage, &target, arg2 as i32, &linkpath))
}

fn copy_readlink_target_to_cage(target: String, buf: u64, buf_cage: u64, bufsiz: u64) -> i64 {
    if buf == 0 {
        return -14;
    }

    let copy_len = std::cmp::min(target.len(), bufsiz as usize);
    if copy_len == 0 {
        return 0;
    }

    let this_cage = getcageid();
    match copy_data_between_cages(
        this_cage,
        buf_cage,
        target.as_ptr() as u64,
        this_cage,
        buf,
        buf_cage,
        copy_len as u64,
        0,
    ) {
        Ok(_) => copy_len as i64,
        Err(_) => -14,
    }
}

pub extern "C" fn readlink_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let target = match imfs::with_imfs(|state| state.readlink(arg1cage, &pathname)) {
        Ok(target) => target,
        Err(e) => return e as i64,
    };

    copy_readlink_target_to_cage(target, arg2, arg2cage, arg3)
}

pub extern "C" fn readlinkat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let pathname = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    let target = match imfs::with_imfs(|state| state.readlinkat(arg1cage, arg1 as i32, &pathname)) {
        Ok(target) => target,
        Err(e) => return e as i64,
    };

    copy_readlink_target_to_cage(target, arg3, arg3cage, arg4)
}

pub extern "C" fn rename_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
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
    let oldpath = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    let newpath = match copy_path_from_cage(arg2, arg2cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.rename(arg1cage, &oldpath, &newpath))
}

fn renameat_impl(
    olddirfd: u64,
    oldpath_ptr: u64,
    oldpath_cage: u64,
    newdirfd: u64,
    newpath_ptr: u64,
    newpath_cage: u64,
    cage_id: u64,
) -> i64 {
    let oldpath = match copy_path_from_cage(oldpath_ptr, oldpath_cage) {
        Some(p) => p,
        None => return -14,
    };

    let newpath = match copy_path_from_cage(newpath_ptr, newpath_cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| {
        state.renameat(
            cage_id,
            olddirfd as i32,
            &oldpath,
            newdirfd as i32,
            &newpath,
        )
    })
}

pub extern "C" fn renameat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    renameat_impl(arg1, arg2, arg2cage, arg3, arg4, arg4cage, arg1cage)
}

pub extern "C" fn renameat2_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    arg4cage: u64,
    arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    if arg5 != 0 {
        return -22;
    }

    renameat_impl(arg1, arg2, arg2cage, arg3, arg4, arg4cage, arg1cage)
}

// =====================================================================
//  pread (syscall 17)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = buf ptr, arg2cage = buf cage
//  arg3 = count, arg4 = offset
// =====================================================================

pub extern "C" fn pread_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let count = arg3 as usize;
    let offset = arg4 as i64;

    if arg2 == 0 && count > 0 {
        return -14; // EFAULT
    }

    let buf = imfs::CageBuf {
        addr: arg2,
        cage: arg2cage,
        len: count,
    };
    with_imfs_i64(|state| state.pread_to_cage(cage_id, fd, buf, offset))
}

// =====================================================================
//  pwrite (syscall 18)
//
//  arg1 = fd, arg1cage = cage_id
//  arg2 = buf ptr, arg2cage = buf cage
//  arg3 = count, arg4 = offset
// =====================================================================

pub extern "C" fn pwrite_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let count = arg3 as usize;
    let offset = arg4 as i64;

    if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        let buf = copy_buf_from_cage(arg2, arg2cage, count);
        unsafe {
            let ret = libc::pwrite(hfd, buf.as_ptr() as *const _, count, offset);
            return ret as i64;
        }
    }

    let buf = imfs::CageBuf {
        addr: arg2,
        cage: arg2cage,
        len: count,
    };
    with_imfs_i64(|state| state.pwrite_from_cage(cage_id, fd, buf, offset))
}

pub extern "C" fn readv_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let iovecs = match copy_iovecs_from_cage(arg2, arg2cage, arg3 as usize) {
        Ok(iovecs) => iovecs,
        Err(e) => return e as i64,
    };

    let total_len = match total_iovec_len(&iovecs) {
        Ok(len) => len,
        Err(e) => return e as i64,
    };

    let this_cage = getcageid();
    let mut buf = vec![0u8; total_len];
    let ret = if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        unsafe { libc::read(hfd, buf.as_mut_ptr() as *mut _, total_len) as i64 }
    } else {
        with_imfs_i64(|state| state.read(cage_id, fd, &mut buf))
    };

    if ret <= 0 {
        return ret;
    }

    let mut copied = 0usize;
    let total_read = ret as usize;
    for iov in &iovecs {
        if copied >= total_read {
            break;
        }
        let len = match usize::try_from(iov.iov_len) {
            Ok(len) => len,
            Err(_) => return -22,
        };
        let chunk_len = (total_read - copied).min(len);
        if chunk_len == 0 {
            continue;
        }
        if copy_data_between_cages(
            this_cage,
            arg2cage,
            buf[copied..copied + chunk_len].as_ptr() as u64,
            this_cage,
            iov.iov_base,
            arg2cage,
            chunk_len as u64,
            0,
        )
        .is_err()
        {
            return -14;
        }
        copied += chunk_len;
    }

    ret
}

pub extern "C" fn writev_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let iovecs = match copy_iovecs_from_cage(arg2, arg2cage, arg3 as usize) {
        Ok(iovecs) => iovecs,
        Err(e) => return e as i64,
    };

    let total_len = match total_iovec_len(&iovecs) {
        Ok(len) => len,
        Err(e) => return e as i64,
    };

    let this_cage = getcageid();
    let mut buf = Vec::with_capacity(total_len);
    for iov in &iovecs {
        let len = match usize::try_from(iov.iov_len) {
            Ok(len) => len,
            Err(_) => return -22,
        };
        if len == 0 {
            continue;
        }

        let start = buf.len();
        buf.resize(start + len, 0);
        if copy_data_between_cages(
            this_cage,
            arg2cage,
            iov.iov_base,
            arg2cage,
            buf[start..start + len].as_mut_ptr() as u64,
            this_cage,
            len as u64,
            0,
        )
        .is_err()
        {
            return -14;
        }
    }

    if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        unsafe { libc::write(hfd, buf.as_ptr() as *const _, buf.len()) as i64 }
    } else {
        with_imfs_i64(|state| state.write(cage_id, fd, &buf))
    }
}

pub extern "C" fn preadv_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let offset = arg4 as i64;
    let iovecs = match copy_iovecs_from_cage(arg2, arg2cage, arg3 as usize) {
        Ok(iovecs) => iovecs,
        Err(e) => return e as i64,
    };

    let total_len = match total_iovec_len(&iovecs) {
        Ok(len) => len,
        Err(e) => return e as i64,
    };

    let this_cage = getcageid();
    let mut buf = vec![0u8; total_len];
    let ret = if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        unsafe { libc::pread(hfd, buf.as_mut_ptr() as *mut _, total_len, offset) as i64 }
    } else {
        with_imfs_i64(|state| state.pread(cage_id, fd, &mut buf, offset))
    };

    if ret <= 0 {
        return ret;
    }

    let mut copied = 0usize;
    let total_read = ret as usize;
    for iov in &iovecs {
        if copied >= total_read {
            break;
        }
        let len = match usize::try_from(iov.iov_len) {
            Ok(len) => len,
            Err(_) => return -22,
        };
        let chunk_len = (total_read - copied).min(len);
        if chunk_len == 0 {
            continue;
        }
        if copy_data_between_cages(
            this_cage,
            arg2cage,
            buf[copied..copied + chunk_len].as_ptr() as u64,
            this_cage,
            iov.iov_base,
            arg2cage,
            chunk_len as u64,
            0,
        )
        .is_err()
        {
            return -14;
        }
        copied += chunk_len;
    }

    ret
}

pub extern "C" fn pwritev_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let cage_id = arg1cage;
    let fd = arg1;
    let offset = arg4 as i64;
    let iovecs = match copy_iovecs_from_cage(arg2, arg2cage, arg3 as usize) {
        Ok(iovecs) => iovecs,
        Err(e) => return e as i64,
    };

    let total_len = match total_iovec_len(&iovecs) {
        Ok(len) => len,
        Err(e) => return e as i64,
    };

    let this_cage = getcageid();
    let mut buf = Vec::with_capacity(total_len);
    for iov in &iovecs {
        let len = match usize::try_from(iov.iov_len) {
            Ok(len) => len,
            Err(_) => return -22,
        };
        if len == 0 {
            continue;
        }

        let start = buf.len();
        buf.resize(start + len, 0);
        if copy_data_between_cages(
            this_cage,
            arg2cage,
            iov.iov_base,
            arg2cage,
            buf[start..start + len].as_mut_ptr() as u64,
            this_cage,
            len as u64,
            0,
        )
        .is_err()
        {
            return -14;
        }
    }

    if let Some(hfd) = imfs::with_imfs(|state| state.host_std_fd(cage_id, fd)) {
        unsafe { libc::pwrite(hfd, buf.as_ptr() as *const _, buf.len(), offset) as i64 }
    } else {
        with_imfs_i64(|state| state.pwrite(cage_id, fd, &buf, offset))
    }
}

pub extern "C" fn chdir_handler(
    _cageid: u64,
    path: u64,
    path_cage: u64,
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
    let pathname = match copy_path_from_cage(path, path_cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|s| s.chdir(arg2cage, &pathname))
}

pub extern "C" fn fchdir_handler(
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
    let fd = arg1;
    let cage_id = arg1cage;

    with_imfs_i64(|state| state.fchdir(cage_id, fd))
}

// =====================================================================
//  mkdir (syscall 83)
// =====================================================================

pub extern "C" fn rmdir_handler(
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
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.rmdir(arg1cage, &pathname))
}

pub extern "C" fn mkdir_handler(
    _cageid: u64,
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
    // Copy the pathname from the cage's memory.
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14, // EFAULT
    };

    let mode = arg2 as u32;

    with_imfs_i64(|state| state.mkdir(arg1cage, &pathname, mode))
}

pub extern "C" fn mknod_handler(
    _cageid: u64,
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
    let pathname = match copy_path_from_cage(arg1, arg1cage) {
        Some(p) => p,
        None => return -14,
    };

    with_imfs_i64(|state| state.mknod(arg1cage, &pathname, arg2 as u32))
}

pub extern "C" fn fsync_handler(
    _cageid: u64,
    _arg1: u64,
    _arg1cage: u64,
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
    0
}

pub extern "C" fn sync_file_range_handler(
    _cageid: u64,
    _arg1: u64,
    _arg1cage: u64,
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
    0
}

pub extern "C" fn fchmod_handler(
    _cageid: u64,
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
    with_imfs_i64(|state| state.fchmod(arg1cage, arg1, arg2 as u32))
}

pub extern "C" fn utimensat_handler(
    _cageid: u64,
    arg1: u64,
    arg1cage: u64,
    arg2: u64,
    arg2cage: u64,
    _arg3: u64,
    _arg3cage: u64,
    arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    if arg4 != 0 {
        return -22;
    }

    let pathname = if arg2 == 0 {
        None
    } else {
        match copy_path_from_cage(arg2, arg2cage) {
            Some(p) => Some(p),
            None => return -14,
        }
    };

    with_imfs_i64(|state| state.utimensat(arg1cage, arg1 as i32, pathname.as_deref()))
}

// =====================================================================
//  fork (syscall 57)
//
//  Forward the fork, then clone the fdtables and offset state for the
//  new child cage so it inherits the parent's open fds.
// =====================================================================

/// clone3. Since lind-wasm #1434 fork arrives as this number instead of SYS_CLONE (56).
pub const SYS_CLONE3: u64 = 435;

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
    let this_cage = getcageid();

    // Forward the fork to the runtime.
    let ret = match make_threei_call(
        NR as u32, // SYS_CLONE or SYS_CLONE3, whichever the fork arrived as.
        0,
        this_cage,
        arg1cage,
        arg1,
        arg1cage,
        arg2,
        arg2cage,
        arg3,
        arg3cage,
        arg4,
        arg4cage,
        arg5,
        arg5cage,
        arg6,
        arg6cage,
        0,
    ) {
        Ok(r) => r,
        Err(_) => return -1,
    };

    let child_cage_id = ret as u64;

    if !is_thread_clone(arg1, arg1cage) {
        // Clone the fdtables for the child — inherits all open fds.
        let _ = fdtables::copy_fdtable_for_cage(arg1cage, child_cage_id);

        imfs::with_imfs(|state| {
            state.fork(arg1cage, child_cage_id);
        });
    }

    child_cage_id as i64
}

// =====================================================================
//  exec (syscall 59)
//
//  Close all fds that have the cloexec flag set (via fdtables), then
//  forward the exec to the runtime.
// =====================================================================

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
    let cage_id = arg1cage;
    let this_cage = getcageid();

    // Interposing on exec also interposes on the very first exec that launches the first child cage.
    // Since cages are registered to fdtables only on fork, the first cageid won't be registered.
    // Do that here.
    match fdtables::check_cage_exists(cage_id) {
        false => fdtables::init_empty_cage(cage_id),
        true => {}
    };

    // Close all fds with O_CLOEXEC set. fdtables handles this —
    // it calls the registered close handlers for each closed fd.
    fdtables::empty_fds_for_exec(cage_id);

    // Make sure fds 0..3 exist after exec. `empty_fds_for_exec` keeps non-cloexec
    // entries, so an inherited (possibly redirected) std fd survives as-is; only a
    // missing one is re-pointed at the host stream.
    for fd in 0..3 {
        if fdtables::translate_virtual_fd(cage_id, fd).is_err() {
            imfs::with_imfs(|s| s.register_host_std(cage_id, fd));
        }
    }

    // Forward the exec to the runtime.
    match make_threei_call(
        SYS_EXEC as u32,
        0,
        this_cage,
        arg1cage,
        arg1,
        arg1cage,
        arg2,
        arg2cage,
        arg3,
        arg3cage,
        arg4,
        arg4cage,
        arg5,
        arg5cage,
        arg6,
        arg6cage,
        0,
    ) {
        Ok(r) => r,
        // Preserve the negative errno the runtime returned. Collapsing every
        // failure to -1 makes glibc report EPERM, which hides the real reason
        // exec failed (e.g. -ENOENT for a missing exec image).
        Err(GrateError::MakeSyscallError(e)) => e,
        Err(_) => -1,
    }
}
