//! 3i handlers for fs-event-clamp.
//!
//! Lifecycle handlers (exec, clone, exit, register_handler) are installed on the clamp's child
//! and are inherited by everything forked from it. Clamped grates that interpose on these calls
//! forward them through their own (inherited) handler tables, so they still reach us.

use grate_rs::constants::error::EFAULT;
use grate_rs::constants::fs::{O_DIRECTORY, S_IFDIR};
use grate_rs::constants::lind::GRATE_MEMORY_FLAG;
use grate_rs::constants::*;
use grate_rs::ffi::stat;
use grate_rs::{
    GrateError, SyscallHandler, copy_data_between_cages, copy_handler_table_to_cage,
    is_thread_clone, make_threei_call, register_handler,
};

use crate::path::{self, Links};
use crate::state::{self, HandlerSet};

const MAX_PATH_LEN: usize = 4096;

const AT_FDCWD: i32 = -100;
const O_NOFOLLOW: i32 = 0o400000;
/// `O_TMPFILE` as programs pass it: the flag itself together with `O_DIRECTORY`.
const O_TMPFILE: i32 = 0o20000000 | O_DIRECTORY;
const S_IFMT: u32 = 0o170000;

/// Some lind-wasm glibc builds issue fork as clone3 instead of clone; both take a `clone_args`
/// pointer in arg1.
pub const SYS_CLONE3: u64 = 435;

/// Forward a syscall through the clamp's own handler table (i.e. to the grates outside of it).
fn do_syscall(calling_cage: u64, nr: u64, args: &[u64; 6], cages: &[u64; 6]) -> i64 {
    match make_threei_call(
        nr as u32,
        0,
        state::ns_cage(),
        calling_cage,
        args[0],
        cages[0],
        args[1],
        cages[1],
        args[2],
        cages[2],
        args[3],
        cages[3],
        args[4],
        cages[4],
        args[5],
        cages[5],
        0,
    ) {
        Ok(ret) => ret as i64,
        Err(GrateError::MakeSyscallError(ret)) => ret as i64,
        Err(_) => -1,
    }
}

/// Issue register_handler on behalf of `grate_id`, exactly as that grate requested it.
fn forward_registration(target: u64, nr: u64, grate_id: u64, handler_fn: u64) -> i64 {
    do_syscall(
        grate_id,
        SYS_REGISTER_HANDLER,
        &[target, 0, handler_fn, 0, 0, 0],
        &[nr, grate_id, 0, 0, 0, 0],
    )
}

fn read_bytes(ptr: u64, cage: u64, len: usize, nul_terminated: bool) -> Option<Vec<u8>> {
    let ns_cage = state::ns_cage();
    let mut buf = vec![0u8; len];
    copy_data_between_cages(
        ns_cage,
        cage,
        ptr,
        cage,
        buf.as_mut_ptr() as u64,
        ns_cage,
        len as u64,
        nul_terminated as u64,
    )
    .ok()?;
    if nul_terminated {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(len);
        buf.truncate(end);
    }
    Some(buf)
}

// =====================================================================
//  Lifecycle handlers
// =====================================================================

/// syscall 1001 (register_handler): record registrations from the clamped grates. Registrations
/// targeting a program cage that has not opened a matching path yet are deferred.
pub extern "C" fn register_handler_handler(
    _cageid: u64,
    target: u64,
    nr: u64,
    _arg2: u64,
    grate_id: u64,
    handler_fn: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    if state::with(|s| s.is_pending(target)) {
        state::with(|s| s.record_registration(target, nr, grate_id, handler_fn));
        return 0;
    }
    let ret = forward_registration(target, nr, grate_id, handler_fn);
    if ret == 0 {
        state::with(|s| s.record_registration(target, nr, grate_id, handler_fn));
    }
    ret
}

/// syscall 59 (exec): tracks nested `%{`/`%}` markers. When our own `%}` is reached, the cage
/// becomes the program: it gets the clamp's outer handler table plus open observers, and then
/// execs the real program (argv shifted past `%}`).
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
    let args = [arg1, arg2, arg3, arg4, arg5, arg6];
    let cages = [arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage];
    let forward = || do_syscall(arg1cage, SYS_EXEC, &args, &cages);

    if state::with(|s| s.is_program(arg1cage)) {
        return forward();
    }
    let Some(path) = read_bytes(arg1, arg1cage, MAX_PATH_LEN, true) else {
        return -(EFAULT as i64);
    };
    match path.as_slice() {
        b"%{" => {
            state::with(|s| s.enter_block());
            forward()
        }
        b"%}" if state::with(|s| s.exit_block()) => {
            let ret = start_program(arg1cage);
            if ret != 0 {
                return ret;
            }
            // argv is { "%}", program, args..., NULL }: exec argv[1] with argv + 1.
            const PTR_SIZE: u64 = 8;
            let argv1 = arg2 + PTR_SIZE;
            let Some(ptr) = read_bytes(argv1, arg2cage, PTR_SIZE as usize, false) else {
                return -(EFAULT as i64);
            };
            let program = u64::from_le_bytes(ptr.try_into().unwrap());
            do_syscall(
                arg1cage,
                SYS_EXEC,
                &[program, argv1, arg3, arg4, arg5, arg6],
                &cages,
            )
        }
        _ => forward(),
    }
}

/// Replace the program's handler table with the clamp's outer table, and observe opens.
fn start_program(cage: u64) -> i64 {
    let ns_cage = state::ns_cage();
    if let Err(e) = copy_handler_table_to_cage(ns_cage, cage) {
        eprintln!("[fs-event-clamp] failed to reset handler table of cage {cage}: {e:?}");
        return -1;
    }
    let handlers: &[(u64, SyscallHandler)] = &[
        (SYS_OPEN, open_handler::<SYS_OPEN>),
        (SYS_OPENAT, open_handler::<SYS_OPENAT>),
        (SYS_EXEC, exec_handler),
        (SYS_CLONE, fork_handler::<SYS_CLONE>),
        (SYS_CLONE3, fork_handler::<SYS_CLONE3>),
        (SYS_EXIT_GROUP, exit_handler),
        (SYS_REGISTER_HANDLER, register_handler_handler),
    ];
    for &(nr, handler) in handlers {
        if let Err(e) = register_handler(cage, nr, ns_cage, handler) {
            eprintln!("[fs-event-clamp] failed to register handler {nr} on cage {cage}: {e:?}");
            return -1;
        }
    }
    state::with(|s| s.start_program(cage));
    0
}

/// syscalls 56/435 (clone/clone3): propagate the parent's clamp state to a forked child.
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
    let is_thread = is_thread_clone(arg1, arg1cage);
    let ret = do_syscall(
        arg1cage,
        NR,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    );
    if ret > 0 && !is_thread {
        state::with(|s| s.on_fork(arg1cage, ret as u64));
    }
    ret
}

/// syscall 231 (exit_group): drop the cage's state and forward.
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
    state::with(|s| s.on_exit(arg1cage));
    do_syscall(
        arg1cage,
        SYS_EXIT_GROUP,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

// =====================================================================
//  Trigger
// =====================================================================

/// A pointer into the clamp's own memory, as an argument of a call made for a cage.
fn own<T: ?Sized>(ptr: *const T) -> (u64, u64) {
    (ptr as *const u8 as u64, state::ns_cage() | GRATE_MEMORY_FLAG)
}

fn c_path(path: &[u8]) -> Vec<u8> {
    let mut c = path.to_vec();
    c.push(0);
    c
}

/// The working directory of `cage`, as the runtime puts it in front of a relative path.
fn cwd_of(cage: u64) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; MAX_PATH_LEN];
    let (ptr, mine) = own(buf.as_mut_ptr());
    let len = do_syscall(
        cage,
        SYS_GETCWD,
        &[ptr, buf.len() as u64, 0, 0, 0, 0],
        &[mine, cage, 0, 0, 0, 0],
    );
    if len <= 0 {
        return None;
    }
    buf.truncate(len as usize);
    // The length is the string's on this runtime; a kernel counts the terminator too.
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Some(buf)
}

/// Reads symbolic links as `cage` sees them.
struct CageLinks(u64);

impl Links for CageLinks {
    fn target(&mut self, path: &[u8]) -> Option<Vec<u8>> {
        let path = c_path(path);
        let mut buf = vec![0u8; MAX_PATH_LEN];
        let (path_ptr, mine) = own(path.as_ptr());
        let (buf_ptr, _) = own(buf.as_mut_ptr());
        let len = do_syscall(
            self.0,
            SYS_READLINK,
            &[path_ptr, buf_ptr, buf.len() as u64, 0, 0, 0],
            &[mine, mine, self.0, 0, 0, 0],
        );
        if len <= 0 {
            return None;
        }
        buf.truncate(len as usize);
        Some(buf)
    }
}

/// Which file something is, whatever it is called.
#[derive(PartialEq)]
struct File {
    dev: u64,
    ino: u64,
}

fn file_of(st: &stat) -> (File, bool) {
    let file = File {
        dev: st.st_dev,
        ino: st.st_ino,
    };
    (file, st.st_mode & S_IFMT == S_IFDIR)
}

/// The file `fd` of `cage` is open on, and whether it is a directory.
fn file_at_fd(cage: u64, fd: u64) -> Option<(File, bool)> {
    let mut st = stat::default();
    let (ptr, mine) = own(&mut st as *mut stat);
    let ret = do_syscall(cage, SYS_FXSTAT, &[fd, ptr, 0, 0, 0, 0], &[cage, mine, 0, 0, 0, 0]);
    (ret == 0).then(|| file_of(&st))
}

/// The file `path` names for `cage`. `path` is absolute; its last component is not
/// followed.
fn file_at_path(cage: u64, path: &[u8]) -> Option<File> {
    let path = c_path(path);
    let mut st = stat::default();
    let (path_ptr, mine) = own(path.as_ptr());
    let (st_ptr, _) = own(&mut st as *mut stat);
    let ret = do_syscall(
        cage,
        SYS_LSTAT,
        &[path_ptr, st_ptr, 0, 0, 0, 0],
        &[mine, mine, 0, 0, 0, 0],
    );
    (ret == 0).then(|| file_of(&st).0)
}

/// The path of the directory `fd` of `cage` is open on, if the clamp saw it opened.
///
/// The clamp sees opens, not `close` or `dup`, so what it remembers for the fd is checked
/// against the fd, and an fd it has nothing for is looked for among the cage's other
/// directories.
fn dir_of(cage: u64, fd: u64) -> Option<Vec<u8>> {
    let (wanted, _) = file_at_fd(cage, fd)?;
    state::with(|s| s.dir_candidates(cage, fd))
        .into_iter()
        .find(|dir| file_at_path(cage, dir).as_ref() == Some(&wanted))
}

/// What an open that returned `fd` opened.
struct Opened {
    /// The path as the program wrote it, then every name the open went through, the
    /// file's real path last.
    names: Vec<Vec<u8>>,
    /// The real path if the file is a directory.
    dir: Option<Vec<u8>>,
}

/// Work out what `fd` was opened on from the arguments of the open.
///
/// The path is taken apart as the runtime and the kernel do it, then checked: the name
/// arrived at has to be the file `fd` is open on. `None` if it is not, or if the name
/// cannot be worked out. That covers a path changed under the open by another thread,
/// a directory descriptor the clamp never saw opened, and a mistake in this function.
fn opened(cage: u64, dirfd: i32, path: &[u8], flags: i32, fd: u64) -> Option<Opened> {
    let mut links = CageLinks(cage);
    let follow_last = flags & O_NOFOLLOW == 0;
    let mut names = vec![path.to_vec()];

    let end = if dirfd == AT_FDCWD {
        // The runtime makes the path absolute and folds `..` before the kernel sees it.
        let cwd = if path.starts_with(b"/") {
            Vec::new()
        } else {
            cwd_of(cage)?
        };
        let absolute = path::normalize(&cwd, path);
        path::resolve(&mut links, b"/", &absolute, follow_last, &mut names)?
    } else if path.starts_with(b"/") {
        path::resolve(&mut links, b"/", path, follow_last, &mut names)?
    } else {
        // The kernel gets the path as written, relative to the directory.
        let dir = dir_of(cage, dirfd as u64)?;
        path::resolve(&mut links, &dir, path, follow_last, &mut names)?
    };

    let (file, is_dir) = file_at_fd(cage, fd)?;
    if file_at_path(cage, &end)? != file {
        return None;
    }
    Some(Opened {
        names,
        dir: is_dir.then_some(end),
    })
}

/// syscalls 2/257 (open/openat): forward the open; if it succeeded on a pending program cage and
/// one of the names of the file it opened matches the regex, route the cage to the clamped
/// grates from now on.
///
/// An open whose file cannot be named is treated as a match. The other choice would let a
/// program pick how it opens the secret so that the clamp cannot tell.
extern "C" fn open_handler<const NR: u64>(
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
    let (dirfd, path_ptr, path_cage, flags) = if NR == SYS_OPEN {
        (AT_FDCWD, arg1, arg1cage, arg2 as i32)
    } else {
        (arg1 as i32, arg2, arg2cage, arg3 as i32)
    };
    let pending = state::with(|s| s.is_pending(arg1cage));
    let path = if pending {
        read_bytes(path_ptr, path_cage, MAX_PATH_LEN, true)
    } else {
        None
    };
    let ret = do_syscall(
        arg1cage,
        NR,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    );
    if ret < 0 || !pending {
        return ret;
    }
    let fd = ret as u64;

    // A file made with O_TMPFILE has no name, and is nobody's secret.
    if flags & O_TMPFILE == O_TMPFILE {
        state::with(|s| s.record_open(arg1cage, fd, None));
        return ret;
    }

    let opened = path.and_then(|path| opened(arg1cage, dirfd, &path, flags, fd));
    let matches = match &opened {
        Some(opened) => opened.names.iter().any(|name| state::regex().is_match(name)),
        None => true,
    };
    if !matches {
        state::with(|s| s.record_open(arg1cage, fd, opened.and_then(|o| o.dir)));
        return ret;
    }
    match state::with(|s| s.take_activation(arg1cage)) {
        Some(handlers) => match activate(arg1cage, handlers) {
            0 => ret,
            err => err,
        },
        None => ret,
    }
}

/// Install the deferred handlers of the clamped grates on `cage`.
fn activate(cage: u64, handlers: HandlerSet) -> i64 {
    for (nr, (grate_id, handler_fn)) in handlers {
        let ret = forward_registration(cage, nr, grate_id, handler_fn);
        if ret != 0 {
            eprintln!("[fs-event-clamp] failed to route syscall {nr} of cage {cage}: {ret}");
            return ret;
        }
    }
    0
}
