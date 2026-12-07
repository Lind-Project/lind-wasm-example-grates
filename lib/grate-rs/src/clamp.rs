//! Shared lifecycle for clamp grates.
//!
//! A clamp runs a program under a block of grates, and sends a call to that block only
//! when its own policy says so:
//!
//! ```text
//! clamp [options] %{ grate-a grate-b %} program [args...]
//! ```
//!
//! To do that the clamp needs two things for every call it decides on: its own handler in
//! front of the program, and a way to hand the call to the block as the program would have
//! reached it. This module gives it both without rebuilding either from what it overheard:
//!
//! - The clamp finds the `%}` that closes its block in its own arguments and puts a
//!   launcher in its place. The launcher is this same binary, see [`launch_if_requested`].
//!   No cage ever execs `%}`, and no nesting depth is tracked while the block runs.
//! - The last grate of the block starts the launcher as it would have started the program.
//!   The launcher forks, and the child reports to the clamp before it execs the program.
//!   The clamp installs its handlers on that child and on nothing else.
//! - The launcher is the program's parent and stays for as long as the program runs. Its
//!   handler table is what the block built for its child, kept current by 3i. A call is
//!   handed to the block by dispatching it through that table ([`to_stack`]), and to
//!   whatever is outside the clamp through the clamp's own ([`to_outer`]).
//!
//! The process tree is a real one, `block... -> launcher -> program -> children`. Every
//! grate of the block sees the program's cages being forked and exiting as it does for any
//! program, and a forked child needs nothing copied for it to be routed: 3i gives it its
//! parent's handlers, and the block's table is the same for all of them.
//!
//! A clamp holds a program that makes its calls through its own handler table. It does not
//! hold one that issues 3i calls of its own to get around that table: 3i takes the calling
//! cage from the caller, and `copy_handler_table_to_cage` replaces a cage's whole table.
//! No grate can check either; that is 3i's to enforce.

use std::collections::BTreeSet;
use std::ffi::{CString, c_char, c_int};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::constants::error::{EPERM, ESRCH};
use crate::constants::{SYS_CLONE, SYS_EXIT_GROUP, SYS_GETPPID, SYS_REGISTER_HANDLER};
use crate::ffi::{clean_exit, execv, fork, waitpid};
use crate::{
    GrateBuilder, GrateError, SyscallHandler, getcageid, is_thread_clone, make_threei_call,
    register_handler,
};

/// clone3. Since lind-wasm #1434 fork arrives as this number instead of SYS_CLONE (56).
const SYS_CLONE3: u64 = 435;

/// The `handlefunccage` 3i takes to remove a handler instead of installing one.
const THREEI_DEREGISTER: u64 = 500;

/// A clamp hears from its launcher on syscall `HELLO_BASE + <the clamp's cage id>`, so
/// nested clamps do not answer each other's launchers.
const HELLO_BASE: u64 = 0x1_0000;

/// First argument of the clamp binary when it is run as a launcher, followed by the
/// syscall number to report on.
const LAUNCH_ARG: &str = "--clamp-launch=";

/// How far up the process tree a cage is looked for. Deeper than any chain of grates.
const MAX_ANCESTORS: usize = 4096;

struct Clamp {
    id: u64,
    routes: Vec<(u64, SyscallHandler)>,
    on_start: Option<fn(u64) -> bool>,
    on_fork: Option<fn(u64, u64)>,
    on_exit: Option<fn(u64)>,
}

static CLAMP: OnceLock<Clamp> = OnceLock::new();

/// The clamp's own child, which runs the first grate of the block.
static FIRST: AtomicU64 = AtomicU64::new(0);

/// The launcher. Its handler table is the block's view of the program. 0 until the
/// program starts.
static STACK: AtomicU64 = AtomicU64::new(0);

/// Set when the launcher exits. Nothing is dispatched through its table after that.
static STACK_GONE: AtomicBool = AtomicBool::new(false);

/// Cages of the program whose state is ready: the cage the launcher started, and every
/// cage forked from one of these that has been through `on_fork`.
static PROGRAM: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

/// Held while cages are added to or removed from `PROGRAM`, hooks included, so a cage is
/// given its parent's state once and nobody uses that state half copied.
static MEMBERSHIP: Mutex<()> = Mutex::new(());

fn clamp() -> &'static Clamp {
    CLAMP.get().expect("clamp used before ClampBuilder::run")
}

/// Builds a clamp: the handlers it puts in front of the program, and what it keeps per cage.
pub struct ClampBuilder {
    routes: Vec<(u64, SyscallHandler)>,
    on_start: Option<fn(u64) -> bool>,
    on_fork: Option<fn(u64, u64)>,
    on_exit: Option<fn(u64)>,
}

impl ClampBuilder {
    pub fn new() -> Self {
        Self {
            routes: Vec::new(),
            on_start: None,
            on_fork: None,
            on_exit: None,
        }
    }

    /// Install `handler` for `syscall_nr` on the program. The handler decides where the
    /// call goes and forwards it with [`to_stack`] or [`to_outer`]. Wrap it in
    /// [`clamp_handler!`](crate::clamp_handler) if it uses state kept per cage.
    pub fn route(mut self, syscall_nr: u64, handler: SyscallHandler) -> Self {
        self.routes.push((syscall_nr, handler));
        self
    }

    /// Called with the program's first cage, after the routes are installed on it and
    /// before it execs the program. If it returns false the program is not started.
    pub fn on_start(mut self, hook: fn(cage: u64) -> bool) -> Self {
        self.on_start = Some(hook);
        self
    }

    /// Called once for every cage forked from a cage of the program, before the child's
    /// first routed call is handled.
    pub fn on_fork(mut self, hook: fn(parent: u64, child: u64)) -> Self {
        self.on_fork = Some(hook);
        self
    }

    /// Called when a cage of the program exits.
    pub fn on_exit(mut self, hook: fn(cage: u64)) -> Self {
        self.on_exit = Some(hook);
        self
    }

    /// Run `block`, the clamp's arguments after its own `%{`:
    /// `grate-a grate-b %} program [args...]`. Does not return.
    pub fn run(self, block: Vec<String>) -> ! {
        let (grates, program) = match split_block(&block) {
            Ok(parts) => parts,
            Err(e) => {
                eprintln!("[clamp] {e}");
                clean_exit(1);
            }
        };
        let Some(own_path) = std::env::args().next() else {
            eprintln!("[clamp] cannot start the launcher: no argv[0]");
            clean_exit(1);
        };

        let id = getcageid();
        let hello_nr = HELLO_BASE + id;

        // The block runs as written; where its `%}` was, the last grate finds the launcher.
        let mut chain = grates;
        chain.push(own_path);
        chain.push(format!("{LAUNCH_ARG}{hello_nr}"));
        chain.extend(program);

        let _ = CLAMP.set(Clamp {
            id,
            routes: self.routes,
            on_start: self.on_start,
            on_fork: self.on_fork,
            on_exit: self.on_exit,
        });

        // These go on the clamp's child and are inherited down the block and into the
        // program. A grate of the block that handles one of these calls forwards it through
        // its own table, which has them too, so the clamp still sees it.
        GrateBuilder::new()
            .register(SYS_CLONE, fork_handler::<SYS_CLONE>)
            .register(SYS_CLONE3, fork_handler::<SYS_CLONE3>)
            .register(SYS_EXIT_GROUP, exit_handler)
            .register(SYS_REGISTER_HANDLER, register_handler_handler)
            .register(hello_nr, hello_handler)
            .preexec(|cage: i32| FIRST.store(cage as u64, Ordering::SeqCst))
            .teardown(|result: Result<i32, GrateError>| {
                if let Err(e) = result {
                    eprintln!("[clamp] {e:?}");
                }
            })
            .run(chain)
    }
}

/// Split a clamp's arguments after its own `%{` at the `%}` that closes it.
///
/// Returns the block and what follows it. Blocks of other clamps, inside the block or
/// after it, are left as they are: they belong to those clamps.
pub fn split_block(args: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let mut depth = 0usize;
    for (i, arg) in args.iter().enumerate() {
        match arg.as_str() {
            "%{" => depth += 1,
            "%}" if depth > 0 => depth -= 1,
            "%}" => {
                let program = &args[i + 1..];
                if program.is_empty() {
                    return Err("missing program after %}".into());
                }
                return Ok((args[..i].to_vec(), program.to_vec()));
            }
            _ => {}
        }
    }
    Err("missing %} in command line".into())
}

/// Become the launcher if this process was started as one. Call it first in `main`,
/// before the clamp reads its own options.
///
/// The launcher forks. The child reports to the clamp, which installs its handlers on
/// it, and then execs the program. The launcher waits for it and exits with its status.
pub fn launch_if_requested() {
    let mut args = std::env::args().skip(1);
    let Some(hello_nr) = args
        .next()
        .and_then(|a| a.strip_prefix(LAUNCH_ARG)?.parse::<u32>().ok())
    else {
        return;
    };
    let program: Vec<CString> = args.filter_map(|a| CString::new(a).ok()).collect();
    if program.is_empty() {
        eprintln!("[clamp] launcher: no program to run");
        clean_exit(1);
    }
    let mut argv: Vec<*const c_char> = program.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());

    let pid = unsafe { fork() };
    if pid < 0 {
        eprintln!("[clamp] launcher: fork failed");
        clean_exit(1);
    }
    if pid == 0 {
        // Without the clamp's handlers the program would run unclamped, so it does not run.
        let me = getcageid();
        if !matches!(
            make_threei_call(hello_nr, 0, me, me, 0, me, 0, me, 0, me, 0, me, 0, me, 0, me, 0),
            Ok(0)
        ) {
            eprintln!("[clamp] launcher: the clamp did not take the program");
            clean_exit(126);
        }
        unsafe { execv(argv[0], argv.as_ptr()) };
        eprintln!("[clamp] launcher: cannot exec {:?}", program[0]);
        clean_exit(127);
    }

    let mut status: c_int = 0;
    if unsafe { waitpid(pid, &mut status, 0) } < 0 {
        clean_exit(1);
    }
    // Exited: pass the code on. Killed by a signal: the shell's 128 + signal.
    let signal = status & 0x7f;
    clean_exit(if signal == 0 {
        (status >> 8) & 0xff
    } else {
        128 + signal
    });
}

/// Hand a call from `cage` to the block, as if the clamp were not in front of it.
///
/// Goes through the launcher's handler table: the grates of the block in the order they
/// were stacked, then whatever is outside the clamp. Fails with `ESRCH` once the launcher
/// has exited, which is after the program's first cage has.
pub fn to_stack(cage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    let stack = STACK.load(Ordering::SeqCst);
    if stack == 0 || STACK_GONE.load(Ordering::SeqCst) {
        return -(ESRCH as i64);
    }
    threei_call(stack, cage, nr, args, arg_cages)
}

/// Hand a call from `cage` to whatever is outside the clamp, past the block.
pub fn to_outer(cage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    threei_call(getcageid(), cage, nr, args, arg_cages)
}

fn threei_call(table: u64, cage: u64, nr: u64, args: &[u64; 6], arg_cages: &[u64; 6]) -> i64 {
    match make_threei_call(
        nr as u32,
        0,
        table,
        cage,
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
        Ok(ret) => ret,
        Err(GrateError::MakeSyscallError(ret)) => ret,
        Err(_) => -1,
    }
}

/// The parent of `cage`, or 0 if it cannot be told.
fn parent_of(cage: u64) -> u64 {
    match to_outer(cage, SYS_GETPPID, &[0; 6], &[cage; 6]) {
        parent if parent > 0 => parent as u64,
        _ => 0,
    }
}

fn is_ready(cage: u64) -> bool {
    PROGRAM.lock().unwrap().contains(&cage)
}

/// Whether `cage` belongs to the program, giving it its state first if it has none yet.
///
/// A forked child can make a call before its parent's fork handler has returned. Whoever
/// gets here first, the child's handler or the parent's, runs `on_fork` for it, and the
/// other waits for that to finish. [`clamp_handler!`](crate::clamp_handler) calls this
/// before a handler runs.
pub fn enter(cage: u64) -> bool {
    if is_ready(cage) {
        return true;
    }
    let stack = STACK.load(Ordering::SeqCst);
    if stack == 0 {
        return false;
    }

    let _membership = MEMBERSHIP.lock().unwrap();

    // The cages between `cage` and the nearest ancestor that is ready, nearest last.
    let mut missing = Vec::new();
    let mut at = cage;
    while !is_ready(at) {
        // The launcher and everything above it is the block, not the program.
        if at == 0 || at == stack || at == clamp().id || missing.len() >= MAX_ANCESTORS {
            return false;
        }
        missing.push(at);
        at = parent_of(at);
    }

    let mut parent = at;
    for &child in missing.iter().rev() {
        if let Some(hook) = clamp().on_fork {
            hook(parent, child);
        }
        PROGRAM.lock().unwrap().insert(child);
        parent = child;
    }
    true
}

/// Whether `cage` is the clamp's own child or was forked, at any distance, from it.
fn is_in_block(cage: u64) -> bool {
    let first = FIRST.load(Ordering::SeqCst);
    let mut at = cage;
    for _ in 0..MAX_ANCESTORS {
        if at == 0 {
            return false;
        }
        if at == first {
            return true;
        }
        at = parent_of(at);
    }
    false
}

/// Wrap a handler given to [`ClampBuilder::route`] so that the calling cage has its state
/// before the handler runs.
///
/// The wrapper takes the calling cage from `arg1cage`, as the handlers of this
/// repository do. A call from a cage that is not part of the program fails with `ESRCH`.
#[macro_export]
macro_rules! clamp_handler {
    ($handler:path) => {{
        extern "C" fn entered(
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
            if !$crate::clamp::enter(arg1cage) {
                return -($crate::constants::error::ESRCH as i64);
            }
            $handler(
                cageid, arg1, arg1cage, arg2, arg2cage, arg3, arg3cage, arg4, arg4cage, arg5,
                arg5cage, arg6, arg6cage,
            )
        }
        entered as $crate::SyscallHandler
    }};
}

/// The launcher's child reports here just before it execs the program: `caller` becomes
/// the program's first cage and its parent the launcher.
extern "C" fn hello_handler(
    _cageid: u64,
    _arg1: u64,
    caller: u64,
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
    let clamp = clamp();
    let _membership = MEMBERSHIP.lock().unwrap();

    // Every cage under the clamp inherits this handler, the program included. Only the
    // first caller is taken, and only if it was started from inside the block.
    if STACK.load(Ordering::SeqCst) != 0 {
        return -(EPERM as i64);
    }
    let launcher = parent_of(caller);
    if !is_in_block(launcher) {
        return -(EPERM as i64);
    }
    STACK.store(launcher, Ordering::SeqCst);

    for &(nr, handler) in &clamp.routes {
        if let Err(e) = register_handler(caller, nr, clamp.id, handler) {
            eprintln!("[clamp] cannot route syscall {nr} of cage {caller}: {e:?}");
            return -(EPERM as i64);
        }
    }
    if let Some(hook) = clamp.on_start {
        if !hook(caller) {
            return -(EPERM as i64);
        }
    }
    PROGRAM.lock().unwrap().insert(caller);
    0
}

/// clone and clone3: a cage forked from the program is part of the program.
extern "C" fn fork_handler<const NR: u64>(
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
    let ret = to_outer(
        arg1cage,
        NR,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    );
    if ret > 0 && !is_thread {
        // Nothing has to be copied for the child to be routed. This only gives it its
        // parent's state now, rather than at its first routed call.
        enter(ret as u64);
    }
    ret
}

/// exit_group: the cage's process is gone. A thread leaving with plain `exit` is not.
extern "C" fn exit_handler(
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
    if arg1cage == STACK.load(Ordering::SeqCst) {
        STACK_GONE.store(true, Ordering::SeqCst);
    }
    {
        let _membership = MEMBERSHIP.lock().unwrap();
        if PROGRAM.lock().unwrap().remove(&arg1cage) {
            if let Some(hook) = clamp().on_exit {
                hook(arg1cage);
            }
        }
    }
    to_outer(
        arg1cage,
        SYS_EXIT_GROUP,
        &[arg1, arg2, arg3, arg4, arg5, arg6],
        &[arg1cage, arg2cage, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

/// register_handler (1001), from any cage under the clamp.
///
/// A grate of the block may register a handler on a cage of the program while it runs.
/// For a call the clamp routes, installing it there would replace the clamp's handler and
/// send every such call to the block, whatever the policy. It goes into the block's table
/// instead, where the clamp sends the calls its policy selects. That table is one for the
/// whole program, so the handler then applies to every cage of it.
///
/// Everything else is passed on unchanged. That includes what the program registers on
/// its own children when it is itself a grate, which belongs in front of the clamp.
extern "C" fn register_handler_handler(
    _cageid: u64,
    target: u64,
    syscall_nr: u64,
    _arg2: u64,
    grate_id: u64,
    handler_fn: u64,
    arg3cage: u64,
    _arg4: u64,
    arg4cage: u64,
    _arg5: u64,
    arg5cage: u64,
    _arg6: u64,
    arg6cage: u64,
) -> i64 {
    let mut target = target;

    let own = clamp()
        .routes
        .iter()
        .find(|&&(nr, _)| nr == syscall_nr)
        .map(|&(_, handler)| handler);
    if let Some(own) = own {
        if is_ready(target) {
            if grate_id == THREEI_DEREGISTER {
                // Removing the entry would leave the cage with no handler at all for the
                // call. The clamp's own goes back in its place.
                return match register_handler(target, syscall_nr, clamp().id, own) {
                    Ok(()) => 0,
                    Err(_) => -(EPERM as i64),
                };
            }
            if !is_ready(grate_id) {
                target = STACK.load(Ordering::SeqCst);
            }
        }
    }

    to_outer(
        grate_id,
        SYS_REGISTER_HANDLER,
        &[target, 0, handler_fn, 0, 0, 0],
        &[syscall_nr, grate_id, arg3cage, arg4cage, arg5cage, arg6cage],
    )
}

#[cfg(test)]
mod tests {
    use super::split_block;

    fn split(args: &[&str]) -> Result<(Vec<String>, Vec<String>), String> {
        split_block(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn splits_at_the_closing_marker() {
        let (block, program) = split(&["a", "-x", "b", "%}", "prog", "arg"]).unwrap();
        assert_eq!(block, strings(&["a", "-x", "b"]));
        assert_eq!(program, strings(&["prog", "arg"]));
    }

    #[test]
    fn an_empty_block_is_allowed() {
        let (block, program) = split(&["%}", "prog"]).unwrap();
        assert!(block.is_empty());
        assert_eq!(program, strings(&["prog"]));
    }

    #[test]
    fn a_clamp_inside_the_block_keeps_its_markers() {
        let (block, program) =
            split(&["a", "inner", "%{", "b", "%}", "c", "%}", "prog"]).unwrap();
        assert_eq!(block, strings(&["a", "inner", "%{", "b", "%}", "c"]));
        assert_eq!(program, strings(&["prog"]));
    }

    #[test]
    fn a_clamp_after_the_block_keeps_its_markers() {
        let (block, program) = split(&["a", "%}", "next", "%{", "b", "%}", "prog"]).unwrap();
        assert_eq!(block, strings(&["a"]));
        assert_eq!(program, strings(&["next", "%{", "b", "%}", "prog"]));
    }

    #[test]
    fn rejects_a_block_that_is_not_closed_or_runs_nothing() {
        assert!(split(&["a", "b"]).is_err());
        assert!(split(&["a", "%{", "b", "%}"]).is_err());
        assert!(split(&["a", "%}"]).is_err());
        assert!(split(&[]).is_err());
    }
}
