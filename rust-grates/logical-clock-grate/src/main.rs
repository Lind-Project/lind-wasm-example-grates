//! logical-clock-grate
//!
//! Answers every `clock_gettime` with a declared epoch plus a logical tick, so `time(NULL)` and
//! `gettimeofday` in the child cages depend only on the order of calls, never on the host clock.
//! The epoch comes from `LOGICAL_CLOCK_EPOCH` (seconds), default 0, as in the IMFS grate.
//!
//! `ITIMER_REAL` runs on the same clock. `setitimer` is answered here, so the runtime's own timer,
//! which follows the host's real time, never starts. A cage's deadline is a logical time. It is
//! checked when that cage reads the clock, and `SIGALRM` is sent to the cage before the read
//! returns, so the signal arrives at a point fixed by the program's own calls. `alarm` reaches the
//! grate as `setitimer`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use grate_rs::{
    GrateBuilder,
    constants::{SYS_CLOCK_GETTIME, SYS_SETITIMER},
    copy_data_between_cages, getcageid,
};

// Each call advances the clock by one millisecond, so loops that wait for time to pass still end.
const TICK_NS: u64 = 1_000_000;

const ITIMER_REAL: u32 = 0;
const ITIMER_VIRTUAL: u32 = 1;
const ITIMER_PROF: u32 = 2;
const SIGALRM: i32 = 14;

const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

static EPOCH: OnceLock<u64> = OnceLock::new();
static CALLS: AtomicU64 = AtomicU64::new(0);
// LOGICAL_CLOCK_TRACE=1: one line for every timer set and every signal sent.
static TRACE: OnceLock<bool> = OnceLock::new();

unsafe extern "C" {
    // lind's C library: a cage's pid is its cage id.
    fn kill(pid: i32, sig: i32) -> i32;
}

/// One cage's `ITIMER_REAL`. Times are logical nanoseconds since the epoch.
struct Timer {
    deadline: u64,
    interval: u64,
}

struct Timers {
    // By cage. A forked child has a new cage id, so it starts without a timer; a cage that execs
    // keeps its id and its timer. Both are what Linux does.
    armed: BTreeMap<u64, Timer>,
    // For the line printed when the child exits: timers set, signals sent, and a hash over
    // (cage, number of the clock read) of every signal, to compare two runs.
    set: u64,
    sent: u64,
    sent_hash: u64,
}

// Handlers of different cages can run at the same time. The lock is never held across a call out
// of the grate.
static TIMERS: Mutex<Timers> = Mutex::new(Timers {
    armed: BTreeMap::new(),
    set: 0,
    sent: 0,
    sent_hash: 0xcbf29ce484222325, // FNV-1a
});

fn trace() -> bool {
    TRACE.get().copied().unwrap_or(false)
}

/// Whether `cage`'s timer is due at the clock read that returns `now`. A one-shot timer is taken
/// off. A periodic one moves to its next deadline after `now`: periods that passed without a read
/// give one signal, as a pending `SIGALRM` is not counted twice.
fn take_expired(cage: u64, now: u64) -> bool {
    let mut guard = TIMERS.lock().unwrap_or_else(|e| e.into_inner());
    let timers = &mut *guard;
    let Some(timer) = timers.armed.get_mut(&cage) else {
        return false;
    };
    if now < timer.deadline {
        return false;
    }
    if timer.interval == 0 {
        timers.armed.remove(&cage);
    } else {
        let periods = (now - timer.deadline) / timer.interval + 1;
        timer.deadline = timer
            .deadline
            .saturating_add(periods.saturating_mul(timer.interval));
    }

    timers.sent += 1;
    let read = now / TICK_NS;
    for byte in cage.to_le_bytes().iter().chain(read.to_le_bytes().iter()) {
        timers.sent_hash = (timers.sent_hash ^ *byte as u64).wrapping_mul(0x100000001b3);
    }
    true
}

pub extern "C" fn clock_gettime_handler(
    _cageid: u64,
    _clockid: u64,
    _clockid_cage: u64,
    tp: u64,
    tp_cage: u64,
    _arg3: u64,
    _arg3cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let ns = CALLS.fetch_add(1, Ordering::SeqCst) * TICK_NS;
    let sec = EPOCH.get().copied().unwrap_or(0) + ns / 1_000_000_000;
    let mut ts = [0u8; 16];
    ts[..8].copy_from_slice(&sec.to_le_bytes());
    ts[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());

    if take_expired(tp_cage, ns) {
        // Sent from inside the cage's own call: the runtime marks the signal pending, and the
        // handler runs when the call has returned to the program.
        unsafe { kill(tp_cage as i32, SIGALRM) };
        if trace() {
            eprintln!(
                "[logical-clock-grate] SIGALRM to cage {tp_cage} at clock read {}",
                ns / TICK_NS
            );
        }
    }

    let grate = getcageid();
    match copy_data_between_cages(
        grate,
        tp_cage,
        ts.as_ptr() as u64,
        grate,
        tp,
        tp_cage,
        16,
        0,
    ) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}

/// A `struct timeval` as lind lays it out (two 64-bit fields), in nanoseconds. `None`: not a
/// valid time.
fn timeval_ns(bytes: &[u8]) -> Option<u64> {
    let sec = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    let usec = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return None;
    }
    (sec as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(usec as u64 * 1000)
}

fn put_timeval(bytes: &mut [u8], ns: u64) {
    bytes[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    bytes[8..16].copy_from_slice(&(ns % 1_000_000_000 / 1000).to_le_bytes());
}

/// `setitimer`. `ITIMER_REAL` is kept here, on the logical clock. The runtime keeps no other
/// timer (it answers 0 and arms nothing), and for `ITIMER_VIRTUAL` and `ITIMER_PROF` the grate
/// does the same, with an old value of zero.
pub extern "C" fn setitimer_handler(
    _cageid: u64,
    which: u64,
    which_cage: u64,
    new_value: u64,
    new_value_cage: u64,
    old_value: u64,
    old_value_cage: u64,
    _arg4: u64,
    _arg4cage: u64,
    _arg5: u64,
    _arg5cage: u64,
    _arg6: u64,
    _arg6cage: u64,
) -> i64 {
    let grate = getcageid();
    // struct itimerval: it_interval, then it_value.
    let mut old = [0u8; 32];

    match which as u32 {
        ITIMER_REAL => {
            // The cage that asks is the one whose memory holds the arguments.
            let cage = if new_value != 0 {
                new_value_cage
            } else if old_value != 0 {
                old_value_cage
            } else {
                which_cage
            };

            // A null new value takes the timer off, as on Linux.
            let (mut value, mut interval) = (0, 0);
            if new_value != 0 {
                let mut new = [0u8; 32];
                if copy_data_between_cages(
                    grate,
                    new_value_cage,
                    new_value,
                    new_value_cage,
                    new.as_mut_ptr() as u64,
                    grate,
                    32,
                    0,
                )
                .is_err()
                {
                    return -EFAULT;
                }
                match (timeval_ns(&new[..16]), timeval_ns(&new[16..])) {
                    (Some(i), Some(v)) => (value, interval) = (v, i),
                    _ => return -EINVAL,
                }
            }

            // The time the next clock read returns.
            let now = CALLS.load(Ordering::SeqCst) * TICK_NS;
            let (left, period) = {
                let mut timers = TIMERS.lock().unwrap_or_else(|e| e.into_inner());
                // A deadline that has passed and was not seen by a clock read yet reads as the
                // shortest time left, because zero would mean that no timer is set.
                let was = timers.armed.remove(&cage).map_or((0, 0), |t| {
                    (t.deadline.saturating_sub(now).max(1000), t.interval)
                });
                if value != 0 {
                    timers.armed.insert(
                        cage,
                        Timer {
                            deadline: now.saturating_add(value),
                            interval,
                        },
                    );
                    timers.set += 1;
                }
                was
            };
            put_timeval(&mut old[..16], period);
            put_timeval(&mut old[16..], left);
            if trace() {
                eprintln!(
                    "[logical-clock-grate] setitimer by cage {cage} at clock read {}: value {value} ns, interval {interval} ns; time left was {left} ns, interval {period} ns",
                    now / TICK_NS
                );
            }
        }
        ITIMER_VIRTUAL | ITIMER_PROF => {}
        _ => return -EINVAL,
    }

    if old_value == 0 {
        return 0;
    }
    match copy_data_between_cages(
        grate,
        old_value_cage,
        old.as_ptr() as u64,
        grate,
        old_value,
        old_value_cage,
        32,
        0,
    ) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}

fn main() {
    let epoch = std::env::var("LOGICAL_CLOCK_EPOCH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    EPOCH.set(epoch).unwrap();
    TRACE
        .set(std::env::var("LOGICAL_CLOCK_TRACE").is_ok_and(|v| v == "1"))
        .unwrap();

    let grate = GrateBuilder::new()
        .register(SYS_CLOCK_GETTIME, clock_gettime_handler)
        .register(SYS_SETITIMER, setitimer_handler)
        .teardown(|result| match result {
            Ok(status) => {
                let timers = TIMERS.lock().unwrap_or_else(|e| e.into_inner());
                eprintln!(
                    "[logical-clock-grate] child exited with status: {status}; {} clock reads, {} timers set, {} SIGALRM sent (hash {:016x})",
                    CALLS.load(Ordering::SeqCst),
                    timers.set,
                    timers.sent,
                    timers.sent_hash
                )
            }
            Err(e) => {
                eprintln!(
                    "[logical-clock-grate] unable to launch child cages: {:#?}",
                    e
                );
                std::process::exit(-1);
            }
        });

    let argv = std::env::args().skip(1).collect();
    grate.run(argv);
}
