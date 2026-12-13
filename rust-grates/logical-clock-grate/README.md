# logical-clock-grate

Answers every `clock_gettime` of its child cages from a declared epoch plus a
logical tick, so the time a program reads depends only on the order of its
reads, never on the host clock.

Lind's glibc implements `time` and `gettimeofday` with `clock_gettime`, so the
grate covers all three.

`ITIMER_REAL` follows the same clock, so `SIGALRM` reaches a program at the
same point on every run.

## How it works

1. The epoch comes from `LOGICAL_CLOCK_EPOCH`, in seconds. Without it the
   epoch is 0.
2. Every call advances the clock by 1 ms and returns the new value, so loops
   that wait for time to pass still end.
3. All clock ids get the same answer.
4. Forked children inherit the handler, so a whole build sees one clock.

The clock is deterministic only while the reads happen in a fixed order, as in
a sequential build. Parallel jobs can read it in a different order on each run.

## Timers

Without the grate, the runtime delivers `ITIMER_REAL` by the host's real time,
so a timer's signal interrupts a program at a different point on each run.

1. The grate answers `setitimer(ITIMER_REAL)` itself, and the runtime's own
   timer is never started.
2. The deadline is the clock's value at the call plus `it_value`, kept per
   cage.
3. When that cage reads the clock at or past the deadline, the grate sends it
   `SIGALRM` before the read returns. The handler runs when the read has
   returned to the program.
4. With `it_interval` set, the timer then moves to its next deadline after
   that read. Periods that passed without a read give one signal.
5. The old value that `setitimer` returns is the time left. `alarm` is built
   on `setitimer` in Lind's glibc, so it is covered too.
6. A forked child starts without a timer, and a cage that execs keeps its
   timer, as on Linux.

Time is the count of clock reads, which sets the limits:

- A cage that never reads the clock never gets the signal. A timer cannot
  interrupt a computation that makes no clock reads.
- A cage that waits for the signal in `pause` or `sigsuspend` waits forever,
  because nothing moves the clock for it.
- `getitimer` does not reach the grate. Lind's glibc returns from it without
  making a call, so what it reports is not the timer's state.
- `ITIMER_VIRTUAL` and `ITIMER_PROF` are accepted and set nothing, as in the
  runtime.

When the child exits, the grate prints how many clock reads it answered, how
many timers were set and how many signals it sent, with a hash over the cage
and the clock read of every signal. Two runs that print the same line got the
same signals at the same reads. `LOGICAL_CLOCK_TRACE=1` prints one line for
every `setitimer` and every signal.

## Usage

Run it outside the grates and programs whose time it should fix:

```bash
lind_run --env LOGICAL_CLOCK_EPOCH=1700000000 \
  grates/logical-clock-grate.cwasm grates/imfs-grate.cwasm make ...
```

Give the IMFS grate the same `LOGICAL_CLOCK_EPOCH`, so that file times start
from the same epoch. Some tools, binutils `ar` among them, treat a file time
of zero as unknown and use the current time instead.

## Example

GNU `ar` in its non-deterministic mode, `ar rcU`, writes two times into an
archive: each member's file time, and the time `ar` ran into the symbol table.
`SOURCE_DATE_EPOCH` fixes the first but not the second. Under this grate and
the IMFS grate with the same epoch, both are the declared epoch, and repeated
builds produce the same archive.

## Build

```bash
make rust/logical-clock-grate
```

## Test

```bash
make test GRATE=logical-clock-grate
```
