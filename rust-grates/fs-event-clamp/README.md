# fs-event-clamp

Runs a program **outside** a set of clamped grates until it successfully opens
a file one of whose names matches a regex. From then on, every syscall those
grates registered handlers for is routed to them. The switch is per cage and
cannot be undone.

The intended use is extra scrutiny after a cage touches a secret: an
Audit-Grate watches reads and writes once the cage has opened the secret file,
but costs nothing before that.

```bash
lind-wasm grates/fs-event-clamp.cwasm --regex '(^|/)secret[.]txt$' %{ \
  grates/audit-grate.cwasm \
%} myapp.cwasm
```

## Behavior

- Before activation, syscalls bypass the clamped grates. They still go through
  any grates outside fs-event-clamp.
- A **successful** `open`/`openat` of a file one of whose names matches the
  regex activates the cage. The triggering open itself is not routed. Failed
  opens, `stat`, etc. never activate.
- After activation, every syscall the clamped grates registered is routed to
  them. This includes non-filesystem calls and descriptors opened before
  activation. Syscalls they did not register still bypass them.
- Activation survives `close` and `exec`. Children forked after activation are
  activated; children forked before stay independent. A child activating does
  not activate its parent or siblings.
- Handlers the clamped grates register for the program at runtime are deferred
  until activation, and installed immediately after.
- The regex uses Rust `regex::bytes` syntax. Anchor it when you need a
  full-path match. See [Which names are matched](#which-names-are-matched).
- If activation fails, the triggering open returns the error, so the program
  never continues unaudited after opening the secret. The descriptor it opened
  is not closed, however.

The clamped grates need no changes: fs-event-clamp only observes and replays
their own `register_handler` calls. Judging what is read or written is the
Audit-Grate's job.

## Which names are matched

The pathname a program passes to `open` is one way to write the name of a
file. The regex is tested against each of these, and any match activates the
cage:

- the path as the program wrote it;
- the absolute path it stands for: a relative path is put after the working
  directory, or after the directory of the `openat` descriptor, and `.` and
  `..` are taken out;
- that path after each symbolic link on the way is replaced by its target;
- the path that is left when no link remains.

With `--regex '^/data/secret$'`, all of these activate the cage:

```c
open("/data/sub/../secret", O_RDONLY);
chdir("/data"); open("secret", O_RDONLY);
openat(open("/data", O_DIRECTORY), "secret", O_RDONLY);
symlink("/data/secret", "/tmp/s"); open("/tmp/s", O_RDONLY);
symlink("/data", "/tmp/d");        open("/tmp/d/secret", O_RDONLY);
```

The path is walked the way the runtime and the kernel walk it. For `open`, and
`openat` with `AT_FDCWD`, the runtime takes out `..` before looking at links.
For `openat` on a descriptor the kernel gets the path as written, and `..` is
the parent of the directory reached.

The name the clamp arrives at is then checked against the descriptor the open
returned: both have to be the same file (`st_dev` and `st_ino`). **If they are
not, or the clamp cannot work out a name at all, the cage is activated.** That
is the case for

- `openat` relative to a directory descriptor the clamp has no path for. It
  knows the directories a program cage opened while not yet activated, and
  finds copies made with `dup`. It does not know a directory the cage did not
  open itself;
- a path that changes while it is being opened;
- more than 40 symbolic links, or a pathname the clamp cannot read.

A program must not be able to choose a way of opening the secret that the
clamp cannot follow. The price is that such an open of another file activates
the cage too.

Limits:

- A file can have names the regex does not know: a second hard link, or the
  name it has after a `rename`. Opening the secret through one of those does
  not activate the cage. The clamp does not watch `link` or `rename`.
- Only `open` and `openat` are triggers. A descriptor on the secret that the
  cage already holds, or gets from another cage, is not one.
- Before activation every successful open costs the clamp one `readlink` per
  path component, an `fstat` and an `lstat`, plus a `getcwd` for a relative
  path. After activation the clamp only forwards the open.
- `open` with `O_TMPFILE` never activates: the file it makes has no name.

## How it works

1. **Startup**: forks a child cage and installs handlers for `exec`, `clone`/`clone3`, `exit_group`
   and `register_handler` (1001) on it.
2. **Setup**: the child execs the grates inside `%{ ... %}`. Every
   `register_handler` they issue is forwarded unchanged and recorded, together
   with the fork tree of those cages. Nested `%{`/`%}` blocks are tracked so
   the right `%}` ends the setup.
3. **`%}`**: the cage reaching it becomes the program. fs-event-clamp:
   - computes the handler set the cage would have inherited from the clamped
     grates (its own registrations overriding its ancestors', just like 3i
     handler-table inheritance on fork) and keeps it pending;
   - replaces the cage's handler table with fs-event-clamp's own table (the
     outer composition), plus `open`/`openat` observers and the lifecycle
     handlers;
   - execs the real program.
4. **Activation**: when an observed open succeeds, the clamp works out the
   names of the file it opened. The `getcwd`, `readlink`, `lstat` and `fstat`
   it needs are issued for the program cage through the clamp's own table, so
   they see the filesystem the program sees. If a name matches, the pending
   handlers are registered on the cage on behalf of the grates that originally
   requested them.

Clamped grates that interpose on lifecycle syscalls forward them through their
own handler table, which was inherited from fs-event-clamp's child. So the
clamp keeps seeing `fork`/`exec`/`exit`/`register_handler` after activation.

## Building and testing

```bash
cd rust-grates/fs-event-clamp
cargo test                                    # host unit tests
cargo lind_compile --release --output-dir grates
```

Integration tests are listed in `test/grates_test.toml` (`bash test/run_tests.sh fs-event-clamp`
from the repository root). They use `testing-grate` as the audit grate.
`test/fs_event_names_test.c` opens one file under the names above, and other
files the same ways.

### Dummy Audit-Grate

`test/audit_grate.c` is an existing grate that fs-event-clamp knows nothing
about. It denies reads, writes and opens, answers `geteuid` and a custom
syscall 2048, and registers syscall 2049 at runtime from its `geteuid` handler:

```bash
lind_compile -s --compile-grate --output-dir grates test/audit_grate.c
lind_compile -s test/fs_event_clamp_test.c
lind-wasm grates/fs-event-clamp.cwasm --regex '(null|not-a-real-secret)$' %{ \
  grates/audit_grate.cwasm \
%} fs_event_clamp_test.cwasm --dummy-audit
```

## Code layout

- `src/main.rs`: argument parsing and grate startup.
- `src/state.rs`: registration/fork-tree bookkeeping and activation state
  (unit tested).
- `src/path.rs`: the names a path leads through (unit tested).
- `src/handlers.rs`: 3i handlers for lifecycle syscalls, `%}` handling and the
  `open`/`openat` trigger.
