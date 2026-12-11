# fs-routing-clamp

A meta-grate that conditionally routes filesystem syscalls to one or more
clamped grates based on a path prefix. Syscalls on paths that match the prefix
are dispatched to the clamped grate stack; everything else passes through to the
kernel unchanged.

This enables composing filesystem grates (like imfs-grate or fs-view-grate)
so they only handle a specific subtree, while the rest of the filesystem
remains accessible to the cage.

## How it works

1. **Startup**: Parses `--prefix <path>` and finds the `%}` that closes its own
   block. Blocks of other clamps, inside the block or after it, are left for
   those clamps. In place of its `%}` the clamp puts a launcher, which is the
   clamp's own binary started with `--clamp-launch=<n>`.

2. **Block**: The grates listed inside `%{ ... %}` start one another as they do
   without a clamp. The last one starts the launcher as its program, so the
   launcher's handler table is exactly what the block built.

3. **Program**: The launcher forks. The child reports to the clamp, the clamp
   installs its routing handlers on that child, and the child execs the target
   program. The launcher stays as the program's parent until it exits.

   ```
   clamp -> grate ... -> grate -> launcher -> program -> children
   ```

4. **Runtime routing**:
   - **Path-based syscalls** (open, stat, mkdir, etc.): The path is read from
     cage memory. If it starts with the configured prefix, the call is
     dispatched through the launcher's handler table, so every grate of the
     block sees it in stacking order. Otherwise it is dispatched through the
     clamp's own table and goes to whatever is outside the clamp.
   - **FD-based syscalls** (read, write, close, etc.): The routing clamp tracks
     which file descriptors were opened under the prefix (via per-fd metadata
     in fdtables). FD-based calls on clamped fds go to the block; unclamped
     fds pass through.
   - **Lifecycle** (fork, exit): A forked cage inherits its parent's handlers
     from 3i, so it is routed without anything being copied for it. The clamp
     only copies its own per-cage state (fd metadata, working directory).

The lifecycle is shared with other clamps and lives in
`lib/grate-rs/src/clamp.rs`.

The prefix decides only the calls the clamp routes. For the others:

- A call the clamp has no handler for (`geteuid`, for example) reaches a block
  grate that registered for it, whatever the path.
- The fd calls the clamp tracks without routing (sockets, pipes, poll, epoll)
  go to whatever is outside the clamp and are not seen by the block.

## Usage

```bash
lind-wasm grates/fs-routing-clamp.cwasm --prefix <path> %{ <grates...> %} <program> [args...]
```

### Pairing with imfs-grate

The most common composition: route a path prefix to an in-memory filesystem.
The cage sees a real filesystem at that prefix, but all data lives in memory
and is isolated from the host.

```bash
lind-wasm grates/fs-routing-clamp.cwasm --prefix /workspace %{ \
  grates/imfs-grate.cwasm \
%} myapp.cwasm
```

- `/workspace/*` operations go to imfs (in-memory, sandboxed)
- All other paths pass through to the host kernel

### Stacking multiple clamped grates

Multiple grates can be composed inside the clamp. They execute as a chain —
each grate forks, registers, and execs the next:

```bash
lind-wasm grates/fs-routing-clamp.cwasm --prefix /tmp %{ \
  grates/imfs-grate.cwasm \
  grates/fs-view-grate.cwasm \
%} myapp.cwasm
```

Here, `/tmp` operations go through fs-view-grate (which prefixes paths with
`/cage-<id>/` for per-cage isolation) then to imfs-grate (which stores files
in memory). Each cage gets an independent `/tmp`.

### Composing with outer grates

The routing clamp can sit inside a larger grate composition:

```bash
lind-wasm grates/seccomp-grate.cwasm seccomp_deny_fs.conf \
  grates/fs-routing-clamp.cwasm --prefix /workspace %{ \
    grates/imfs-grate.cwasm \
  %} myapp.cwasm
```

Seccomp denies all FS syscalls by default. The routing clamp permits
`/workspace` operations by routing them to imfs. Everything outside
`/workspace` hits seccomp's deny policy.

## Intercepted syscalls

| Category | Syscalls |
|----------|----------|
| Path-based FS | open, stat, access, unlink, mkdir, mkdirat, rmdir, rename, renameat, renameat2, link, linkat, truncate, chmod, chdir, readlink, unlinkat, readlinkat |
| FD-based FS | read, write, close, pread, pwrite, lseek, fstat, fcntl, ftruncate, fchmod, readv, writev, dup, dup2, dup3 |
| Lifecycle | fork (clone, clone3), exit, register_handler |

`rename`, `link` and their `*at` forms name two paths. Both must be on the same
side of the prefix: the call goes to the clamped grates when both are under it
and outside when neither is. With one path on each side it fails with `EXDEV`,
as it does across a mount point, so a program falls back to copying.

## Building

```bash
cd rust-grates/fs-routing-clamp
cargo lind_compile --release --output-dir grates
```

## Code layout

- `lib/grate-rs/src/clamp.rs`: the lifecycle shared by clamps — splitting the
  block, the launcher, installing the routes on the program, and dispatching a
  call to the block (`to_stack`) or past it (`to_outer`).
- `src/main.rs`: argument parsing and the list of routed syscalls.
- `src/handlers/clamped_lifecycle.rs`: the per-cage state the clamp keeps — set
  up when the program starts, copied on fork, dropped on exit.
- `src/handlers/ns_handlers.rs`: runtime routing handlers — path-based handlers
  check the prefix; fd-based handlers check fdtables metadata; open handler
  tracks new fds; close handler removes fd entries.
- `src/helpers.rs`: path reading utilities, working directory tracking, and the
  `route` wrapper that picks the block or the outside.
