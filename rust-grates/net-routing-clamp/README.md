# net-routing-clamp

A meta-grate that routes network syscalls to clamped child grates based on port range. Sockets that bind or connect to ports in the range get routed through the child grate stack. All other network traffic passes through to the kernel.

## Usage

```bash
net-routing-clamp --ports <low>-<high> %{ <grate1> [grate2 ...] %} <program> [args...]
```

### Examples

Route ports 8080-8090 through an mTLS grate:
```bash
lind-wasm grates/net-routing-clamp.cwasm --ports 8080-8090 %{ grates/mtls-grate.cwasm %} server.cwasm
```

Route a single port through a rate-limiting grate:
```bash
lind-wasm grates/net-routing-clamp.cwasm --ports 443-443 %{ grates/resource-grate.cwasm resource.cfg %} server.cwasm
```

Stack multiple ranges using recursion:
```bash
lind-wasm grates/net-routing-clamp.cwasm --ports 80-89 %{ \
  grates/net-routing-clamp.cwasm --ports 443-443 %{ grates/mtls-grate.cwasm %} \
  http-server.cwasm \
%}
```

## How it works

1. **Startup**: Parses `--ports` and the `%{ ... %}` block. Forks a child cage and registers lifecycle handlers (register_handler, exec, fork, exit) on it.

2. **Clamp phase**: The child cage execs the first grate in the `%{` block. Any `register_handler` calls from that grate are intercepted — the net-routing-clamp allocates alt syscall numbers and builds a routing table. When `%}` is reached, the clamp phase ends, the socket-tracking handlers are installed on the cage, and the real program execs.

3. **Runtime routing**: For each intercepted syscall:
   - **bind/connect**: Reads the sockaddr, extracts the port. If the port is in range, marks the fd as clamped (via fdtables `perfdinfo=1`) and routes to the child grate's handler. A non-blocking connect that returns `EINPROGRESS` marks the fd too.
   - **accept/accept4**: If the listening socket is clamped, the accepted fd inherits that status.
   - **sendto/sendmsg**: Checks both the fd and the destination port (`addr` for sendto, `msg_name` for sendmsg).
   - **read/write/recvmsg/etc.**: Routes based on whether the fd is clamped.
   - **close/dup/dup2/dup3/fcntl(F_DUPFD)**: Maintains fd tracking and clamped status inheritance.
   - **fork**: The child gets its parent's routes and clamped fds, so the policy follows every process the program forks.

A call is routed only if the child grate registered a handler for it; otherwise it goes to the kernel unchanged.

## Intercepted syscalls

| Category | Syscalls | Installed |
|----------|----------|-----------|
| Socket tracking | socket, bind, connect, accept, accept4, close, dup, dup2, dup3, fcntl | Always |
| I/O | read, write, readv, writev, sendto, recvfrom, sendmsg, recvmsg, listen, shutdown | When the child grate registers the call |
| Process lifecycle | clone, clone3, exec, exit_group, register_handler | Always |

The tracking calls are installed whatever the child grate registers. A grate that handles only `write` still has its handler reached for every socket on a clamped port, because the clamp itself sees the `socket`, `bind` and `connect` that came before.

## Limitations

- A socket bound to port 0 is not clamped, even if the kernel then picks a port in the range.
- The sockaddr is read once to decide the route and again by the kernel; a second thread can change it in between.
- A clamped socket closed by exec (close-on-exec) keeps its mark until that fd number is closed, or handed out again by `socket`, `accept`, `dup` or `fcntl`. A file opened on the number in between is treated as clamped.

## Building

```bash
cd rust-grates/net-routing-clamp
cargo lind_compile --output-dir grates
```

## Testing

```bash
# Compile the test
lind-clang -s test/net_routing_test.c

# Run with testing-grate as the clamped grate (stubs bind/connect/etc.)
lind-wasm grates/net-routing-clamp.cwasm \
  --ports 8080-8090 \
  %{ grates/testing-grate.cwasm -s 49:0,42:0,43:0 %} \
  net_routing_test.cwasm
```

The testing-grate stubs:
- `49` (bind) → returns 0
- `42` (connect) → returns 0
- `43` (accept) → returns 0

`test/net_port_policy_test.c` covers the opposite case, a clamped grate that registers only `write` and `sendmsg`:

```bash
lind-clang -s test/net_port_policy_test.c

lind-wasm grates/net-routing-clamp.cwasm \
  --ports 8080-8090 \
  %{ grates/testing-grate.cwasm -s 1:166,46:167 %} \
  net_port_policy_test.cwasm
```

It checks that writes are routed for sockets reached through connect, accept, accept4, dup, dup2, dup3, fcntl, a non-blocking connect and a forked child, that `sendmsg` is routed by `msg_name`, and that other ports and pipes are left alone.
