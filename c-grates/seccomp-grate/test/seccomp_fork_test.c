// A policy that blacklists SYS_fork has to stop fork(), whichever syscall
// number the runtime delivers it as (clone, 56, or clone3, 435).
//
//   lind-wasm grates/seccomp-grate.cwasm seccomp_fork_test.conf \
//       seccomp_fork_test.cwasm

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main() {
  pid_t pid = fork();
  if (pid == 0)
    _exit(0); // the fork was not blocked; the parent reports it

  if (pid > 0)
    waitpid(pid, NULL, 0);

  assert(pid == -1);
  assert(errno == EPERM);

  printf("PASS\n");
  return 0;
}
