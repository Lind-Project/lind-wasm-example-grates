// Checks where rename, link, mkdirat and their *at forms go.
//
// Run as:
//
//   fs-routing-clamp --prefix /tmp/atc %{
//       testing-grate -s 82:-170,86:-171,258:-169,264:-167,265:-172,316:-168
//   %} at_calls_test
//
// testing-grate fails each call with an errno of its own, so the errno tells
// that the call reached the clamped grates:
//
//   167 renameat   168 renameat2   169 mkdirat
//   170 rename     171 link        172 linkat
//
// A call with both paths outside the prefix must act on the real files, and a
// call with one path on each side must fail with EXDEV and change nothing.
//
// lind's glibc has no mkdirat (it fails with ENOSYS without making a call), and
// the runtime has no implementation of it either. A program can still issue
// syscall 258 itself, so that is what this test does, and only under the
// prefix, where the call is answered before it reaches the runtime.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <lind_syscall.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SYS_MKDIRAT_NR 258

#define IN "/tmp/atc"
#define OUT "/at_calls_out"

static int tests_run = 0;
static int tests_passed = 0;

#define CHECK(desc, cond)                                                      \
    do {                                                                       \
        tests_run++;                                                           \
        if (cond) {                                                            \
            printf("  PASS: %s\n", desc);                                      \
            tests_passed++;                                                    \
        } else {                                                               \
            printf("  FAIL: %s (ret=%d errno=%d: %s)\n", desc, ret, errno,     \
                   strerror(errno));                                           \
        }                                                                      \
        fflush(stdout);                                                        \
    } while (0)

// The call failed with the errno testing-grate answers it with.
#define REACHED(ret, marker) ((ret) == -1 && errno == (marker))

// mkdirat as glibc would issue it: the path pointer is in this cage's memory.
static int raw_mkdirat(int dirfd, const char *path, mode_t mode) {
    uint64_t me = (uint64_t)getpid();
    return (int)make_threei_call(SYS_MKDIRAT_NR, 0, me, me,
                                 (uint64_t)(int64_t)dirfd, me,
                                 (uint64_t)(uintptr_t)path, me | GRATE_MEMORY_FLAG,
                                 (uint64_t)mode, me, 0, me, 0, me, 0, me, 1);
}

static int touch(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    close(fd);
    return 0;
}

static int exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

int main(void) {
    int ret;

    printf("=== fs-routing-clamp rename/link/mkdirat test ===\n");

    // mkdir and open are not answered by testing-grate here, so these are real.
    mkdir(IN, 0755);
    mkdir(OUT, 0755);
    ret = touch(OUT "/a");
    CHECK("create a file outside the prefix", ret == 0);

    int in_fd = open(IN, O_RDONLY | O_DIRECTORY);
    ret = in_fd;
    CHECK("open the prefix directory", in_fd >= 0);
    int out_fd = open(OUT, O_RDONLY | O_DIRECTORY);
    ret = out_fd;
    CHECK("open the outside directory", out_fd >= 0);
    if (in_fd < 0 || out_fd < 0)
        return 1;

    printf("\n[both paths under the prefix]\n");
    errno = 0;
    ret = rename(IN "/a", IN "/b");
    CHECK("rename reaches the clamped grates", REACHED(ret, 170));
    errno = 0;
    ret = link(IN "/a", IN "/b");
    CHECK("link reaches the clamped grates", REACHED(ret, 171));
    errno = 0;
    ret = renameat(AT_FDCWD, IN "/a", AT_FDCWD, IN "/b");
    CHECK("renameat reaches the clamped grates", REACHED(ret, 167));
    errno = 0;
    ret = renameat2(AT_FDCWD, IN "/a", AT_FDCWD, IN "/b", 0);
    CHECK("renameat2 reaches the clamped grates", REACHED(ret, 168));
    errno = 0;
    ret = linkat(AT_FDCWD, IN "/a", AT_FDCWD, IN "/b", 0);
    CHECK("linkat reaches the clamped grates", REACHED(ret, 172));
    errno = 0;
    ret = raw_mkdirat(AT_FDCWD, IN "/d", 0755);
    CHECK("mkdirat reaches the clamped grates", REACHED(ret, 169));
    ret = exists(IN "/d");
    CHECK("mkdirat made nothing on the real filesystem", ret == 0);

    printf("\n[relative to a directory opened under the prefix]\n");
    errno = 0;
    ret = renameat(in_fd, "a", in_fd, "b");
    CHECK("renameat reaches the clamped grates", REACHED(ret, 167));
    errno = 0;
    ret = renameat2(in_fd, "a", in_fd, "b", 0);
    CHECK("renameat2 reaches the clamped grates", REACHED(ret, 168));
    errno = 0;
    ret = linkat(in_fd, "a", in_fd, "b", 0);
    CHECK("linkat reaches the clamped grates", REACHED(ret, 172));
    errno = 0;
    ret = raw_mkdirat(in_fd, "d", 0755);
    CHECK("mkdirat reaches the clamped grates", REACHED(ret, 169));

    printf("\n[relative to a working directory under the prefix]\n");
    ret = chdir(IN);
    CHECK("chdir into the prefix", ret == 0);
    errno = 0;
    ret = rename("a", "b");
    CHECK("rename reaches the clamped grates", REACHED(ret, 170));
    errno = 0;
    ret = renameat(AT_FDCWD, "a", AT_FDCWD, "b");
    CHECK("renameat reaches the clamped grates", REACHED(ret, 167));
    errno = 0;
    ret = raw_mkdirat(AT_FDCWD, "d", 0755);
    CHECK("mkdirat reaches the clamped grates", REACHED(ret, 169));
    ret = chdir("/");
    CHECK("chdir back", ret == 0);

    printf("\n[one path on each side]\n");
    errno = 0;
    ret = rename(OUT "/a", IN "/a");
    CHECK("rename into the prefix fails with EXDEV", ret == -1 && errno == EXDEV);
    errno = 0;
    ret = rename(IN "/a", OUT "/x");
    CHECK("rename out of the prefix fails with EXDEV", ret == -1 && errno == EXDEV);
    errno = 0;
    ret = link(OUT "/a", IN "/a");
    CHECK("link into the prefix fails with EXDEV", ret == -1 && errno == EXDEV);
    errno = 0;
    ret = renameat(AT_FDCWD, OUT "/a", AT_FDCWD, IN "/a");
    CHECK("renameat into the prefix fails with EXDEV", ret == -1 && errno == EXDEV);
    errno = 0;
    ret = renameat2(AT_FDCWD, IN "/a", AT_FDCWD, OUT "/x", 0);
    CHECK("renameat2 out of the prefix fails with EXDEV", ret == -1 && errno == EXDEV);
    errno = 0;
    ret = renameat(out_fd, "a", in_fd, "a");
    CHECK("renameat between directory fds fails with EXDEV", ret == -1 && errno == EXDEV);
    errno = 0;
    ret = linkat(out_fd, "a", in_fd, "a", 0);
    CHECK("linkat between directory fds fails with EXDEV", ret == -1 && errno == EXDEV);
    ret = exists(OUT "/a") && !exists(IN "/a") && !exists(OUT "/x");
    CHECK("nothing was moved or linked", ret);

    printf("\n[both paths outside the prefix]\n");
    errno = 0;
    ret = rename(OUT "/a", OUT "/b");
    CHECK("rename acts on the real files", ret == 0 && exists(OUT "/b") && !exists(OUT "/a"));
    errno = 0;
    ret = renameat(out_fd, "b", out_fd, "c");
    CHECK("renameat through a directory fd acts on the real files",
          ret == 0 && exists(OUT "/c") && !exists(OUT "/b"));
    errno = 0;
    ret = renameat2(AT_FDCWD, OUT "/c", AT_FDCWD, OUT "/d", 0);
    CHECK("renameat2 acts on the real files", ret == 0 && exists(OUT "/d") && !exists(OUT "/c"));
    errno = 0;
    ret = link(OUT "/d", OUT "/l1");
    CHECK("link acts on the real files", ret == 0 && exists(OUT "/l1"));
    errno = 0;
    ret = linkat(out_fd, "d", out_fd, "l2", 0);
    CHECK("linkat through a directory fd acts on the real files", ret == 0 && exists(OUT "/l2"));

    close(in_fd);
    close(out_fd);
    unlink(OUT "/a");
    unlink(OUT "/b");
    unlink(OUT "/c");
    unlink(OUT "/d");
    unlink(OUT "/x");
    unlink(OUT "/l1");
    unlink(OUT "/l2");
    rmdir(OUT);

    printf("\n=== results: %d/%d passed ===\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
