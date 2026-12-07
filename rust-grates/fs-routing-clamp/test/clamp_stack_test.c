// Checks that every grate of every clamp block sees the calls routed to it.
//
// Run as:
//
//   fs-routing-clamp --prefix /tmp/a %{
//       fs-routing-clamp --prefix /tmp/a/in %{ testing-grate -s 2:-166 %}
//       testing-grate -s 83:-167
//       testing-grate -s 21:-168
//   %}
//   fs-routing-clamp --prefix /tmp/b %{ testing-grate -s 83:-169 %}
//   clamp_stack_test
//
// Each testing-grate fails one call with an errno of its own, so the errno
// tells which grate answered:
//
//   166  open    inside the clamp nested in the first block
//   167  mkdir   grate that follows the nested clamp, not the last of its block
//   168  access  last grate of the first block
//   169  mkdir   block of the second clamp
//
// The same answers are expected from the program, a child, a grandchild, and
// the program after it re-executes itself with clamp markers in its argv.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define OUTSIDE_DIR "/tmp/clamp_stack_outside"

static int tests_run = 0;
static int tests_passed = 0;

#define CHECK(who, desc, cond)                                                 \
    do {                                                                       \
        tests_run++;                                                           \
        if (cond) {                                                            \
            printf("  PASS: [%s] %s\n", who, desc);                            \
            tests_passed++;                                                    \
        } else {                                                               \
            printf("  FAIL: [%s] %s (ret=%d errno=%d: %s)\n", who, desc, ret,  \
                   errno, strerror(errno));                                    \
        }                                                                      \
        fflush(stdout);                                                        \
    } while (0)

static void check_routing(const char *who) {
    int ret;

    errno = 0;
    ret = mkdir("/tmp/a/x", 0755);
    CHECK(who, "mkdir in first block reaches the grate before the last one",
          ret == -1 && errno == 167);

    errno = 0;
    ret = access("/tmp/a/x", F_OK);
    CHECK(who, "access in first block reaches the last grate",
          ret == -1 && errno == 168);

    errno = 0;
    ret = open("/tmp/a/in/f", O_RDONLY);
    CHECK(who, "open under the nested prefix reaches the nested block",
          ret == -1 && errno == 166);
    if (ret >= 0)
        close(ret);

    errno = 0;
    ret = mkdir("/tmp/a/in/d", 0755);
    CHECK(who, "mkdir under the nested prefix stops at the outer block",
          ret == -1 && errno == 167);

    errno = 0;
    ret = mkdir("/tmp/b/x", 0755);
    CHECK(who, "mkdir in second block reaches its grate",
          ret == -1 && errno == 169);

    errno = 0;
    ret = access("/tmp/b/x", F_OK);
    CHECK(who, "access in second block is not answered by the first block",
          ret == -1 && errno == ENOENT);

    errno = 0;
    ret = mkdir(OUTSIDE_DIR, 0755);
    CHECK(who, "mkdir outside both prefixes reaches the kernel", ret == 0);

    errno = 0;
    ret = rmdir(OUTSIDE_DIR);
    CHECK(who, "rmdir outside both prefixes reaches the kernel", ret == 0);
}

// Runs the checks in a forked child and returns how many of them failed
// there, or -1 if the child could not be run.
static int check_in_child(const char *who, int depth) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0)
        return -1;

    if (pid == 0) {
        int failed_below = 0;
        check_routing(who);
        if (depth > 1)
            failed_below = check_in_child("grandchild", depth - 1);
        int failed = tests_run - tests_passed;
        if (failed_below != 0)
            failed += failed_below < 0 ? 1 : failed_below;
        _exit(failed > 100 ? 100 : failed);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

int main(int argc, char **argv) {
    int ret;

    if (argc > 1) {
        // Second run, started by the exec below.
        check_routing("after exec");
        printf("\n=== after exec: %d/%d passed ===\n", tests_passed, tests_run);
        return tests_passed == tests_run ? 0 : 1;
    }

    printf("=== fs-routing-clamp stack test ===\n");

    check_routing("program");

    ret = check_in_child("child", 2);
    CHECK("program", "child and grandchild saw the same routing", ret == 0);

    printf("\n=== before exec: %d/%d passed ===\n", tests_passed, tests_run);
    if (tests_passed != tests_run)
        return 1;
    fflush(stdout);

    // Clamp markers in the argv of a later exec must not change the routing.
    char *next[] = {argv[0], "%}", "%{", "again", NULL};
    execv(argv[0], next);
    printf("  FAIL: exec %s (errno=%d: %s)\n", argv[0], errno, strerror(errno));
    return 1;
}
