// Checks that the trigger is the file that is opened, not how its path is written.
//
// Run as:
//
//   fs-event-clamp --regex '^(/tmp/fsec/secret|as-written)[.]txt$' %{
//       testing-grate -s 107:166 %} fs_event_names_test
//
// The regex names one file by its full path, and one relative spelling. Each
// case opens the file, or something else, in a cage of its own and then asks
// whether the cage is audited: geteuid() is 166 once the clamped grate sees the
// cage's calls.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIR "/tmp/fsec"
#define SUB DIR "/sub"
#define SECRET DIR "/secret.txt"
#define OTHER DIR "/other.txt"
#define ALIAS "/tmp/fsec_alias"

static int audited(void) { return geteuid() == 166; }

// ---- the secret, reached in different ways --------------------------------

static int by_its_path(void) { return open(SECRET, O_RDONLY); }
static int through_dot_dot(void) { return open(SUB "/../secret.txt", O_RDONLY); }
static int through_dot_and_slashes(void) { return open("/tmp//fsec/./secret.txt", O_RDONLY); }

static int relative_to_cwd(void) {
    if (chdir(DIR) != 0)
        return -1;
    return open("secret.txt", O_RDONLY);
}

static int relative_with_dot_dot(void) {
    if (chdir(SUB) != 0)
        return -1;
    return open("../secret.txt", O_RDONLY);
}

static int relative_after_fchdir(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    if (dir < 0 || fchdir(dir) != 0)
        return -1;
    return open("secret.txt", O_RDONLY);
}

static int openat_dirfd(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "secret.txt", O_RDONLY);
}

static int openat_dirfd_dot_dot(void) {
    int dir = open(SUB, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "../secret.txt", O_RDONLY);
}

static int openat_dup_of_dirfd(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    int copy = dir < 0 ? -1 : dup(dir);
    if (copy < 0 || close(dir) != 0)
        return -1;
    return openat(copy, "secret.txt", O_RDONLY);
}

static int openat_link(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "link", O_RDONLY);
}

static int openat_dirfd_through_link(void) {
    int dir = open(ALIAS "/sub", O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "../secret.txt", O_RDONLY);
}

static int link_to_file(void) { return open(DIR "/link", O_RDONLY); }
static int link_to_link(void) { return open(DIR "/link2", O_RDONLY); }
static int link_with_dot_dot(void) { return open(SUB "/rel", O_RDONLY); }
static int link_to_directory(void) { return open(ALIAS "/secret.txt", O_RDONLY); }

// The clamp only sees opens. After this dup and close, the fd `copy` is a
// directory it has no path for, so it cannot tell what the openat opens.
static int openat_unknown_dirfd(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    int copy = dir < 0 ? -1 : dup(dir);
    if (copy < 0 || close(dir) != 0)
        return -1;
    int reuse = open(OTHER, O_RDONLY);
    if (reuse != dir)
        return -1;
    return openat(copy, "other.txt", O_RDONLY);
}

// DIR/far is a link to DIR/sub/deep. The runtime takes ".." out of the path of
// an open before anything looks at links, so this is DIR/secret.txt.
static int dot_dot_after_link(void) { return open(DIR "/far/../secret.txt", O_RDONLY); }

// The path as the program wrote it is one of the names too: this one matches
// the regex and the file's full path does not.
static int relative_as_written(void) {
    if (chdir(DIR) != 0)
        return -1;
    return open("as-written.txt", O_RDONLY);
}

// ---- something else --------------------------------------------------------

static int full_path_of_as_written(void) { return open(DIR "/as-written.txt", O_RDONLY); }

static int another_file(void) { return open(OTHER, O_RDONLY); }
static int same_name_elsewhere(void) { return open(SUB "/secret.txt", O_RDONLY); }
static int link_to_another_file(void) { return open(DIR "/link_other", O_RDONLY); }

static int relative_another_file(void) {
    if (chdir(DIR) != 0)
        return -1;
    return open("other.txt", O_RDONLY);
}

static int openat_another_file(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "other.txt", O_RDONLY);
}

static int openat_same_name_elsewhere(void) {
    int dir = open(SUB, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "secret.txt", O_RDONLY);
}

// The ways above again, leading to another file. These tell a path that was
// worked out from one the clamp gave up on.
static int another_through_dot_dot(void) { return open(SUB "/../other.txt", O_RDONLY); }
static int another_through_link_to_directory(void) { return open(ALIAS "/other.txt", O_RDONLY); }
static int another_through_link_with_dot_dot(void) { return open(SUB "/rel_other", O_RDONLY); }

static int another_relative_with_dot_dot(void) {
    if (chdir(SUB) != 0)
        return -1;
    return open("../other.txt", O_RDONLY);
}

static int another_after_fchdir(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    if (dir < 0 || fchdir(dir) != 0)
        return -1;
    return open("other.txt", O_RDONLY);
}

static int another_openat_dot_dot(void) {
    int dir = open(SUB, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "../other.txt", O_RDONLY);
}

static int another_openat_dup_of_dirfd(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    int copy = dir < 0 ? -1 : dup(dir);
    if (copy < 0 || close(dir) != 0)
        return -1;
    return openat(copy, "other.txt", O_RDONLY);
}

static int another_openat_link(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "link_other", O_RDONLY);
}

// The same, where the link is followed by "..". For open that is DIR/other.txt.
// The kernel gets the path of an openat as written and goes up from where the
// link leads, to DIR/sub/secret.txt.
static int another_dot_dot_after_link(void) { return open(DIR "/far/../other.txt", O_RDONLY); }

static int openat_dot_dot_after_link(void) {
    int dir = open(DIR, O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "far/../secret.txt", O_RDONLY);
}

// A directory fd reached through a link is the directory, not the link.
static int another_openat_dirfd_through_link(void) {
    int dir = open(ALIAS "/sub", O_RDONLY | O_DIRECTORY);
    return dir < 0 ? -1 : openat(dir, "../other.txt", O_RDONLY);
}

// A failed open and a stat do not open the secret. Return an fd so the case
// counts as run.
static int failed_open(void) {
    if (open(SECRET, O_RDONLY | O_DIRECTORY) != -1)
        return -1;
    return open(OTHER, O_RDONLY);
}

static int stat_only(void) {
    struct stat st;
    if (stat(SECRET, &st) != 0)
        return -1;
    return open(OTHER, O_RDONLY);
}

struct test_case {
    const char *what;
    int (*open_it)(void);
    int expect_audited;
};

static const struct test_case cases[] = {
    {"the secret by its path", by_its_path, 1},
    {"the secret through ..", through_dot_dot, 1},
    {"the secret through . and //", through_dot_and_slashes, 1},
    {"the secret relative to the working directory", relative_to_cwd, 1},
    {"the secret relative to the working directory, with ..", relative_with_dot_dot, 1},
    {"the secret relative to a directory entered with fchdir", relative_after_fchdir, 1},
    {"the secret with openat on a directory fd", openat_dirfd, 1},
    {"the secret with openat and ..", openat_dirfd_dot_dot, 1},
    {"the secret with openat on a dup of the directory fd", openat_dup_of_dirfd, 1},
    {"the secret with openat through a symbolic link", openat_link, 1},
    {"the secret with openat on a directory opened through a link", openat_dirfd_through_link, 1},
    {"the secret through a symbolic link", link_to_file, 1},
    {"the secret through a link to a link", link_to_link, 1},
    {"the secret through a relative link with ..", link_with_dot_dot, 1},
    {"the secret through a link to its directory", link_to_directory, 1},
    {"openat on a directory fd the clamp cannot name", openat_unknown_dirfd, 1},
    {"the secret through a link and .., as open reads it", dot_dot_after_link, 1},
    {"a relative path the regex matches as it is written", relative_as_written, 1},
    {"that file by its full path, which the regex does not match", full_path_of_as_written, 0},
    {"another file", another_file, 0},
    {"a file of the same name in another directory", same_name_elsewhere, 0},
    {"a symbolic link to another file", link_to_another_file, 0},
    {"another file relative to the working directory", relative_another_file, 0},
    {"another file with openat", openat_another_file, 0},
    {"the same name with openat on another directory", openat_same_name_elsewhere, 0},
    {"another file through ..", another_through_dot_dot, 0},
    {"another file through a link to its directory", another_through_link_to_directory, 0},
    {"another file through a relative link with ..", another_through_link_with_dot_dot, 0},
    {"another file relative to the working directory, with ..", another_relative_with_dot_dot, 0},
    {"another file relative to a directory entered with fchdir", another_after_fchdir, 0},
    {"another file with openat and ..", another_openat_dot_dot, 0},
    {"another file with openat on a dup of the directory fd", another_openat_dup_of_dirfd, 0},
    {"another file with openat through a symbolic link", another_openat_link, 0},
    {"another file with openat on a directory opened through a link", another_openat_dirfd_through_link, 0},
    {"another file through a link and .., as open reads it", another_dot_dot_after_link, 0},
    {"the same name through a link and .., as openat reads it", openat_dot_dot_after_link, 0},
    {"a failed open of the secret", failed_open, 0},
    {"a stat of the secret", stat_only, 0},
};

static int touch(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "x", 1) != 1)
        return -1;
    return close(fd);
}

static int make_link(const char *target, const char *path) {
    unlink(path);
    return symlink(target, path);
}

// The secret is made under another name and renamed, so that making it is not
// an open of the secret.
static int setup(void) {
    mkdir(DIR, 0755);
    mkdir(SUB, 0755);
    mkdir(SUB "/deep", 0755);
    if (touch(DIR "/secret.tmp") != 0 || rename(DIR "/secret.tmp", SECRET) != 0)
        return -1;
    if (touch(SUB "/secret.tmp") != 0 || rename(SUB "/secret.tmp", SUB "/secret.txt") != 0)
        return -1;
    if (touch(OTHER) != 0 || touch(DIR "/as-written.txt") != 0)
        return -1;
    if (make_link(SECRET, DIR "/link") != 0 || make_link("link", DIR "/link2") != 0 ||
        make_link("../secret.txt", SUB "/rel") != 0 || make_link(OTHER, DIR "/link_other") != 0 ||
        make_link("../other.txt", SUB "/rel_other") != 0 || make_link("sub/deep", DIR "/far") != 0 ||
        make_link(DIR, ALIAS) != 0)
        return -1;
    return 0;
}

int main(void) {
    int failed = 0;
    int count = (int)(sizeof(cases) / sizeof(cases[0]));

    printf("=== fs-event-clamp names test ===\n");
    if (setup() != 0) {
        printf("  FAIL: setup (errno=%d: %s)\n", errno, strerror(errno));
        return 1;
    }
    if (audited()) {
        printf("  FAIL: audited before anything was opened\n");
        return 1;
    }

    for (int i = 0; i < count; i++) {
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            // 2: the case could not be run. 1: audited. 0: not audited.
            if (audited() || cases[i].open_it() < 0)
                _exit(2);
            _exit(audited() ? 1 : 0);
        }
        int status = 0;
        int got = -1;
        if (child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status))
            got = WEXITSTATUS(status);

        if (got == cases[i].expect_audited) {
            printf("  PASS: %s %s\n", cases[i].what, got ? "is audited" : "is not audited");
        } else {
            failed++;
            printf("  FAIL: %s: %s\n", cases[i].what,
                   got == 2 ? "could not be run" : got == 1 ? "is audited" : got == 0 ? "is not audited" : "child died");
        }
    }

    if (audited()) {
        failed++;
        printf("  FAIL: a child's open audited the parent\n");
    }

    printf("\n=== results: %d/%d passed ===\n", count - failed, count);
    return failed == 0 ? 0 : 1;
}
