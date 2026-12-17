/*
 * Port-policy coverage test for net-routing-clamp.
 *
 * Run with a clamped grate that handles only write and sendmsg:
 *   --ports 8080-8090 %{ testing-grate.cwasm -s 1:166,46:167 %}
 *
 * testing-grate answers write (1) with 166 and sendmsg (46) with 167. The kernel
 * cannot return either for the one-byte payloads used here, so the return value
 * tells whether a call reached the clamped grate.
 *
 * The clamped grate registers none of socket, bind, connect, accept, dup or
 * fcntl. Every "routed" check below therefore depends on net-routing-clamp
 * following sockets on its own; before it did, none of them was routed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUTED_WRITE 166
#define ROUTED_SENDMSG 167

#define CLAMPED_PORT 8080
#define CLAMPED_UDP_PORT 8085
#define OTHER_PORT 9191
#define OTHER_UDP_PORT 9192

static int tests_run = 0;
static int tests_passed = 0;

#define CHECK(name, expr) do { \
    tests_run++; \
    errno = 0; \
    if (expr) { printf("PASS: %s\n", name); tests_passed++; } \
    else { printf("FAIL: %s (errno=%d)\n", name, errno); } \
} while (0)

static struct sockaddr_in make_addr(uint16_t port) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

static int listen_on(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    struct sockaddr_in addr = make_addr(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_to(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in addr = make_addr(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* write() reached the clamped grate. */
static int routed(int fd) {
    return fd >= 0 && write(fd, "x", 1) == ROUTED_WRITE;
}

/* write() went to the kernel. */
static int direct(int fd) {
    return fd >= 0 && write(fd, "x", 1) == 1;
}

static ssize_t send_one(int fd, struct sockaddr_in *to) {
    char byte = 'x';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (to) {
        msg.msg_name = to;
        msg.msg_namelen = sizeof(*to);
    }
    return sendmsg(fd, &msg, 0);
}

int main(void) {
    int pipefd[2];
    if (pipe(pipefd) < 0) {
        printf("FAIL: pipe (errno=%d)\n", errno);
        return 1;
    }

    /* ── bind / connect / accept ─────────────────────────────────────── */

    int lfd = listen_on(CLAMPED_PORT);
    CHECK("listen on clamped port", lfd >= 0);

    int c = connect_to(CLAMPED_PORT);
    CHECK("write after connect to clamped port is routed", routed(c));

    int a = accept(lfd, NULL, NULL);
    CHECK("write on fd accepted from clamped listener is routed", routed(a));

    int c2 = connect_to(CLAMPED_PORT);
    int a4 = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    CHECK("write on fd from accept4 on clamped listener is routed", routed(a4));

    /* ── duplicates keep the status ──────────────────────────────────── */

    CHECK("dup keeps the clamp", routed(dup(c)));
    CHECK("dup2 keeps the clamp", routed(dup2(c, 60)));
    CHECK("dup3 keeps the clamp", routed(dup3(c, 61, O_CLOEXEC)));
    CHECK("fcntl(F_DUPFD) keeps the clamp", routed(fcntl(c, F_DUPFD, 70)));
    CHECK("fcntl(F_DUPFD_CLOEXEC) keeps the clamp", routed(fcntl(c, F_DUPFD_CLOEXEC, 80)));

    int plain = socket(AF_INET, SOCK_STREAM, 0);
    CHECK("dup2 of a clamped fd over an unclamped socket clamps it",
          dup2(c, plain) == plain && routed(plain));

    /* ── the status does not outlive the descriptor ──────────────────── */

    int d = dup(c);
    CHECK("dup2 of a pipe over a clamped fd unclamps it",
          d >= 0 && dup2(pipefd[1], d) == d && direct(d));

    /* open() is not a call the clamp follows, and it returns the lowest free number. */
    int n = dup(c);
    close(n);
    int reused = open("/dev/null", O_WRONLY);
    CHECK("a closed clamped fd number starts unclamped when reused",
          n >= 0 && reused == n && direct(reused));

    /* ── non-blocking connect ────────────────────────────────────────── */

    int nb = socket(AF_INET, SOCK_STREAM, 0);
    int flags = fcntl(nb, F_GETFL);
    struct sockaddr_in addr = make_addr(CLAMPED_PORT);
    int set = fcntl(nb, F_SETFL, flags | O_NONBLOCK);
    int ret = connect(nb, (struct sockaddr *)&addr, sizeof(addr));
    int connect_errno = errno;
    tests_run++;
    if (set == 0 && (ret == 0 || connect_errno == EINPROGRESS)) {
        printf("PASS: non-blocking connect returns 0 or EINPROGRESS\n");
        tests_passed++;
    } else {
        printf("FAIL: non-blocking connect returns 0 or EINPROGRESS (ret=%d errno=%d)\n",
               ret, connect_errno);
    }
    CHECK("write after non-blocking connect to clamped port is routed", routed(nb));

    /* ── forked children ─────────────────────────────────────────────── */

    pid_t pid = fork();
    if (pid == 0) {
        int inherited = routed(c);
        int own = routed(connect_to(CLAMPED_PORT));
        _exit((inherited ? 0 : 1) | (own ? 0 : 2));
    }
    int status = -1;
    waitpid(pid, &status, 0);
    CHECK("forked child: inherited clamped fd is routed",
          pid > 0 && WIFEXITED(status) && !(WEXITSTATUS(status) & 1));
    CHECK("forked child: its own connect to clamped port is routed",
          pid > 0 && WIFEXITED(status) && !(WEXITSTATUS(status) & 2));

    /* ── sendmsg ─────────────────────────────────────────────────────── */

    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in clamped_dst = make_addr(CLAMPED_UDP_PORT);
    struct sockaddr_in other_dst = make_addr(OTHER_UDP_PORT);
    CHECK("sendmsg with msg_name on a clamped port is routed",
          send_one(udp, &clamped_dst) == ROUTED_SENDMSG);
    CHECK("sendmsg with msg_name on another port is not routed",
          send_one(udp, &other_dst) == 1);
    CHECK("sendmsg without msg_name on a clamped fd is routed",
          send_one(c, NULL) == ROUTED_SENDMSG);

    /* ── everything else is left alone ───────────────────────────────── */

    int olfd = listen_on(OTHER_PORT);
    int oc = connect_to(OTHER_PORT);
    CHECK("write after connect to another port is not routed", olfd >= 0 && direct(oc));
    CHECK("sendmsg without msg_name on an unclamped fd is not routed",
          send_one(oc, NULL) == 1);
    CHECK("write to a pipe is not routed", direct(pipefd[1]));

    (void)c2;
    printf("\nResult: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
