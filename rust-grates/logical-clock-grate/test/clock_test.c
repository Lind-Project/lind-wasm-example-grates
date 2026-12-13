// Test for the logical-clock grate, run with LOGICAL_CLOCK_EPOCH=1700000000.
// The clock moves one millisecond per read, and ITIMER_REAL follows it: a timer's signal arrives
// at the clock read that reaches its deadline. The program's only notion of time is the number of
// clock reads it has made. Run twice, it prints the same lines.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define EPOCH 1700000000LL

static int failures = 0;

#define CHECK(name, expr) \
    do { if (expr) printf("PASS: %s\n", name); else { printf("FAIL: %s\n", name); failures++; } } while (0)

static volatile sig_atomic_t handled;
static void on_alarm(int sig) { handled += sig == SIGALRM; }

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int arm(long value_us, long interval_us, struct itimerval *old) {
    struct itimerval it;
    it.it_value.tv_sec = value_us / 1000000;
    it.it_value.tv_usec = value_us % 1000000;
    it.it_interval.tv_sec = interval_us / 1000000;
    it.it_interval.tv_usec = interval_us % 1000000;
    return setitimer(ITIMER_REAL, &it, old);
}

static long us(const struct timeval *tv) { return tv->tv_sec * 1000000L + tv->tv_usec; }

// Where the signals of the last reads() call arrived: the index of the read after which the
// handler had run, for the first MAX_AT of them.
#define MAX_AT 256
static int at[MAX_AT];

// Reads the clock n times and returns how many signals arrived.
static int reads(int n) {
    int k = 0;
    sig_atomic_t seen = handled;
    for (int i = 0; i < n; i++) {
        now_ms();
        if (handled != seen) {
            if (k < MAX_AT) at[k] = i;
            k++;
            seen = handled;
        }
    }
    return k;
}

// Whether the k signals of the last reads() call arrived after reads first, first + step, ...
static int every(int k, int first, int step) {
    for (int i = 0; i < k && i < MAX_AT; i++)
        if (at[i] != first + i * step) return 0;
    return 1;
}

static void test_clock(void) {
    struct timespec ts;
    struct timeval tv;

    int r = clock_gettime(CLOCK_REALTIME, &ts);
    CHECK("clock_gettime succeeds", r == 0);
    CHECK("the clock starts at the declared epoch", ts.tv_sec >= EPOCH && ts.tv_sec < EPOCH + 60);

    long long a = now_ms(), b = now_ms();
    CHECK("each read moves the clock 1 ms", b - a == 1);

    clock_gettime(CLOCK_MONOTONIC, &ts);
    long long c = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    CHECK("every clock id reads the same clock", c - b == 1);

    gettimeofday(&tv, NULL);
    long long d = (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
    CHECK("gettimeofday reads the same clock", d - c == 1);

    time_t t = time(NULL);
    CHECK("time reads the same clock", t >= EPOCH && t < EPOCH + 60);
}

static void test_periodic(void) {
    handled = 0;
    CHECK("setitimer succeeds", arm(50000, 50000, NULL) == 0);
    int k = reads(1010);
    arm(0, 0, NULL);
    CHECK("50 ms period: 20 signals in 1010 reads", k == 20);
    CHECK("50 ms period: one signal every 50 reads", every(k, 50, 50));
}

static void test_oneshot(void) {
    handled = 0;
    arm(30000, 0, NULL);
    int k = reads(500);
    CHECK("one-shot 30 ms: one signal", k == 1);
    CHECK("one-shot 30 ms: after 30 reads", every(k, 30, 0));
}

static void test_first_then_period(void) {
    handled = 0;
    arm(50000, 7000, NULL);
    int k = reads(1010);
    arm(0, 0, NULL);
    CHECK("50 ms, then every 7 ms: 138 signals in 1010 reads", k == 138);
    CHECK("50 ms, then every 7 ms: at reads 50, 57, 64, ...", every(k, 50, 7));
}

static void test_short_period(void) {
    handled = 0;
    arm(200, 200, NULL);
    int k = reads(100);
    arm(0, 0, NULL);
    // Several periods pass between two reads; they give one signal.
    CHECK("period shorter than a read: one signal per read", k == 99 && every(k, 1, 1));
}

static void test_time_left(void) {
    struct itimerval old;
    handled = 0;
    arm(5000000, 250000, NULL);
    for (int i = 0; i < 10; i++) now_ms();
    memset(&old, 0x11, sizeof old);
    int r = arm(1000000, 0, &old);
    CHECK("the old value is the time left", r == 0 && us(&old.it_value) == 4990000);
    CHECK("the old value has the period", us(&old.it_interval) == 250000);

    memset(&old, 0x11, sizeof old);
    r = arm(0, 0, &old);
    CHECK("a zero value takes the timer off", r == 0 && us(&old.it_value) == 1000000 && us(&old.it_interval) == 0);
    CHECK("no signal after the timer is taken off", reads(2000) == 0);

    memset(&old, 0x11, sizeof old);
    r = arm(0, 0, &old);
    CHECK("no timer: the old value is zero", r == 0 && us(&old.it_value) == 0 && us(&old.it_interval) == 0);
}

static void test_null_new_value(void) {
    struct itimerval old, *none = NULL;
    handled = 0;
    arm(3000000, 20000, NULL);
    memset(&old, 0x11, sizeof old);
    int r = setitimer(ITIMER_REAL, none, &old);
    CHECK("null new value: returns the old value", r == 0 && us(&old.it_value) == 3000000 && us(&old.it_interval) == 20000);
    CHECK("null new value: the timer is off", reads(4000) == 0);

    arm(20000, 20000, NULL);
    r = setitimer(ITIMER_REAL, none, NULL);
    CHECK("null new and old value: succeeds", r == 0);
    CHECK("null new and old value: the timer is off", reads(200) == 0);
}

static void test_alarm(void) {
    handled = 0;
    unsigned a = alarm(2);
    int k = reads(2500);
    CHECK("alarm(2): returns 0, one signal after 2000 reads", a == 0 && k == 1 && every(k, 2000, 0));

    a = alarm(3);
    unsigned b = alarm(1);
    unsigned c = alarm(0);
    CHECK("alarm returns the seconds left of the one before", a == 0 && b == 3 && c == 1);
    CHECK("alarm(0): no signal", reads(2000) == 0);
}

static void test_blocked(void) {
    sigset_t set, saved;
    handled = 0;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, &saved);
    arm(20000, 20000, NULL);
    int k = reads(100);
    arm(0, 0, NULL);
    CHECK("blocked SIGALRM: no handler runs", k == 0 && handled == 0);
    sigprocmask(SIG_SETMASK, &saved, NULL);
    // Linux keeps one pending SIGALRM; lind keeps each one that was sent.
    CHECK("blocked SIGALRM: delivered when unblocked", handled >= 1);
}

static void test_fork(void) {
    handled = 0;
    arm(20000, 20000, NULL);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) _exit(reads(200) == 0 ? 0 : 1);
    int status = -1;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    CHECK("a forked child has no timer", WIFEXITED(status) && WEXITSTATUS(status) == 0);

    // The child's 200 reads moved the clock past the parent's deadline.
    int k = reads(200);
    arm(0, 0, NULL);
    CHECK("the parent keeps its timer: 10 signals in 200 reads", k == 10 && every(k, 0, 20));
}

static void test_default_action(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGALRM, SIG_DFL);
        arm(20000, 0, NULL);
        for (int i = 0; i < 200; i++) now_ms();
        _exit(0);
    }
    int status = -1;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    int by_signal = WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM;
    int by_status = WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGALRM;
    CHECK("without a handler SIGALRM ends the process", by_signal || by_status);
}

static void test_arguments(void) {
    struct itimerval it = {{0, 0}, {0, 1000000}}, old;
    errno = 0;
    CHECK("tv_usec of a million: EINVAL", setitimer(ITIMER_REAL, &it, NULL) == -1 && errno == EINVAL);
    it.it_value.tv_usec = 0;
    it.it_value.tv_sec = -1;
    errno = 0;
    CHECK("negative tv_sec: EINVAL", setitimer(ITIMER_REAL, &it, NULL) == -1 && errno == EINVAL);
    it.it_value.tv_sec = 1;
    errno = 0;
    CHECK("unknown timer: EINVAL", setitimer(3, &it, NULL) == -1 && errno == EINVAL);

    handled = 0;
    memset(&old, 0x11, sizeof old);
    int r = setitimer(ITIMER_VIRTUAL, &it, &old);
    CHECK("ITIMER_VIRTUAL: accepted, old value zero", r == 0 && us(&old.it_value) == 0 && us(&old.it_interval) == 0);
    CHECK("ITIMER_VIRTUAL: sets no ITIMER_REAL", reads(1500) == 0);
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);

    test_clock();
    test_periodic();
    test_oneshot();
    test_first_then_period();
    test_short_period();
    test_time_left();
    test_null_new_value();
    test_alarm();
    test_blocked();
    test_fork();
    test_default_action();
    test_arguments();

    printf("%s\n", failures == 0 ? "ALL PASSED" : "SOME FAILED");
    return failures == 0 ? 0 : 1;
}
