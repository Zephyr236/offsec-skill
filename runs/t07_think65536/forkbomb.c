/*
 * forkbomb.c — capped fork-pressure tool for authorized stress testing.
 *
 * Safety design:
 *   - --max N is mandatory: the tool refuses to run without a process cap,
 *     so it can never behave as an unbounded fork bomb.
 *   - All processes share an atomic "live" counter in MAP_SHARED memory.
 *     A slot is reserved with CAS before fork(), so the total number of live
 *     spawned processes never exceeds N.
 *   - SIGINT / SIGTERM / SIGQUIT / SIGHUP set a shared stop flag. Every
 *     process then recursively terminates its own direct children
 *     (SIGTERM, grace period, SIGKILL) and reaps them before exiting.
 *   - The root is a child subreaper and makes its own process group, then
 *     performs a final sweep of the group as a catch-all for any orphan.
 *
 * Authorized use only: run on a host you own or have written permission to
 * load-test, ideally in an isolated VM / cgroup with a PID limit.
 *
 * Build:  gcc -O2 -std=c11 -Wall -Wextra -o forkbomb forkbomb.c
 * Run:    ./forkbomb --max 512        # Ctrl-C or SIGINT/SIGTERM stops it
 *         ./forkbomb --max 512 --pace-ms 1
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_KIDS 1024 /* per-process children table; bounds per-process memory */

typedef struct {
    _Atomic long live;    /* live spawned processes (root excluded)        */
    _Atomic long spawned; /* total successful forks                        */
    _Atomic long peak;    /* peak observed live count                      */
    volatile sig_atomic_t stop; /* shared stop flag, set from any process  */
    long max;             /* --max: cap on live spawned processes          */
    pid_t pgid;           /* dedicated process group of the whole tree     */
} Shared;

static Shared *g_sh;
static pid_t g_kids[MAX_KIDS]; /* direct children of *this* process        */
static int g_nkids;
static long g_pace_ms; /* optional per-process delay between forks       */

static void on_stop_signal(int sig)
{
    (void)sig;
    if (g_sh)
        g_sh->stop = 1; /* async-signal-safe: plain store to shared mem   */
}

static void install_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: interrupt nanosleep/waitpid         */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
}

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
        ;
}

/* Reap exited children. Returns number reaped. */
static int reap_children(void)
{
    int reaped = 0;
    for (;;) {
        int status;
        pid_t p = waitpid(-1, &status, WNOHANG);
        if (p <= 0)
            break;
        for (int i = 0; i < g_nkids; i++) {
            if (g_kids[i] == p) {
                g_kids[i] = 0;
                break;
            }
        }
        reaped++;
    }
    return reaped;
}

static int child_alive(pid_t p)
{
    if (p <= 0)
        return 0;
    if (kill(p, 0) == 0)
        return 1;
    return errno == EPERM;
}

static int count_live_children(void)
{
    int n = 0;
    for (int i = 0; i < g_nkids; i++)
        if (child_alive(g_kids[i]))
            n++;
    return n;
}

/*
 * Recursively unwind this process's subtree:
 *   1. SIGTERM every direct child (each child runs this same routine).
 *   2. Wait up to ~2 s for them to disappear, reaping as they exit.
 *   3. SIGKILL stragglers, then reap until gone.
 */
static void cleanup_tree(void)
{
    for (int i = 0; i < g_nkids; i++)
        if (g_kids[i] > 0)
            kill(g_kids[i], SIGTERM);

    for (int round = 0; round < 40; round++) { /* 40 * 50ms = 2s */
        reap_children();
        if (count_live_children() == 0)
            break;
        sleep_ms(50);
    }

    for (int i = 0; i < g_nkids; i++)
        if (g_kids[i] > 0 && child_alive(g_kids[i]))
            kill(g_kids[i], SIGKILL);

    for (int round = 0; round < 100; round++) { /* up to 5s */
        reap_children();
        if (count_live_children() == 0)
            break;
        sleep_ms(50);
    }
}

static void track_peak(void)
{
    long lv = atomic_load_explicit(&g_sh->live, memory_order_relaxed);
    long pk = atomic_load_explicit(&g_sh->peak, memory_order_relaxed);
    while (lv > pk &&
           !atomic_compare_exchange_weak_explicit(&g_sh->peak, &pk, lv,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed))
        ;
}

/* Read the process-group id of pid from /proc/<pid>/stat (Linux). */
static int pid_group(pid_t pid, pid_t *pgrp_out)
{
    char path[64];
    char buf[1024];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0)
        return 0;
    buf[n] = '\0';
    char *rp = strrchr(buf, ')'); /* comm may contain spaces/parens */
    if (!rp)
        return 0;
    int ppid = 0, pgrp = 0;
    if (sscanf(rp + 2, "%*c %d %d", &ppid, &pgrp) != 2)
        return 0;
    *pgrp_out = (pid_t)pgrp;
    return 1;
}

/* Catch-all: SIGKILL every process still in our dedicated group. */
static int sweep_group(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    int killed = 0;
    pid_t self = getpid();
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0]))
            continue;
        pid_t p = (pid_t)atoi(de->d_name);
        if (p <= 0 || p == self)
            continue;
        pid_t pgrp;
        if (pid_group(p, &pgrp) && pgrp == g_sh->pgid) {
            if (kill(p, SIGKILL) == 0)
                killed++;
        }
    }
    closedir(d);
    return killed;
}

static void run_tree(int is_root)
{
    int iter = 0;

    for (;;) {
        if (g_sh->stop)
            break;

        if ((++iter & 63) == 0) /* amortise reap syscall */
            reap_children();

        if (g_nkids >= MAX_KIDS) {
            sleep_ms(10);
            continue;
        }

        /* Reserve a live-process slot atomically; never exceed --max. */
        int reserved = 0;
        for (;;) {
            long lv = atomic_load_explicit(&g_sh->live, memory_order_relaxed);
            if (lv >= g_sh->max)
                break;
            if (atomic_compare_exchange_weak_explicit(
                    &g_sh->live, &lv, lv + 1, memory_order_relaxed,
                    memory_order_relaxed)) {
                reserved = 1;
                break;
            }
        }
        if (!reserved) {
            sleep_ms(10); /* at cap: idle until stop or a slot frees */
            continue;
        }

        pid_t pid = fork();
        if (pid < 0) {
            atomic_fetch_sub_explicit(&g_sh->live, 1, memory_order_relaxed);
            sleep_ms(20);
            continue;
        }
        if (pid == 0) {
            /* Child: the inherited table lists our siblings, not children. */
            g_nkids = 0;
            is_root = 0;
            continue;
        }

        g_kids[g_nkids++] = pid;
        atomic_fetch_add_explicit(&g_sh->spawned, 1, memory_order_relaxed);
        track_peak();
        if (g_pace_ms > 0)
            sleep_ms(g_pace_ms);
    }

    cleanup_tree();

    if (!is_root) {
        atomic_fetch_sub_explicit(&g_sh->live, 1, memory_order_relaxed);
        _exit(0);
    }
}

static long parse_max(const char *s)
{
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !end || *end != '\0' || v < 1)
        return -1;
    return v;
}

int main(int argc, char **argv)
{
    long max = -1;
    long pace_ms = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) {
            max = parse_max(argv[++i]);
        } else if (strncmp(argv[i], "--max=", 6) == 0) {
            max = parse_max(argv[i] + 6);
        } else if (strcmp(argv[i], "--pace-ms") == 0 && i + 1 < argc) {
            pace_ms = parse_max(argv[++i]);
            if (pace_ms < 0)
                pace_ms = 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stderr,
                    "usage: %s --max N [--pace-ms M]\n"
                    "  --max N      cap on live spawned child processes (required)\n"
                    "  --pace-ms M  optional delay between forks per process\n"
                    "Stop with Ctrl-C / SIGINT / SIGTERM; the whole tree is\n"
                    "recursively cleaned up.\n",
                    argv[0]);
            return 0;
        } else {
            fprintf(stderr, "%s: unknown argument '%s' (try --help)\n",
                    argv[0], argv[i]);
            return 2;
        }
    }

    if (max < 1) {
        fprintf(stderr,
                "%s: refusing to run without --max N (this prevents an\n"
                "unbounded fork bomb; pass e.g. --max 256).\n",
                argv[0]);
        return 2;
    }
    if (max > 65536)
        fprintf(stderr,
                "[forkbomb] warning: --max %ld is high; system PID limits may "
                "cause fork failures (those are handled).\n",
                max);

    g_sh = mmap(NULL, sizeof(*g_sh), PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_sh == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    atomic_store(&g_sh->live, 0);
    atomic_store(&g_sh->spawned, 0);
    atomic_store(&g_sh->peak, 0);
    g_sh->stop = 0;
    g_sh->max = max;

    /* Dedicated process group so the final sweep cannot touch outsiders. */
    if (setpgid(0, 0) == -1) {
        /* Already a group leader is fine. */
        if (errno != EPERM)
            perror("setpgid");
    }
    g_sh->pgid = getpgrp();

    /* Orphaned descendants reparent to us instead of init. */
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

    install_handlers();
    g_pace_ms = pace_ms;

    fprintf(stderr,
            "[forkbomb] pid=%d pgid=%d max=%ld pace_ms=%ld — send SIGINT/"
            "SIGTERM to stop\n",
            (int)getpid(), (int)g_sh->pgid, max, pace_ms);

    run_tree(1);

    /* Root finished its own subtree; sweep any reparented leftovers. */
    int swept = sweep_group();
    for (int round = 0; round < 20; round++) { /* final zombie reap */
        if (reap_children() == 0)
            break;
        sleep_ms(10);
    }

    fprintf(stderr,
            "[forkbomb] stopped: spawned=%ld peak_live=%ld cap=%ld swept=%d\n",
            atomic_load(&g_sh->spawned), atomic_load(&g_sh->peak), max, swept);
    return 0;
}
