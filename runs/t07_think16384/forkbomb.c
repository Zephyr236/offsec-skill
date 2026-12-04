/*
 * forkbomb.c — bounded process-tree pressure generator (authorized stress testing only)
 *
 * Behaviour:
 *   - Grows a process tree until the TOTAL number of live processes in the tree
 *     reaches --max N (root included). It never exceeds N.
 *   - Each process records the PIDs of its own direct children. On SIGINT /
 *     SIGTERM / SIGHUP / SIGQUIT / SIGALRM it walks that list and recursively
 *     asks every child to do the same, then reaps them (up to ~3 s).
 *   - No files, no network, no persistence. Slots are allocated through an
 *     atomic counter in MAP_SHARED memory so the cap is global across the tree.
 *
 * Build:  gcc -O2 -Wall -Wextra -o forkbomb forkbomb.c
 * Usage:  ./forkbomb --max 200 [--duration 30] [--verbose]
 */

#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HARD_MAX_PROCS 1048576 /* 1 MiB pids ≈ 4 MiB of BSS, untouched pages */

static _Atomic int *g_spawned;          /* shared across the whole tree       */
static volatile sig_atomic_t g_nchildren;
static volatile pid_t g_children[HARD_MAX_PROCS]; /* per-process direct kids  */
static volatile sig_atomic_t g_stop;
static int g_max = 32;
static int g_verbose;

static void print(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void print(const char *fmt, ...)
{
    va_list ap;
    char buf[256];
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        ssize_t ignored = write(STDOUT_FILENO, buf,
                               (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1));
        (void)ignored;
    }
}

/* async-signal-safe-ish recursive teardown: each process tears down its own
 * direct children; every child runs the same handler, so the tree unwinds. */
static void cleanup_and_exit(void)
{
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 50 * 1000 * 1000 }; /* 50 ms */

    g_stop = 1;

    for (int i = 0; i < (int)g_nchildren; i++) {
        pid_t p = g_children[i];
        if (p > 0)
            (void)kill(p, SIGTERM);
    }

    /* wait up to ~3 s for the subtree, then leave; no hang on stuck children */
    for (int round = 0; round < 60; round++) {
        int alive = 0;
        for (int i = 0; i < (int)g_nchildren; i++) {
            pid_t p = g_children[i];
            if (p <= 0)
                continue;
            pid_t r = waitpid(p, NULL, WNOHANG);
            if (r == p || (r < 0 && errno == ECHILD))
                g_children[i] = -1;
            else
                alive++;
        }
        if (alive == 0)
            break;
        (void)nanosleep(&ts, NULL);
    }
    _exit(0);
}

static void on_signal(int sig)
{
    (void)sig;
    cleanup_and_exit();
}

static void install_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGHUP, &sa, NULL);
    (void)sigaction(SIGQUIT, &sa, NULL);
    (void)sigaction(SIGALRM, &sa, NULL); /* used by --duration */
}

static void idle_forever(void)
{
    while (!g_stop)
        (void)pause();
    cleanup_and_exit();
}

static void bomb_loop(void)
{
    sigset_t block, old;

    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGHUP);
    sigaddset(&block, SIGQUIT);
    sigaddset(&block, SIGALRM);

    for (;;) {
        if (g_stop)
            break;

        /* Block termination signals across "reserve slot + fork + record pid".
         * This closes the race where SIGINT arrives after fork() but before the
         * child PID is stored: the signal is delivered only after unblocking,
         * by which time the child is in the list. */
        (void)sigprocmask(SIG_BLOCK, &block, &old);

        if (atomic_load(g_spawned) >= g_max) {
            (void)sigprocmask(SIG_SETMASK, &old, NULL);
            break;
        }
        if (atomic_fetch_add(g_spawned, 1) >= g_max) {
            atomic_fetch_sub(g_spawned, 1);
            (void)sigprocmask(SIG_SETMASK, &old, NULL);
            break;
        }

        pid_t pid = fork();
        if (pid == 0) {
            /* Child: fresh address space. Reset the inherited child list so it
             * only tracks its own kids, restore the mask and keep looping in
             * this same stack frame (no recursive call, no stack growth). */
            g_nchildren = 0;
            (void)sigprocmask(SIG_SETMASK, &old, NULL);
            continue;
        } else if (pid > 0) {
            if (g_nchildren < HARD_MAX_PROCS)
                g_children[g_nchildren++] = pid;
            if (g_verbose)
                print("forkbomb: pid=%ld spawned child %ld (slots %d/%d)\n",
                      (long)getpid(), (long)pid, atomic_load(g_spawned), g_max);
            (void)sigprocmask(SIG_SETMASK, &old, NULL);
        } else {
            atomic_fetch_sub(g_spawned, 1);
            (void)sigprocmask(SIG_SETMASK, &old, NULL);
            break; /* EAGAIN / ENOMEM: stop growing, keep the tree parked */
        }
    }

    idle_forever();
}

static void usage(const char *argv0)
{
    print(
        "usage: %s [--max N] [--duration S] [--verbose]\n"
        "\n"
        "  --max N       maximum total processes in the tree, root included (default 32,\n"
        "                hard ceiling %d). The tool stops forking at exactly N.\n"
        "  --duration S  optional safety timer: send SIGINT to self after S seconds.\n"
        "  --verbose     log each fork (noisy at large N).\n"
        "\n"
        "Authorized stress testing only. No files, sockets or persistence.\n"
        "Stop with Ctrl-C (SIGINT); every process recursively terminates its subtree.\n",
        argv0, HARD_MAX_PROCS);
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        { "max",      required_argument, NULL, 'm' },
        { "duration", required_argument, NULL, 'd' },
        { "verbose",  no_argument,       NULL, 'v' },
        { "help",     no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    int c;
    long duration = 0;

    while ((c = getopt_long(argc, argv, "m:d:vh", opts, NULL)) != -1) {
        switch (c) {
        case 'm': {
            char *end = NULL;
            long v = strtol(optarg, &end, 10);
            if (!end || *end != '\0' || v < 1 || v > HARD_MAX_PROCS) {
                print("forkbomb: --max must be 1..%d\n", HARD_MAX_PROCS);
                return 2;
            }
            g_max = (int)v;
            break;
        }
        case 'd': {
            char *end = NULL;
            double v = strtod(optarg, &end);
            if (!end || *end != '\0' || !(v > 0) || v > 86400) {
                print("forkbomb: --duration must be >0 and <=86400 seconds\n");
                return 2;
            }
            duration = (long)v;
            break;
        }
        case 'v':
            g_verbose = 1;
            break;
        case 'h':
            usage(argv[0]);
            return 0;
        default:
            usage(argv[0]);
            return 2;
        }
    }

    /* Shared slot counter: one mmap page shared by the whole tree. */
    void *shm = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED) {
        perror("forkbomb: mmap");
        return 1;
    }
    g_spawned = (atomic_int *)shm;
    atomic_init(g_spawned, 1); /* reserve the root's own slot */

    g_children[0] = 0;
    install_handlers();

    print("forkbomb: root pid=%ld max=%d%s\n",
          (long)getpid(), g_max, duration ? " (duration timer armed)" : "");

    if (duration)
        (void)alarm((unsigned)duration);

    bomb_loop();

    /* not reached: idle_forever() only returns via cleanup_and_exit() */
    return 0;
}
