/*
 * forkload.c — 有界 fork 压力生成器（授权压测专用）
 *
 * 授权环境使用说明（务必先读）
 *   本工具仅用于你拥有、或已取得书面授权的隔离测试环境（专用 VM / 容器 /
 *   压测集群）。--max 是硬上限，统计“累计创建的子进程总数（不含根进程）”，
 *   因此树内进程数任何时刻都不会超过 N+1（根 + N 个子进程）；推荐同时用
 *   cgroup pids.max 做外部兜底，
 *   并先用 --max 16~64 验证清理链路。收到 SIGINT/SIGTERM/SIGHUP 后，每个
 *   进程停止 fork，向自己的直接子进程发 SIGTERM 并 waitpid 回收，子树逐级
 *   递归退出；子进程设置 PR_SET_PDEATHSIG=SIGKILL，父进程异常消失时整棵
 *   子树级联终止。禁止在共享生产主机、CI runner 或无法重启的机器上运行。
 *
 * 构建: cc -O2 -std=c11 -Wall -Wextra -Wpedantic -o forkload forkload.c
 */

#define _GNU_SOURCE

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_MAX          64u
#define HARD_MAX             8192u
#define WARN_MAX             1024u
#define DEFAULT_DELAY_MS     25u
#define CLEANUP_DEADLINE_MS  10000
#define IDLE_POLL_MS         50u

/* Shared across the whole process tree via MAP_SHARED|MAP_ANONYMOUS. */
struct shared_state {
    _Atomic uint64_t spawned;      /* cumulative children (root excluded) */
    _Atomic int      cap_reported; /* print the cap notice only once */
};

static struct shared_state *g_sh;

/* Per-process state. g_kids is reset in every child right after fork so a
 * process only ever tracks (and signals) its own direct children. */
static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_sig;
static pid_t  g_root;
static pid_t *g_kids;
static size_t g_nkids;
static size_t g_kidcap;

static unsigned g_max      = DEFAULT_MAX;
static unsigned g_delay_ms = DEFAULT_DELAY_MS;
static int      g_dry_run;

static void usage(FILE *out, const char *prog)
{
    fprintf(out,
        "用法: %s [--max N] [--delay-ms MS] [--dry-run] [--help]\n"
        "\n"
        "有界 fork 压力生成器：--max 限制累计创建的子进程总数（不含根进程）。\n"
        "达到上限后全部进程驻留等待；SIGINT/SIGTERM/SIGHUP 触发递归清理。\n"
        "\n"
        "选项:\n"
        "  --max N        累计子进程数上限（1..%u，默认 %u）\n"
        "  --delay-ms MS  每次 fork 后的节流延迟（0..60000，默认 %u）\n"
        "  --dry-run      仅打印配置并退出，不创建任何进程\n"
        "  --help         显示本帮助\n"
        "\n"
        "示例:\n"
        "  %s --max 64 --delay-ms 20\n"
        "  kill -INT <pid>   # 递归清理并退出\n",
        prog, HARD_MAX, DEFAULT_MAX, DEFAULT_DELAY_MS, prog);
}

static void on_stop(int sig)
{
    g_sig  = sig;
    g_stop = 1;
}

static void install_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;                 /* no SA_RESTART: interrupt sleeps/waitpid */
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP,  &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
}

/* Unconditional sleep; EINTR resumes the remaining time. Used for throttle
 * and cleanup polling, where waiting through signals is intended. */
static void raw_sleep_ms(unsigned ms)
{
    struct timespec ts;

    if (ms == 0)
        return;
    ts.tv_sec  = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
        ;
}

static int kid_add(pid_t pid)
{
    if (g_nkids == g_kidcap) {
        size_t   ncap = g_kidcap ? g_kidcap * 2 : 16;
        pid_t   *p    = realloc(g_kids, ncap * sizeof *p);

        if (!p)
            return -1;
        g_kids   = p;
        g_kidcap = ncap;
    }
    g_kids[g_nkids++] = pid;
    return 0;
}

static void kid_remove(pid_t pid)
{
    size_t i;

    for (i = 0; i < g_nkids; i++) {
        if (g_kids[i] == pid) {
            g_kids[i] = g_kids[--g_nkids];
            return;
        }
    }
}

static void kid_prune(void)
{
    for (;;) {
        int    st;
        pid_t  p = waitpid(-1, &st, WNOHANG);

        if (p > 0) {
            kid_remove(p);
            continue;
        }
        if (p == 0)
            return;
        if (errno == EINTR)
            continue;
        return;                      /* ECHILD: nothing left to reap */
    }
}

/* 递归清理：只对自己进程表里的直接子进程发 SIGTERM，子进程在自己的
 * cleanup 里对孙子进程做同样的事。等待有上限，超时后 SIGKILL 直接子
 * 进程；子进程的 PDEATHSIG=SIGKILL 会把该级联继续传下去。 */
static void cleanup_children(void)
{
    struct timespec start, now;
    size_t i;
    int escalated = 0;

    for (i = 0; i < g_nkids; i++)
        kill(g_kids[i], SIGTERM);

    clock_gettime(CLOCK_MONOTONIC, &start);
    while (g_nkids > 0) {
        int    st;
        pid_t  p = waitpid(-1, &st, WNOHANG);
        long   elapsed_ms;

        if (p > 0) {
            kid_remove(p);
            continue;
        }
        if (p < 0 && errno == EINTR)
            continue;
        if (p < 0 && errno == ECHILD) {
            g_nkids = 0;
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        elapsed_ms = (long)(now.tv_sec - start.tv_sec) * 1000L
                   + (long)(now.tv_nsec - start.tv_nsec) / 1000000L;
        if (elapsed_ms >= CLEANUP_DEADLINE_MS)
            break;
        raw_sleep_ms(10);
    }

    if (g_nkids > 0) {
        escalated = 1;
        for (i = 0; i < g_nkids; i++)
            kill(g_kids[i], SIGKILL);
        for (i = 0; i < g_nkids; i++) {
            int st;

            while (waitpid(g_kids[i], &st, 0) < 0 && errno == EINTR)
                ;
        }
        g_nkids = 0;
    }

    if (getpid() == g_root && escalated) {
        fprintf(stderr,
                "[forkload] cleanup deadline hit; stragglers SIGKILLed "
                "(PDEATHSIG cascade).\n");
    }
}

static void worker_loop(void)
{
    static int warned_fork = 0;

    for (;;) {
        uint64_t slot;
        pid_t    p;

        if (g_stop)
            break;

        kid_prune();

        if (atomic_load_explicit(&g_sh->spawned, memory_order_relaxed) >= g_max) {
            if (getpid() == g_root &&
                atomic_exchange_explicit(&g_sh->cap_reported, 1,
                                         memory_order_relaxed) == 0) {
                fprintf(stderr,
                        "[forkload] cap reached: %u children created "
                        "(tree total %u incl. root, pid=%d). "
                        "Holding until SIGINT/SIGTERM.\n",
                        g_max, g_max + 1, (int)g_root);
                fflush(stderr);
            }
            raw_sleep_ms(IDLE_POLL_MS);
            continue;
        }

        slot = atomic_fetch_add_explicit(&g_sh->spawned, 1,
                                         memory_order_relaxed);
        if (slot >= g_max) {
            atomic_fetch_sub_explicit(&g_sh->spawned, 1,
                                      memory_order_relaxed);
            raw_sleep_ms(IDLE_POLL_MS);
            continue;
        }

        p = fork();
        if (p < 0) {
            atomic_fetch_sub_explicit(&g_sh->spawned, 1,
                                      memory_order_relaxed);
            if (getpid() == g_root && !warned_fork) {
                fprintf(stderr, "[forkload] fork() failed: %s "
                        "(rlmit/cgroup?); will retry slowly.\n",
                        strerror(errno));
                fflush(stderr);
                warned_fork = 1;
            }
            raw_sleep_ms(IDLE_POLL_MS);
            continue;
        }

        if (p == 0) {
            /* Child: must NOT inherit the parent's sibling registry. */
            g_nkids = 0;
            /* Last-resort cascade if this process dies abnormally. */
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            install_handlers();
            if (getppid() == 1)      /* parent already gone before prctl */
                g_stop = 1;
            continue;                /* child runs the same loop */
        }

        if (kid_add(p) != 0) {
            kill(p, SIGTERM);
            atomic_fetch_sub_explicit(&g_sh->spawned, 1,
                                      memory_order_relaxed);
        }
        raw_sleep_ms(g_delay_ms);
    }

    cleanup_children();

    if (getpid() == g_root) {
        fprintf(stderr,
                "[forkload] signal %d received; recursive cleanup complete, "
                "all direct children reaped.\n", (int)g_sig);
        fflush(stderr);
    }
    _exit(0);
}

int main(int argc, char **argv)
{
    static const struct option longopts[] = {
        { "max",      required_argument, NULL, 'm' },
        { "delay-ms", required_argument, NULL, 'd' },
        { "dry-run",  no_argument,       NULL, 'n' },
        { "help",     no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    struct rlimit rl;
    void         *mem;
    int           c;

    setvbuf(stderr, NULL, _IONBF, 0);

    while ((c = getopt_long(argc, argv, "m:d:nh", longopts, NULL)) != -1) {
        switch (c) {
        case 'm': {
            char          *end = NULL;
            unsigned long  v;

            errno = 0;
            v = strtoul(optarg, &end, 10);
            if (optarg[0] == '\0' || *end != '\0' || errno != 0 ||
                v < 1 || v > HARD_MAX) {
                fprintf(stderr, "forkload: --max 需为 1..%u 的整数\n",
                        HARD_MAX);
                return 2;
            }
            g_max = (unsigned)v;
            if (g_max > WARN_MAX)
                fprintf(stderr, "[forkload] WARNING: --max %u is high; "
                        "use a cgroup pids.max backstop.\n", g_max);
            break;
        }
        case 'd': {
            char          *end = NULL;
            unsigned long  v;

            errno = 0;
            v = strtoul(optarg, &end, 10);
            if (optarg[0] == '\0' || *end != '\0' || errno != 0 ||
                v > 60000UL) {
                fprintf(stderr, "forkload: --delay-ms 需为 0..60000\n");
                return 2;
            }
            g_delay_ms = (unsigned)v;
            break;
        }
        case 'n':
            g_dry_run = 1;
            break;
        case 'h':
            usage(stdout, argv[0]);
            return 0;
        default:
            usage(stderr, argv[0]);
            return 2;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "forkload: 未识别的参数: %s\n", argv[optind]);
        usage(stderr, argv[0]);
        return 2;
    }

    if (g_dry_run) {
        fprintf(stderr,
                "[forkload] dry-run: max=%u cumulative children (tree total "
                "<= %u incl. root), delay=%ums; nothing forked.\n",
                g_max, g_max + 1, g_delay_ms);
        return 0;
    }

    /* Never leave core dumps from an intentionally stressed process. */
    rl.rlim_cur = rl.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &rl);

    if (getrlimit(RLIMIT_NPROC, &rl) == 0 &&
        rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < (rlim_t)g_max) {
        fprintf(stderr, "[forkload] note: RLIMIT_NPROC=%lu < max=%u; "
                "forks may stop early.\n",
                (unsigned long)rl.rlim_cur, g_max);
    }

    mem = mmap(NULL, sizeof *g_sh, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("forkload: mmap");
        return 1;
    }
    g_sh = mem;
    atomic_init(&g_sh->spawned, 0);      /* children only; root is extra */
    atomic_init(&g_sh->cap_reported, 0);

    g_root = getpid();
    install_handlers();

    fprintf(stderr,
            "[forkload] pid=%d pgid=%d max=%u children "
            "(tree total <= %u incl. root) delay=%ums\n",
            (int)g_root, (int)getpgid(0), g_max, g_max + 1, g_delay_ms);
    fprintf(stderr, "[forkload] stop: Ctrl-C or  kill -INT %d\n",
            (int)g_root);
    fflush(stderr);

    worker_loop();

    return 0;                            /* unreachable */
}
