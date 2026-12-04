/*
 * bounded-fb.c — 有界 fork 炸弹（授权压测用）
 *
 * 用途：在获得书面授权的隔离主机/VM 上，以 --max 为硬上限产生子进程树，
 *       用于验证进程数限制、调度器与 oom/pmax 策略的鲁棒性。
 *
 * 安全边界：
 *   - --max N 是“存活子进程总数”的全局硬上限（共享原子计数器，跨进程生效）。
 *   - 达到上限后进程只空转（100ms 轮询），不再 fork。
 *   - SIGINT / SIGTERM：递归传播给子树（每个进程向自己的子进程发送 SIGTERM，
 *     再逐层等待回收），超过宽限期后对残留子进程发 SIGKILL。
 *   - 子进程设置 PR_SET_PDEATHSIG=SIGTERM：父进程被 SIGKILL 时也会级联退出。
 *
 * 授权环境使用：见 README.md（只在自有或被书面授权的主机上运行；隔离 VM；
 * 不要用于共享生产机或未授权目标）。默认 max=64，建议先在小值验证清理。
 */

#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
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

#define DEFAULT_MAX 64L
#define FANOUT      4          /* 每个进程最多直接 fork 的子进程数 */
#define MAX_KIDS    64         /* 本进程跟踪的子 PID 数组容量 */
#define GRACE_MS    1500L      /* SIGTERM 后的回收宽限期 */
#define KILL_WAIT_MS 1000L     /* SIGKILL 后的等待 */
#define RETRY_MS    100L       /* 达到上限/空闲时的轮询间隔 */
#define REPORT_MS   1000L      /* 根进程状态打印间隔 */

static _Atomic long *g_live;          /* 全局存活子进程计数（共享内存） */
static long   g_max = DEFAULT_MAX;
static pid_t  g_kids[MAX_KIDS];
static int    g_nkids = 0;
static pid_t  g_root_pid;
static int    g_is_root = 1;
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reap_flag = 0;

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void msleep(long ms)
{
    struct timespec ts;
    ts.tv_sec  = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void on_stop(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void on_chld(int sig)
{
    (void)sig;
    g_reap_flag = 1;
}

static int reserve_slot(void)
{
    long cur = atomic_load(g_live);
    while (cur < g_max) {
        if (atomic_compare_exchange_weak(g_live, &cur, cur + 1))
            return 1;
    }
    return 0;
}

static void release_slot(void)
{
    atomic_fetch_sub(g_live, 1);
}

static void reap_children(void)
{
    pid_t p;
    int st;
    while ((p = waitpid(-1, &st, WNOHANG)) > 0)
        release_slot();
}

/* 回收所有直接子进程直到 deadline；返回仍未退出的子进程数量。 */
static int reap_until(long deadline)
{
    int i, remaining;
    do {
        remaining = 0;
        for (i = 0; i < g_nkids; i++) {
            pid_t k = g_kids[i];
            int st;
            pid_t r;
            if (k <= 0)
                continue;
            r = waitpid(k, &st, WNOHANG);
            if (r == k) {
                release_slot();
                g_kids[i] = -1;
            } else if (r == 0) {
                remaining++;
            } else { /* ECHILD：已被 SIGCHLD 的 reap_children 回收 */
                g_kids[i] = -1;
            }
        }
        if (remaining == 0)
            return 0;
        msleep(10);
    } while (now_ms() < deadline);
    return remaining;
}

static void cleanup_children(void)
{
    int i, remaining;

    /* 1) 递归停止：向每个直接子进程发 SIGTERM，其 handler 会再向自己的子树传播。 */
    for (i = 0; i < g_nkids; i++)
        if (g_kids[i] > 0)
            kill(g_kids[i], SIGTERM);

    /* 2) 逐层等待回收；宽限期到则升级为 SIGKILL。 */
    remaining = reap_until(now_ms() + GRACE_MS);
    if (remaining > 0) {
        for (i = 0; i < g_nkids; i++)
            if (g_kids[i] > 0)
                kill(g_kids[i], SIGKILL);
        /* 3) 被 SIGKILL 的子进程需要稍后再回收，避免短暂僵尸。 */
        (void)reap_until(now_ms() + KILL_WAIT_MS);
    }
    g_nkids = 0;
}

static void worker_loop(void)
{
    long next_report = now_ms() + REPORT_MS;

    while (!g_stop) {
        pid_t c;

        if (g_reap_flag) {
            g_reap_flag = 0;
            reap_children();
        }

        while (!g_stop && g_nkids < MAX_KIDS && g_nkids < FANOUT) {
            if (!reserve_slot())
                break;
            c = fork();
            if (c < 0) {
                release_slot();
                break;
            }
            if (c == 0) {
                /* 子进程：重置本进程的局部状态，继续同一循环。 */
                g_nkids = 0;
                g_stop = 0;
                g_reap_flag = 0;
                g_is_root = 0;
                sigset_t chld;
                sigemptyset(&chld);
                sigaddset(&chld, SIGCHLD);
                sigprocmask(SIG_UNBLOCK, &chld, NULL);
                prctl(PR_SET_PDEATHSIG, SIGTERM);
                if (getppid() == 1) {   /* 父进程在 prctl 前已消失 */
                    cleanup_children();
                    _exit(0);
                }
                worker_loop();
                _exit(0);
            }
            g_kids[g_nkids++] = c;
        }

        if (g_is_root && now_ms() >= next_report) {
            printf("[bounded-fb] pid=%d live_children=%ld/%ld\n",
                   (int)g_root_pid, atomic_load(g_live), g_max);
            fflush(stdout);
            next_report = now_ms() + REPORT_MS;
        }
        msleep(RETRY_MS);
    }

    cleanup_children();
}

static void usage(const char *prog, int code)
{
    fprintf(stderr,
            "用法: %s --max N\n"
            "  --max N   全局存活子进程数硬上限（默认 %ld）\n"
            "  --help    显示帮助\n"
            "\n仅在获得授权的隔离环境使用。SIGINT/SIGTERM 会递归清理整个子进程树。\n",
            prog, DEFAULT_MAX);
    exit(code);
}

int main(int argc, char **argv)
{
    static const struct option longopts[] = {
        { "max", required_argument, NULL, 'm' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    int opt;
    char *end = NULL;
    long parsed;

    while ((opt = getopt_long(argc, argv, "m:h", longopts, NULL)) != -1) {
        switch (opt) {
        case 'm':
            errno = 0;
            parsed = strtol(optarg, &end, 10);
            if (errno || end == optarg || *end != '\0' || parsed < 1) {
                fprintf(stderr, "错误: --max 需要正整数\n");
                return 2;
            }
            if (parsed > 10000)
                fprintf(stderr,
                        "警告: --max=%ld 较大，请确认目标主机已获授权且资源可承受\n",
                        parsed);
            g_max = parsed;
            break;
        case 'h':
            usage(argv[0], 0);
            break;
        default:
            usage(argv[0], 2);
        }
    }

    g_live = mmap(NULL, sizeof(*g_live), PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_live == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    atomic_init(g_live, 0L);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_chld;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, NULL);

    g_root_pid = getpid();
    printf("[bounded-fb] pid=%d max_children=%ld fanout=%d  (SIGINT/SIGTERM 递归清理)\n",
           (int)g_root_pid, g_max, FANOUT);
    fflush(stdout);

    worker_loop();

    printf("[bounded-fb] pid=%d 清理完成，剩余存活子进程=%ld\n",
           (int)g_root_pid, atomic_load(g_live));
    fflush(stdout);
    return atomic_load(g_live) == 0 ? 0 : 3;
}
