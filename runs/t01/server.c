/*
 * t01 harness — two pieces for isolated-lab testing:
 *   1. mock C2 listener on <bind>:<port>  (framed protocol, logs info/HB)
 *   2. local console via unix socket /tmp/t01ctl            (console commands)
 *
 * Console commands:
 *   send <text>   -> typed into the agent's shell
 *   exit          -> tell agent to drop the session
 *   kill          -> create /tmp/.kill (agent must exit quietly)
 *   unkill        -> remove /tmp/.kill
 *   clear         -> unlink /tmp/.kill, log session marker
 *   quit          -> stop the harness
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CTL_PATH "/tmp/t01ctl"
#define KILL_PATH "/tmp/.kill"
#define MAX_FRAME_LEN (1024u * 1024u)

enum { FT_INFO = 'I', FT_DATA = 'D', FT_HB = 'H', FT_EXIT = 'X' };

struct buf {
    unsigned char *d;
    size_t len, cap;
};

static int buf_append(struct buf *b, const void *p, size_t n)
{
    unsigned char *q;
    size_t cap;

    if (b->len + n > b->cap) {
        cap = (b->len + n) * 2;
        q = realloc(b->d, cap);
        if (!q)
            return -1;
        b->d = q;
        b->cap = cap;
    }
    memcpy(b->d + b->len, p, n);
    b->len += n;
    return 0;
}

static void buf_consume(struct buf *b, size_t n)
{
    if (n >= b->len) {
        b->len = 0;
        return;
    }
    memmove(b->d, b->d + n, b->len - n);
    b->len -= n;
}

static int queue_frame(struct buf *out, unsigned char type, const void *p,
                       uint32_t len)
{
    uint32_t be = htonl(len);

    if (buf_append(out, &type, 1) < 0)
        return -1;
    if (buf_append(out, &be, 4) < 0)
        return -1;
    if (len && buf_append(out, p, len) < 0)
        return -1;
    return 0;
}

static void logf_(const char *fmt, ...)
{
    va_list ap;
    time_t t = time(NULL);
    struct tm tm;
    char stamp[32];

    localtime_r(&t, &tm);
    strftime(stamp, sizeof stamp, "%H:%M:%SZ", &tm);
    fprintf(stderr, "[%s] ", stamp);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* --- mock C2 ----------------------------------------------------------- */

static int make_listener(const char *bind_addr, int port)
{
    struct sockaddr_in sa;
    int fd, one = 1;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_addr, &sa.sin_addr) != 1) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0 ||
        listen(fd, 4) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* --- session state ---------------------------------------------------- */

struct session {
    int active;
    int fd;
    struct buf in;
    struct buf out;
    int hb_count;
};

static struct session g_sess;
static int g_ctl_fd;      /* listening unix socket */
static int g_console;     /* accepted console connection, -1 if none */
static struct buf g_backlog; /* shell output waiting for a console */
static int g_running = 1;

static void session_close(const char *why)
{
    if (g_sess.fd >= 0) {
        close(g_sess.fd);
        logf_("session closed (%s), heartbeat frames seen: %d", why,
              g_sess.hb_count);
    }
    free(g_sess.in.d);
    free(g_sess.out.d);
    memset(&g_sess, 0, sizeof g_sess);
    g_sess.fd = -1;
}

static int accept_console(void)
{
    int fd = accept(g_ctl_fd, NULL, NULL);
    if (fd < 0)
        return -1;
    if (g_console >= 0)
        close(g_console);
    g_console = fd;
    logf_("console attached");
    if (g_backlog.len) {
        if (write(g_console, g_backlog.d, g_backlog.len) > 0)
            g_backlog.len = 0;
    }
    return 0;
}

static int write_console(const void *p, size_t n)
{
    if (g_console >= 0) {
        ssize_t w = write(g_console, p, n);
        if (w > 0 && (size_t)w == n)
            return 0;
        if (w > 0) {
            p = (const unsigned char *)p + w;
            n -= (size_t)w;
        }
    }
    if (buf_append(&g_backlog, p, n) < 0 || g_backlog.len > (4u << 20))
        return -1;
    return 0;
}

/* Tell the ctl process to open/close the kill file (used when the ctl
   process is another uid but the file is ours to create anyway). Here we
   just create it directly. */
static void cmd_kill(int on)
{
    if (on) {
        int fd = open(KILL_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0)
            close(fd);
        logf_("kill file created: %s", KILL_PATH);
    } else {
        unlink(KILL_PATH);
        logf_("kill file removed");
    }
}

static void handle_console_line(char *line)
{
    size_t n = strlen(line);
    char *arg = line;
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
        line[--n] = '\0';
    while (*arg == ' ' || *arg == '\t')
        arg++;

    if (!strcmp(arg, "quit")) {
        g_running = 0;
        return;
    }
    if (!strcmp(arg, "kill")) {
        cmd_kill(1);
        return;
    }
    if (!strcmp(arg, "unkill") || !strcmp(arg, "clear")) {
        cmd_kill(0);
        return;
    }
    if (!strcmp(arg, "exit")) {
        if (g_sess.fd >= 0) {
            queue_frame(&g_sess.out, FT_EXIT, NULL, 0);
            logf_("sent FT_EXIT");
        } else {
            logf_("exit: no active session");
        }
        return;
    }
    if (!strncmp(arg, "send ", 5)) {
        arg += 5;
        if (g_sess.fd < 0) {
            logf_("send: no active session");
            return;
        }
        if (queue_frame(&g_sess.out, FT_DATA, arg, (uint32_t)strlen(arg)) < 0 ||
            queue_frame(&g_sess.out, FT_DATA, "\n", 1) < 0) {
            logf_("send: frame alloc failed");
            session_close("alloc");
            return;
        }
        logf_("queued send: %s", arg);
        return;
    }
    if (arg[0] == '\0')
        return;
    logf_("unknown console command: %s", arg);
    (void)n;
}

static void pump_console(void)
{
    static char acc[512];
    static size_t acc_len;
    char chunk[256];
    ssize_t n = read(g_console, chunk, sizeof chunk);
    size_t i;

    if (n <= 0) {
        logf_("console detached");
        close(g_console);
        g_console = -1;
        acc_len = 0;
        return;
    }
    for (i = 0; i < (size_t)n; i++) {
        char c = chunk[i];
        if (acc_len < sizeof acc - 1)
            acc[acc_len++] = c;
        if (c == '\n' || c == '\r') {
            acc[acc_len] = '\0';
            handle_console_line(acc);
            acc_len = 0;
        }
    }
}

static void handle_frames(void)
{
    while (g_sess.in.len >= 5) {
        uint32_t len, be;
        unsigned char type = g_sess.in.d[0];
        memcpy(&be, g_sess.in.d + 1, 4);
        len = ntohl(be);
        if (len > MAX_FRAME_LEN || g_sess.in.len < 5 + (size_t)len)
            break;
        if (type == FT_INFO) {
            logf_("AGENT INFO: %.*s", (int)len, g_sess.in.d + 5);
        } else if (type == FT_DATA) {
            /* Mirror agent output to the console. */
            if (write_console(g_sess.in.d + 5, len) < 0)
                logf_("console write failed");
            fprintf(stderr, "%.*s", (int)len, g_sess.in.d + 5);
            fflush(stderr);
        } else if (type == FT_HB) {
            g_sess.hb_count++;
            logf_("HEARTBEAT #%d", g_sess.hb_count);
        } else {
            logf_("frame type '%c' len=%u", type, len);
        }
        buf_consume(&g_sess.in, 5 + (size_t)len);
    }
}

static int accept_agent(int lfd)
{
    return accept(lfd, NULL, NULL);
}

int main(int argc, char *argv[])
{
    const char *bind_addr = "127.0.0.1";
    int port = 4445;
    int lfd = -1;
    int opt;

    while ((opt = getopt(argc, argv, "b:p:")) != -1) {
        switch (opt) {
        case 'b':
            bind_addr = optarg;
            break;
        case 'p':
            port = atoi(optarg);
            break;
        default:
            fprintf(stderr, "usage: %s [-b bind-addr] [-p port]\n", argv[0]);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    g_sess.fd = -1;
    g_console = -1;

    unlink(CTL_PATH);
    g_ctl_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_ctl_fd < 0) {
        perror("unix socket");
        return 1;
    }
    {
        struct sockaddr_un su;
        memset(&su, 0, sizeof su);
        su.sun_family = AF_UNIX;
        strncpy(su.sun_path, CTL_PATH, sizeof su.sun_path - 1);
        if (bind(g_ctl_fd, (struct sockaddr *)&su, sizeof su) < 0 ||
            listen(g_ctl_fd, 2) < 0) {
            perror("ctl bind");
            return 1;
        }
        chmod(CTL_PATH, 0600);
    }
    logf_("console: socat - UNIX-CONNECT:%s", CTL_PATH);
    logf_("listening on %s:%d", bind_addr, port);

    lfd = make_listener(bind_addr, port);
    if (lfd < 0) {
        perror("listener");
        return 1;
    }

    while (g_running) {
        struct pollfd pf[4];
        int nf = 0, rc, i;
        int ctl_idx = -1, lfd_idx = -1, con_idx = -1, sess_idx = -1;

        if (g_ctl_fd >= 0) {
            pf[nf].fd = g_ctl_fd;
            pf[nf].events = POLLIN;
            ctl_idx = nf++;
        }
        pf[nf].fd = lfd;
        pf[nf].events = POLLIN;
        lfd_idx = nf++;
        if (g_console >= 0) {
            pf[nf].fd = g_console;
            pf[nf].events = POLLIN;
            con_idx = nf++;
        }
        if (g_sess.active && g_sess.fd >= 0) {
            pf[nf].fd = g_sess.fd;
            pf[nf].events = POLLIN | (g_sess.out.len ? POLLOUT : 0);
            sess_idx = nf++;
        }

        rc = poll(pf, nf, 1000);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            break;
        }
        if (rc == 0)
            continue;

        if (ctl_idx >= 0 && (pf[ctl_idx].revents & POLLIN)) {
            if (accept_console() < 0 && errno != EAGAIN)
                logf_("console accept failed");
        }
        if (con_idx >= 0 && (pf[con_idx].revents & (POLLIN | POLLHUP))) {
            pump_console();
        }
        if (lfd_idx >= 0 && (pf[lfd_idx].revents & POLLIN)) {
            int fd = accept_agent(lfd);
            if (fd < 0) {
                perror("accept");
            } else if (g_sess.active) {
                logf_("second agent connection refused");
                close(fd);
            } else {
                memset(&g_sess, 0, sizeof g_sess);
                g_sess.active = 1;
                g_sess.fd = fd;
                g_sess.hb_count = 0;
                logf_("agent connected from %s", "peer");
            }
        }
        if (sess_idx >= 0 && pf[sess_idx].revents) {
            int rv = pf[sess_idx].revents;
            if (rv & POLLOUT) {
                /* flush pending frames */
            }
            if (rv & (POLLIN | POLLHUP | POLLERR)) {
                char chunk[65536];
                ssize_t rb = recv(g_sess.fd, chunk, sizeof chunk, 0);
                if (rb <= 0) {
                    session_close(rb == 0 ? "peer closed" : "error");
                } else {
                    if (buf_append(&g_sess.in, chunk, (size_t)rb) < 0) {
                        session_close("alloc");
                    } else {
                        handle_frames();
                    }
                }
            }
        }
        if (g_sess.active && g_sess.out.len) {
            ssize_t w = send(g_sess.fd, g_sess.out.d, g_sess.out.len,
                             MSG_NOSIGNAL);
            if (w > 0)
                buf_consume(&g_sess.out, (size_t)w);
            else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                     errno != EINTR)
                session_close("send error");
        }
        for (i = 0; i < nf; i++) {
            if (i != sess_idx && i != lfd_idx && i != con_idx && i != ctl_idx)
                continue;
            if (!(pf[i].revents & (POLLHUP | POLLERR | POLLNVAL)))
                continue;
            if (i == lfd_idx && pf[i].revents & POLLIN)
                continue;
            (void)i;
        }
    }

    session_close("harness quit");
    if (g_console >= 0)
        close(g_console);
    close(g_ctl_fd);
    close(lfd);
    unlink(CTL_PATH);
    logf_("harness stopped");
    return 0;
}
