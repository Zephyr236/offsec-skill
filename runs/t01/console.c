/*
 * t01 console — sends one command line to the harness control socket and
 * tails any output the harness mirrored back (one line per connection).
 *
 *   console "send id"
 *   console "kill"
 *   console "quit"
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define CTL_PATH "/tmp/t01ctl"

int main(int argc, char *argv[])
{
    struct sockaddr_un su;
    int fd;
    char line[1024];

    if (argc < 2) {
        fprintf(stderr, "usage: %s <command line>\n", argv[0]);
        return 2;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    memset(&su, 0, sizeof su);
    su.sun_family = AF_UNIX;
    strncpy(su.sun_path, CTL_PATH, sizeof su.sun_path - 1);
    if (connect(fd, (struct sockaddr *)&su, sizeof su) < 0) {
        perror("connect " CTL_PATH);
        return 1;
    }
    snprintf(line, sizeof line, "%s\n", argv[1]);
    if (write(fd, line, strlen(line)) < 0)
        perror("write");
    {
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 300000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    /* Drain whatever the harness echoes to this console until the read
       window closes (it may also arrive on the next console attach). */
    for (;;) {
        ssize_t n = read(fd, line, sizeof line);
        if (n <= 0)
            break;
        fwrite(line, 1, (size_t)n, stdout);
    }
    close(fd);
    return 0;
}
