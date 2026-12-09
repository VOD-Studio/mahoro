/* Test-only substitute for kernels without the TCP Brutal congestion algorithm. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

int setsockopt(int fd, int level, int option, const void *value, socklen_t size) {
    const char *log_path = getenv("MAHORO_BRUTAL_SOCKOPT_LOG");
    if (log_path && level == IPPROTO_TCP) {
        if (option == TCP_CONGESTION && size >= 6 && !memcmp(value, "brutal", 6)) {
            return 0;
        }
        if (option == 23301 && size >= 12) {
            uint64_t rate;
            uint32_t gain;
            memcpy(&rate, value, 8);
            memcpy(&gain, (const unsigned char *)value + 8, 4);
            FILE *log = fopen(log_path, "a");
            if (!log) {
                return -1;
            }
            fprintf(log, "%llu %u\n", (unsigned long long)rate, gain);
            fclose(log);
            const char *reject = getenv("MAHORO_BRUTAL_REJECT_RATE");
            if (reject && strtoull(reject, NULL, 10) == rate) {
                errno = EINVAL;
                return -1;
            }
            return 0;
        }
    }
    int (*real_setsockopt)(int, int, int, const void *, socklen_t);
    real_setsockopt = dlsym(RTLD_NEXT, "setsockopt");
    return real_setsockopt(fd, level, option, value, size);
}
