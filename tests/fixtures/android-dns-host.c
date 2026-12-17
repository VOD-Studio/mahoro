/* Controlled by android-dns-probe.go in a loopback-only AVD network. */
#include "mahoro.h"

#include <assert.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static atomic_uint sockets;

static int32_t protect(int32_t fd) {
    assert(fd >= 0);
    atomic_fetch_add(&sockets, 1);
    return 1;
}

static void ready(void) {
    puts("ok");
    fflush(stdout);
}

int main(int argc, char **argv) {
    assert(argc == 5);
    char *home = argv[1];
    FILE *file = fopen(argv[2], "r");
    assert(file != NULL);
    uint8_t config[4096];
    size_t length = fread(config, 1, sizeof(config), file);
    assert(length > 0 && feof(file) && fclose(file) == 0);
    const char *first[] = {argv[3]};
    const char *second[] = {argv[4]};
    const char *invalid[] = {argv[3], "invalid"};
    assert(mahoro_android_update_system_dns(NULL, 1) == -EINVAL);
    assert(mahoro_android_flush_dns() == 0);
    assert(mahoro_android_update_system_dns(first, 1) == 0);
    assert(mahoro_android_start(home, config, length, 3, protect, NULL) == 0);
    assert(close(3) == 0);
    ready();
    char line[64];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        if (strcmp(line, "replace\n") == 0) {
            assert(mahoro_android_update_system_dns(second, 1) == 0);
            assert(mahoro_android_update_system_dns(invalid, 2) == -EINVAL);
        } else if (strcmp(line, "flush\n") == 0) {
            assert(mahoro_android_flush_dns() == 0);
        } else if (strcmp(line, "clear\n") == 0) {
            assert(mahoro_android_update_system_dns(NULL, 0) == 0);
        } else if (strcmp(line, "stop\n") == 0) {
            assert(mahoro_android_stop() == 0);
            assert(atomic_load(&sockets) >= 7);
            ready();
            return 0;
        } else {
            return 1;
        }
        ready();
    }
    return 1;
}
