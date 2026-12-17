/* Invoked by android-tun-probe.go inside the disposable network namespace. */
#include "mahoro.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static atomic_uint sockets;
static atomic_uint owners;
static atomic_uint denied;

static void handle_signal(int signal) {
    (void)signal;
}

static int32_t protect(int32_t fd) {
    int type;
    socklen_t length = sizeof(type);
    assert(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) == 0);
    assert(type == SOCK_STREAM || type == SOCK_DGRAM);
    struct sockaddr_storage addr;
    length = sizeof(addr);
    assert(getpeername(fd, (struct sockaddr *)&addr, &length) == -1 && errno == ENOTCONN);
    assert(getsockname(fd, (struct sockaddr *)&addr, &length) == 0);
    if (addr.ss_family == AF_INET) {
        assert(((struct sockaddr_in *)&addr)->sin_port == 0);
    } else {
        assert(addr.ss_family == AF_INET6 && ((struct sockaddr_in6 *)&addr)->sin6_port == 0);
    }
    if (access("deny", F_OK) == 0) {
        atomic_fetch_add(&denied, 1);
        return 0;
    }
    atomic_fetch_add(&sockets, 1);
    return 1;
}

static int32_t owner(int32_t protocol, const char *source, uint16_t source_port,
                     const char *destination, uint16_t destination_port,
                     char *package, size_t capacity) {
    assert(protocol == IPPROTO_TCP || protocol == IPPROTO_UDP);
    assert(source_port != 0 && destination_port == 18080);
    assert((strcmp(source, "10.237.91.1") == 0 && strcmp(destination, "198.18.0.2") == 0) ||
           (strcmp(source, "fd00:27f::1") == 0 && strcmp(destination, "fd00:27e::2") == 0));
    assert(capacity >= sizeof("org.mahoro.fixture"));
    memcpy(package, "org.mahoro.fixture", sizeof("org.mahoro.fixture"));
    atomic_fetch_add(&owners, 1);
    return 12345;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    const char *home = argv[1];
    assert(chdir(home) == 0);
    uint8_t config[8192];
    FILE *file = fopen(argv[2], "r");
    assert(file != NULL);
    size_t size = fread(config, 1, sizeof(config), file);
    assert(size > 0 && feof(file));
    assert(fclose(file) == 0);
    int backup = dup(3);
    assert(backup > 4);
    assert(signal(SIGTERM, handle_signal) != SIG_ERR);
    assert(mahoro_android_start(home, config, size, 3, NULL, NULL) == -EINVAL);
    assert(mahoro_android_start(home, config, size, -1, protect, owner) == -EBADF);
    assert(mahoro_android_start(home, config, size, 4, protect, owner) == -EIO);
    int occupied = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in controller = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(19090)
    };
    assert(occupied >= 0 && bind(occupied, (struct sockaddr *)&controller, sizeof(controller)) == 0);
    assert(mahoro_android_start(home, config, size, 3, protect, owner) == -EIO);
    assert(close(occupied) == 0);
    assert(mahoro_android_start(home, config, size, 3, protect, owner) == 0);
    struct sigaction signal_action;
    assert(sigaction(SIGTERM, NULL, &signal_action) == 0 && signal_action.sa_handler == handle_signal);
    assert(mahoro_android_start(home, config, size, 3, protect, owner) == -EBUSY);
    assert(close(3) == 0);
    for (unsigned i = 0; access("stop", F_OK) != 0; i++) {
        assert(i < 2000);
        usleep(10000);
    }
    assert(mahoro_android_stop() == 0);
    assert(mahoro_android_stop() == 0);
    assert(atomic_load(&sockets) >= 8 && atomic_load(&owners) >= 8);
    assert(atomic_load(&denied) > 0);
    assert(mahoro_android_start(home, config, size, backup, protect, NULL) == 0);
    assert(mahoro_android_stop() == 0);
    assert(fcntl(backup, F_GETFD) >= 0 && close(backup) == 0);
    puts("embedded callbacks and restart passed");
    return 0;
}
