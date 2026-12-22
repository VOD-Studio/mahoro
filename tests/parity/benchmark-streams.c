// Linux LD_PRELOAD counters for the diagnostic pass ONLY. Count libc calls, not
// inlined copies, Rust task polls or kernel-internal socket copies. The parent
// requests one short write and a small send buffer only for slow receivers.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

enum operation { RX, RXV, TX, TXV, SPLICE_IN, SPLICE_OUT, COPY, WAIT, COUNT };
struct row {
    _Atomic uint64_t calls, bytes, short_io, blocked, errors, small, batch, not_writable;
};
static struct counters {
    _Atomic uint64_t pressure;
    struct row rows[COUNT];
    _Atomic uint64_t pipe_bytes[4];
} *stats;

__attribute__((constructor)) static void init(void) {
    int fd = open(getenv("MAHORO_STREAM_COUNTERS"), O_RDWR | O_CLOEXEC);
    if (fd < 0) _exit(125);
    stats = mmap(NULL, sizeof(*stats), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (stats == MAP_FAILED) _exit(125);
    close(fd);
}

// A readiness-driven writer can wait for POLLOUT without ever hitting EAGAIN.
static _Thread_local struct pollfd probe;

#define ADD(field, n) atomic_fetch_add_explicit(&row->field, (n), memory_order_relaxed)
static ssize_t record(enum operation op, size_t requested, ssize_t n) {
    if (!stats) return n;
    struct row *row = &stats->rows[op];
    ADD(calls, 1);
    if ((op == TX || op == TXV || op == SPLICE_OUT) && probe.events) {
        int saved = errno;
        // Shrink the send buffer after the first forced short write. This
        // also re-arms EPOLLOUT for writers that wait on any partial result.
        if (n > 0 && (size_t)n < requested && atomic_load(&stats->pressure) == 1) {
            int bytes = 32768;
            if (setsockopt(probe.fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes)) < 0) _exit(125);
            atomic_store(&stats->pressure, 2);
        }
        if (poll(&probe, 1, 0) == 0) ADD(not_writable, 1);
        probe.events = 0;
        errno = saved;
    }
    if (n < 0) {
        if (errno == EAGAIN) ADD(blocked, 1);
        else ADD(errors, 1);
    } else if (n > 0) {
        ADD(bytes, n);
        if ((size_t)n < requested) ADD(short_io, 1);
        if (n < 256) ADD(small, 1);
        if (n >= 32768) ADD(batch, 1);
    }
    return n;
}

// Exclude eventfd wakeups and file I/O when deriving encrypted record counts.
static int tcp(int fd) {
    int protocol;
    socklen_t len = sizeof(protocol);
    return getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &len) == 0 && protocol == IPPROTO_TCP;
}

static size_t prepare(int fd, size_t n) {
    uint64_t state = stats ? atomic_load_explicit(&stats->pressure, memory_order_relaxed) : 0;
    if (!state) return n;
    probe = (struct pollfd){.fd = fd, .events = POLLOUT};
    return state == 1 && n > 4093 ? 4093 : n;
}

static size_t total(const struct iovec *v, size_t count) {
    size_t n = 0;
    for (size_t i = 0; i < count; i++) n += v[i].iov_len;
    return n;
}

ssize_t read(int fd, void *p, size_t n) {
    if (!tcp(fd)) return syscall(SYS_read, fd, p, n);
    return record(RX, n, syscall(SYS_read, fd, p, n));
}
ssize_t recv(int fd, void *p, size_t n, int flags) {
    return record(RX, n, syscall(SYS_recvfrom, fd, p, n, flags, NULL, NULL));
}
ssize_t readv(int fd, const struct iovec *v, int count) {
    if (count <= 0 || !tcp(fd)) return syscall(SYS_readv, fd, v, count);
    return record(RXV, total(v, count), syscall(SYS_readv, fd, v, count));
}
ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
    return record(RXV, total(msg->msg_iov, msg->msg_iovlen), syscall(SYS_recvmsg, fd, msg, flags));
}
ssize_t write(int fd, const void *p, size_t n) {
    if (!tcp(fd)) return syscall(SYS_write, fd, p, n);
    return record(TX, n, syscall(SYS_write, fd, p, prepare(fd, n)));
}
ssize_t send(int fd, const void *p, size_t n, int flags) {
    return record(TX, n, syscall(SYS_sendto, fd, p, prepare(fd, n), flags, NULL, 0));
}
// Called only when the total exceeds the pressure limit. Both vectored
// entry points must submit a real prefix without touching the caller's iovecs.
static struct iovec prefix(const struct iovec *v, size_t limit) {
    while (!v->iov_len) v++;
    struct iovec first = *v;
    if (first.iov_len > limit) first.iov_len = limit;
    return first;
}

ssize_t writev(int fd, const struct iovec *v, int count) {
    if (count <= 0 || !tcp(fd)) return syscall(SYS_writev, fd, v, count);
    size_t n = total(v, count);
    size_t limit = prepare(fd, n);
    if (limit < n) {
        struct iovec first = prefix(v, limit);
        return record(TXV, n, syscall(SYS_writev, fd, &first, 1));
    }
    return record(TXV, n, syscall(SYS_writev, fd, v, count));
}
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    size_t n = total(msg->msg_iov, msg->msg_iovlen);
    size_t limit = prepare(fd, n);
    if (limit < n) {
        struct iovec first = prefix(msg->msg_iov, limit);
        struct msghdr partial = *msg;
        partial.msg_iov = &first;
        partial.msg_iovlen = 1;
        return record(TXV, n, syscall(SYS_sendmsg, fd, &partial, flags));
    }
    return record(TXV, n, syscall(SYS_sendmsg, fd, msg, flags));
}
ssize_t splice(int in, loff_t *in_off, int out, loff_t *out_off, size_t n, unsigned flags) {
    int sending = tcp(out);
    ssize_t moved = syscall(SYS_splice, in, in_off, out, out_off, sending ? prepare(out, n) : n, flags);
    if (!sending && moved > 0 && stats) {
        // A best-effort pipe resize can fail under the per-UID page limit.
        // A short splice alone does not tell us the capacity of the pipe.
        int capacity = fcntl(out, F_GETPIPE_SZ);
        if (capacity <= 0) _exit(125);
        int bucket = capacity <= 8192 ? 0 : capacity <= 65536 ? 1 : capacity <= 131072 ? 2 : 3;
        atomic_fetch_add_explicit(&stats->pipe_bytes[bucket], moved, memory_order_relaxed);
    }
    return record(sending ? SPLICE_OUT : SPLICE_IN, n, moved);
}
void *memcpy(void *dest, const void *src, size_t n) {
    record(COPY, n, n);
    return memmove(dest, src, n);
}
int epoll_wait(int fd, struct epoll_event *events, int count, int timeout) {
    return record(WAIT, 0, epoll_pwait(fd, events, count, timeout, NULL));
}
