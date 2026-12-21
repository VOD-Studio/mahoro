// Linux/glibc test instrumentation only. Count calls crossing the allocator ABI,
// not glibc-internal allocations, mappings, or arena overhead. No per-block header:
// malloc_usable_size and alignment must keep working in the measured program.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef __GLIBC__
#error This probe requires glibc
#endif

// Calling glibc directly avoids recursive dlsym allocations during startup.
extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void *__libc_memalign(size_t, size_t);
extern void __libc_free(void *);

enum field { ALLOCATIONS, REQUESTED, BLOCKS, LIVE, PEAK, FREES, FIELDS };
static _Atomic uint64_t startup[FIELDS];
static _Atomic uint64_t *counts = startup;
_Static_assert(sizeof(startup) == 6 * sizeof(uint64_t), "unexpected counter layout");

static void detach_child(void) {
    counts = startup;
}

__attribute__((constructor)) static void attach(void) {
    const char *path = getenv("MAHORO_BENCH_ALLOCATIONS");
    if (!path || getenv("MAHORO_BENCH_ALLOCATIONS_ATTACHED")) return;
    int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) _exit(125);
    void *map = mmap(NULL, sizeof(startup), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) _exit(125);
    // Forked and exec'd helpers must not contribute to the parent's totals.
    if (pthread_atfork(NULL, NULL, detach_child) ||
        setenv("MAHORO_BENCH_ALLOCATIONS_ATTACHED", "1", 1)) _exit(125);
    counts = map;
    for (int i = 0; i < FIELDS; ++i) counts[i] = startup[i];
}

static void *record(void *ptr, size_t requested, size_t replaced) {
    if (!ptr) return NULL;
    atomic_fetch_add_explicit(&counts[ALLOCATIONS], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&counts[REQUESTED], requested, memory_order_relaxed);
    if (!replaced) atomic_fetch_add_explicit(&counts[BLOCKS], 1, memory_order_relaxed);
    uint64_t delta = (uint64_t)malloc_usable_size(ptr) - replaced;
    uint64_t live = atomic_fetch_add_explicit(&counts[LIVE], delta, memory_order_relaxed) + delta;
    uint64_t peak = atomic_load_explicit(&counts[PEAK], memory_order_relaxed);
    while (live > peak && !atomic_compare_exchange_weak_explicit(
               &counts[PEAK], &peak, live, memory_order_relaxed, memory_order_relaxed)) {}
    return ptr;
}

void *malloc(size_t size) {
    return record(__libc_malloc(size), size, 0);
}

void *calloc(size_t count, size_t size) {
    return record(__libc_calloc(count, size), count * size, 0);
}

void free(void *ptr) {
    if (!ptr) return;
    atomic_fetch_add_explicit(&counts[FREES], 1, memory_order_relaxed);
    atomic_fetch_sub_explicit(&counts[BLOCKS], 1, memory_order_relaxed);
    atomic_fetch_sub_explicit(&counts[LIVE], malloc_usable_size(ptr), memory_order_relaxed);
    __libc_free(ptr);
}

void *realloc(void *ptr, size_t size) {
    if (!ptr) return malloc(size);
    if (!size) {
        free(ptr);
        return NULL;
    }
    // Preserve the original allocation on failure. A successful resize counts
    // one request, but neither opens another block nor closes the old one.
    size_t replaced = malloc_usable_size(ptr);
    return record(__libc_realloc(ptr, size), size, replaced);
}

void *memalign(size_t alignment, size_t size) {
    return record(__libc_memalign(alignment, size), size, 0);
}

void *aligned_alloc(size_t alignment, size_t size) {
    if (!alignment || (alignment & (alignment - 1))) {
        errno = EINVAL;
        return NULL;
    }
    return memalign(alignment, size);
}

int posix_memalign(void **out, size_t alignment, size_t size) {
    if (alignment < sizeof(void *) || (alignment & (alignment - 1))) return EINVAL;
    int saved = errno;
    void *ptr = memalign(alignment, size);
    errno = saved;
    if (!ptr) return ENOMEM;
    *out = ptr;
    return 0;
}
