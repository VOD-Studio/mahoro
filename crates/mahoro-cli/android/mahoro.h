#ifndef MAHORO_ANDROID_H
#define MAHORO_ANDROID_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Both callbacks run synchronously on worker threads. Keep them available
 * until stop returns. Never close the socket or call start/stop from a callback. */
typedef int32_t (*mahoro_protect_fn)(int32_t socket_fd); /* nonzero on success */

/* protocol is IPPROTO_TCP or IPPROTO_UDP. Addresses are numeric, ports in host
 * order. Write a NUL-terminated UTF-8 package name when known. Return the UID
 * or a negative value when unavailable. All pointers are valid for this call. */
typedef int32_t (*mahoro_owner_fn)(int32_t protocol,
                                  const char *source, uint16_t source_port,
                                  const char *destination, uint16_t destination_port,
                                  char *package_name, size_t capacity);

/* Start one process-local service. home is an absolute, private directory.
 * The caller owns tun_fd and may close it after start returns. config is a
 * YAML or JSON byte slice, copied during the call. protect is required.
 * owner may be NULL. All functions return 0 on success or a negative errno.
 * Run these blocking calls away from the application's UI thread. */
int32_t mahoro_android_start(const char *home, const uint8_t *config, size_t length,
                             int32_t tun_fd, mahoro_protect_fn protect, mahoro_owner_fn owner);
int32_t mahoro_android_stop(void);

/* Each server is a numeric endpoint such as "192.0.2.1:53" or
 * "[2001:db8::1]:53". The list is copied and replaces the process-wide
 * system DNS list. A zero count clears it and permits a NULL pointer.
 * On invalid input the function returns -EINVAL and retains the old list. */
int32_t mahoro_android_update_system_dns(const char *const *servers, size_t count);

/* Drop cached DNS answers and release pooled connections after a network change.
 * This call is separate from replacing the system DNS list. */
int32_t mahoro_android_flush_dns(void);

#ifdef __cplusplus
}
#endif
#endif
