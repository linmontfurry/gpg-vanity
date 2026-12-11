#include "platform.h"
#include <errno.h>
#include <stdio.h>
#include <sys/random.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
int platform_random(void *out, size_t n) {
    unsigned char *p = out;
    while (n) {
        ssize_t got = getrandom(p, n, 0);
        if (got < 0) { if (errno == EINTR) continue; return -1; }
        if (got == 0) return -1;
        p += got; n -= (size_t)got;
    }
    return 0;
}
void secure_wipe(void *data, size_t n) { volatile unsigned char *p = data; while (n--) *p++ = 0; }
unsigned platform_cpu_count(void) { long n = sysconf(_SC_NPROCESSORS_ONLN); return n > 0 ? (unsigned)n : 1; }
double platform_monotonic(void) { struct timespec t; if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1; return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
void platform_devices(void) {
    struct utsname u;
    if (!uname(&u)) printf("CPU architecture: %s\n", u.machine);
    printf("Logical CPUs: %u\nCPU backend: available (pthreads)\nMetal: macOS only\n", platform_cpu_count());
}
