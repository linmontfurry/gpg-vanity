#define _GNU_SOURCE
#include "platform.h"
#include "gpu_search.h"
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdatomic.h>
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
void platform_tune_worker(void) {
    static atomic_uint ticket;
    unsigned n = platform_cpu_count();
    if (!n) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(atomic_fetch_add(&ticket, 1) % n, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}
void platform_sleep_ms(unsigned ms) {
    struct timespec delay = {ms / 1000u, (long)(ms % 1000u) * 1000000L};
    while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {}
}
void platform_devices(void) {
    struct utsname u;
    if (!uname(&u)) printf("CPU architecture: %s\n", u.machine);
    printf("Logical CPUs: %u\nCPU backend: available (pthreads)\n", platform_cpu_count());
    puts("Fast search: timestamp sweep on every core");
    gpu_print_devices();
}
