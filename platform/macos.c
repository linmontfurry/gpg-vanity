#define _DARWIN_C_SOURCE 1
#include "platform.h"
#include "gpu_search.h"
#include <Security/SecRandom.h>
#include <pthread/qos.h>
#include <errno.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>
int platform_random(void *out, size_t n) { return SecRandomCopyBytes(kSecRandomDefault, n, out) == errSecSuccess ? 0 : -1; }
void secure_wipe(void *data, size_t n) { volatile unsigned char *p = data; while (n--) *p++ = 0; }
unsigned platform_cpu_count(void) { long n = sysconf(_SC_NPROCESSORS_ONLN); return n > 0 ? (unsigned)n : 1; }
double platform_monotonic(void) { struct timespec t; if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1; return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
void platform_tune_worker(void) {
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
}
void platform_sleep_ms(unsigned ms) {
    struct timespec delay = {ms / 1000u, (long)(ms % 1000u) * 1000000L};
    while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {}
}
void platform_devices(void) {
    char cpu[256] = "Apple Silicon"; size_t n = sizeof(cpu);
    (void)sysctlbyname("machdep.cpu.brand_string", cpu, &n, NULL, 0);
    cpu[sizeof(cpu)-1] = 0;
    printf("CPU: %s\nLogical CPUs: %u\nCPU backend: available (pthreads)\n", cpu, platform_cpu_count());
    puts("Fast search: timestamp sweep on every core");
    gpu_print_devices();
}
