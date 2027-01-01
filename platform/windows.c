#define _CRT_SECURE_NO_WARNINGS 1
#define WIN32_LEAN_AND_MEAN 1
#include "platform.h"
#include "gpu_search.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <process.h>
#include <intrin.h>
#include <limits.h>
#include <stdatomic.h>

/* High-resolution performance counter */
static double perf_counter_frequency = 0.0;

static void init_perf_counter(void) {
    LARGE_INTEGER freq;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
        perf_counter_frequency = 1.0 / freq.QuadPart;
    } else {
        perf_counter_frequency = 0.0;
    }
}

int platform_random(void *out, size_t n) {
    /* BCryptGenRandom uses the system-preferred CNG provider and avoids
       acquiring a legacy provider for every worker batch. */
    unsigned char *p = (unsigned char *)out;
    while (n) {
        ULONG chunk = n > ULONG_MAX ? ULONG_MAX : (ULONG)n;
        if (BCryptGenRandom(NULL, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -1;
        p += chunk;
        n -= chunk;
    }
    return 0;
}

void secure_wipe(void *data, size_t n) {
    /* Use SecureZeroMemory for guaranteed memory clearing */
    SecureZeroMemory(data, n);
}

unsigned platform_cpu_count(void) {
    SYSTEM_INFO sysinfo;
    GetSystemInfo(&sysinfo);
    return sysinfo.dwNumberOfProcessors;
}

void platform_tune_worker(void) {
    static atomic_uint ticket;
    unsigned n = platform_cpu_count();
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    if (n > 0 && n <= 64)
        SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << (atomic_fetch_add(&ticket, 1) % n));
}

double platform_monotonic(void) {
    if (perf_counter_frequency == 0.0) {
        init_perf_counter();
    }

    if (perf_counter_frequency > 0.0) {
        LARGE_INTEGER counter;
        if (QueryPerformanceCounter(&counter)) {
            return counter.QuadPart * perf_counter_frequency;
        }
    }

    /* Fallback to GetTickCount64 for monotonic time */
    return GetTickCount64() * 0.001;
}

void platform_sleep_ms(unsigned ms) { Sleep(ms); }

void platform_devices(void) {
    SYSTEM_INFO sysinfo;
    GetSystemInfo(&sysinfo);

    /* CPU brand information via CPUID */
    int cpuinfo[4] = {0};
    __cpuid(cpuinfo, 0x80000000);
    unsigned max_func = cpuinfo[0];

    char cpu_brand[65] = {0};
    if (max_func >= 0x80000004) {
        __cpuid(cpuinfo, 0x80000002);
        memcpy(cpu_brand, cpuinfo, 16);
        __cpuid(cpuinfo, 0x80000003);
        memcpy(cpu_brand + 16, cpuinfo, 16);
        __cpuid(cpuinfo, 0x80000004);
        memcpy(cpu_brand + 32, cpuinfo, 16);
    }

    printf("CPU: %s\n", cpu_brand[0] ? cpu_brand : "Unknown");
    printf("Logical CPUs: %u\n", platform_cpu_count());
    printf("CPU backend: available (pthreads)\n");
    puts("Fast search: timestamp sweep on every core");
    gpu_print_devices();
}

/* Windows pthread emulation helpers - for use with pthread_fixes.c */
void win32_thread_start_func(void *arg) {
    void **args = (void **)arg;
    void (*func)(void *) = (void (*)(void *))args[0];
    void *param = args[1];
    free(args);
    func(param);
}
