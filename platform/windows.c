#define _CRT_SECURE_NO_WARNINGS 1
#define WIN32_LEAN_AND_MEAN 1
#include "platform.h"
#include <windows.h>
#include <stdio.h>
#include <process.h>
#include <intrin.h>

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
    /* Use Windows Cryptographic API for high-quality randomness */
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        return -1;
    }

    unsigned char *p = (unsigned char *)out;
    size_t remaining = n;
    while (remaining > 0) {
        DWORD chunk = remaining > 1048576 ? 1048576 : (DWORD)remaining;
        if (!CryptGenRandom(hProv, chunk, p)) {
            CryptReleaseContext(hProv, 0);
            return -1;
        }
        p += chunk;
        remaining -= chunk;
    }

    CryptReleaseContext(hProv, 0);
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
    printf("Metal: macOS only\n");
}

/* Windows pthread emulation helpers - for use with pthread_fixes.c */
void win32_thread_start_func(void *arg) {
    void **args = (void **)arg;
    void (*func)(void *) = (void (*)(void *))args[0];
    void *param = args[1];
    free(args);
    func(param);
}
