#ifndef GV_PLATFORM_H
#define GV_PLATFORM_H
#include <stddef.h>
#include <stdint.h>
int platform_random(void *out, size_t n);
void secure_wipe(void *data, size_t n);
unsigned platform_cpu_count(void);
double platform_monotonic(void);
void platform_tune_worker(void);
void platform_devices(void);
void platform_sleep_ms(unsigned ms);
#endif
