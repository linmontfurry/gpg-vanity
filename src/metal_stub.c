#include "metal_search.h"
#include <stdio.h>
int metal_available(void) { return 0; }
void metal_print_device(void) { puts("GPU: Metal is macOS only"); }
int metal_sweep(const uint32_t words[16], uint32_t time_base, uint32_t count,
                const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count, uint32_t *mix) {
    (void)star;
    (void)words; (void)time_base; (void)count; (void)mask; (void)value;
    (void)hit_ts; (void)hit_cap; (void)hit_count; (void)mix;
    return -1;
}
