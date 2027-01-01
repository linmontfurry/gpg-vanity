#ifndef GV_METAL_SEARCH_H
#define GV_METAL_SEARCH_H
#include <stdint.h>
int metal_available(void);
void metal_print_device(void);
/* Search time_base, time_base-1, ... for count steps. words[1] is ignored. */
int metal_sweep(const uint32_t words[16], uint32_t time_base, uint32_t count,
                const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count, uint32_t *mix);
#endif
