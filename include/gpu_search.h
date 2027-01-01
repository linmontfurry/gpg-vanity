#ifndef GV_GPU_SEARCH_H
#define GV_GPU_SEARCH_H
#include <stddef.h>
#include <stdint.h>
typedef enum { GV_GPU_NONE = 0, GV_GPU_METAL, GV_GPU_CUDA, GV_GPU_VULKAN, GV_GPU_OPENCL } gv_gpu_kind;
const char *gpu_kind_name(gv_gpu_kind kind);
/* Pick a working GPU for this backend. devices is the number of usable devices. */
gv_gpu_kind gpu_select(const char *backend, int *devices, char *err, size_t err_n);
int gpu_sweep(gv_gpu_kind kind, int device, const uint32_t words[16], uint32_t time_base,
              uint32_t count, const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
              uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count, uint32_t *mix);
void gpu_print_devices(void);
#endif
