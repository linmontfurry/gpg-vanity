#include "gpu_search.h"
#include "metal_search.h"
#include "sha1_block.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#define GV_GPU_MAX 8

static void *gv_dlopen(const char *name) {
#ifdef _WIN32
    return (void *)LoadLibraryA(name);
#else
    return dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
}
static void *gv_dlsym(void *lib, const char *name) {
#ifdef _WIN32
    return (void *)(intptr_t)GetProcAddress((HMODULE)lib, name);
#else
    return dlsym(lib, name);
#endif
}
static void *gv_dlopen_any(const char *const *names) {
    for (int i = 0; names[i]; ++i) {
        void *lib = gv_dlopen(names[i]);
        if (lib) return lib;
    }
    return NULL;
}
static int load_sym(void *lib, void **dst, const char *name) {
    *dst = gv_dlsym(lib, name);
    return *dst ? 0 : -1;
}

#include "gpu_kernel.h"

static const char cuda_prefix[] =
    "#define GV_CUDA 1\n"
    "#define __kernel extern \"C\" __global__\n"
    "#define __global\n"
    "#define GV_GID (blockIdx.x * blockDim.x + threadIdx.x)\n"
    "#define GV_ATOMIC_ADD(p, v) atomicAdd((unsigned int *)(p), (unsigned int)(v))\n";

static void pack5(const uint8_t in[20], uint32_t out[5]) {
    for (int i = 0; i < 5; ++i)
        out[i] = ((uint32_t)in[4 * i] << 24) | ((uint32_t)in[4 * i + 1] << 16) |
                 ((uint32_t)in[4 * i + 2] << 8) | in[4 * i + 3];
}

typedef int (*cu_init_t)(unsigned int);
typedef int (*cu_device_get_count_t)(int *);
typedef int (*cu_device_get_t)(int *, int);
typedef int (*cu_device_get_name_t)(char *, int, int);
typedef int (*cu_device_get_attribute_t)(int *, int, int);
typedef int (*cu_device_primary_ctx_retain_t)(void **, int);
typedef int (*cu_ctx_set_current_t)(void *);
typedef int (*cu_module_load_data_t)(void **, const void *);
typedef int (*cu_module_get_function_t)(void **, void *, const char *);
typedef int (*cu_launch_kernel_t)(void *, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, void *, void **, void **);
typedef int (*cu_mem_alloc_t)(unsigned long long *, size_t);
typedef int (*cu_memcpy_htod_t)(unsigned long long, const void *, size_t);
typedef int (*cu_memcpy_dtoh_t)(void *, unsigned long long, size_t);
typedef int (*cu_memset_d8_t)(unsigned long long, unsigned char, size_t);
typedef int (*cu_ctx_synchronize_t)(void);
typedef int (*nvrtc_create_t)(void **, const char *, const char *, int, const char **, const char **);
typedef int (*nvrtc_compile_t)(void *, int, const char **);
typedef int (*nvrtc_get_ptx_size_t)(void *, size_t *);
typedef int (*nvrtc_get_ptx_t)(void *, char *);
typedef int (*nvrtc_get_log_size_t)(void *, size_t *);
typedef int (*nvrtc_get_log_t)(void *, char *);
typedef int (*nvrtc_destroy_t)(void *);

static cu_init_t p_cuInit;
static cu_device_get_count_t p_cuDeviceGetCount;
static cu_device_get_t p_cuDeviceGet;
static cu_device_get_name_t p_cuDeviceGetName;
static cu_device_get_attribute_t p_cuDeviceGetAttribute;
static cu_device_primary_ctx_retain_t p_cuDevicePrimaryCtxRetain;
static cu_ctx_set_current_t p_cuCtxSetCurrent;
static cu_module_load_data_t p_cuModuleLoadData;
static cu_module_get_function_t p_cuModuleGetFunction;
static cu_launch_kernel_t p_cuLaunchKernel;
static cu_mem_alloc_t p_cuMemAlloc;
static cu_memcpy_htod_t p_cuMemcpyHtoD;
static cu_memcpy_dtoh_t p_cuMemcpyDtoH;
static cu_memset_d8_t p_cuMemsetD8;
static cu_ctx_synchronize_t p_cuCtxSynchronize;
static nvrtc_create_t p_nvrtcCreateProgram;
static nvrtc_compile_t p_nvrtcCompileProgram;
static nvrtc_get_ptx_size_t p_nvrtcGetPTXSize;
static nvrtc_get_ptx_t p_nvrtcGetPTX;
static nvrtc_get_log_size_t p_nvrtcGetProgramLogSize;
static nvrtc_get_log_t p_nvrtcGetProgramLog;
static nvrtc_destroy_t p_nvrtcDestroyProgram;

typedef struct {
    int ordinal;
    void *context;
    void *module;
    void *function;
    unsigned long long words, mask, value, hits, hit_n;
    char name[160];
} cuda_device;

static cuda_device cuda_devs[GV_GPU_MAX];
static int cuda_count;
static int cuda_ready;
static char cuda_error[256];

extern int vulkan_init(void);
extern int vulkan_count;
extern char vulkan_error[256];
extern int opencl_init(void);
extern int opencl_count;
extern char opencl_error[256];
extern int opencl_sweep(int device, const uint32_t words[16], uint32_t time_base, uint32_t count,
                        const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                        uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count);
extern void opencl_print(void);
extern int vulkan_sweep(int device, const uint32_t words[16], uint32_t time_base, uint32_t count,
                        const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                        uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count);
extern void vulkan_print(void);

static int cuda_bind(void *cuda, void *nvrtc) {
    if (load_sym(cuda, (void **)&p_cuInit, "cuInit") ||
        load_sym(cuda, (void **)&p_cuDeviceGetCount, "cuDeviceGetCount") ||
        load_sym(cuda, (void **)&p_cuDeviceGet, "cuDeviceGet") ||
        load_sym(cuda, (void **)&p_cuDeviceGetName, "cuDeviceGetName") ||
        load_sym(cuda, (void **)&p_cuDeviceGetAttribute, "cuDeviceGetAttribute") ||
        load_sym(cuda, (void **)&p_cuDevicePrimaryCtxRetain, "cuDevicePrimaryCtxRetain") ||
        load_sym(cuda, (void **)&p_cuCtxSetCurrent, "cuCtxSetCurrent") ||
        load_sym(cuda, (void **)&p_cuModuleLoadData, "cuModuleLoadData") ||
        load_sym(cuda, (void **)&p_cuModuleGetFunction, "cuModuleGetFunction") ||
        load_sym(cuda, (void **)&p_cuLaunchKernel, "cuLaunchKernel") ||
        load_sym(cuda, (void **)&p_cuMemAlloc, "cuMemAlloc") ||
        load_sym(cuda, (void **)&p_cuMemcpyHtoD, "cuMemcpyHtoD") ||
        load_sym(cuda, (void **)&p_cuMemcpyDtoH, "cuMemcpyDtoH") ||
        load_sym(cuda, (void **)&p_cuMemsetD8, "cuMemsetD8") ||
        load_sym(cuda, (void **)&p_cuCtxSynchronize, "cuCtxSynchronize")) return -1;
    if (load_sym(nvrtc, (void **)&p_nvrtcCreateProgram, "nvrtcCreateProgram") ||
        load_sym(nvrtc, (void **)&p_nvrtcCompileProgram, "nvrtcCompileProgram") ||
        load_sym(nvrtc, (void **)&p_nvrtcGetPTXSize, "nvrtcGetPTXSize") ||
        load_sym(nvrtc, (void **)&p_nvrtcGetPTX, "nvrtcGetPTX") ||
        load_sym(nvrtc, (void **)&p_nvrtcGetProgramLogSize, "nvrtcGetProgramLogSize") ||
        load_sym(nvrtc, (void **)&p_nvrtcGetProgramLog, "nvrtcGetProgramLog") ||
        load_sym(nvrtc, (void **)&p_nvrtcDestroyProgram, "nvrtcDestroyProgram")) return -1;
    return 0;
}

static int cuda_compile(cuda_device *dev, int major, int minor) {
    size_t prefix_n = strlen(cuda_prefix);
    size_t body_n = strlen(gpu_kernel_source);
    char *source = malloc(prefix_n + body_n + 1);
    if (!source) return -1;
    memcpy(source, cuda_prefix, prefix_n);
    memcpy(source + prefix_n, gpu_kernel_source, body_n + 1);
    void *prog = NULL;
    if (p_nvrtcCreateProgram(&prog, source, "sweep.cu", 0, NULL, NULL)) {
        free(source);
        return -1;
    }
    free(source);
    char arch[48];
    snprintf(arch, sizeof(arch), "--gpu-architecture=compute_%d%d", major, minor);
    const char *opts[] = {arch};
    int rc = p_nvrtcCompileProgram(prog, 1, opts);
    if (rc) {
        size_t log_n = 0;
        p_nvrtcGetProgramLogSize(prog, &log_n);
        char log[512];
        if (log_n > sizeof(log)) log_n = sizeof(log);
        if (log_n) p_nvrtcGetProgramLog(prog, log);
        log[sizeof(log) - 1] = 0;
        snprintf(cuda_error, sizeof(cuda_error), "NVRTC failed: %.180s", log);
        p_nvrtcDestroyProgram(&prog);
        return -1;
    }
    size_t ptx_n = 0;
    if (p_nvrtcGetPTXSize(prog, &ptx_n) || ptx_n < 2 || ptx_n > 8u << 20) {
        p_nvrtcDestroyProgram(&prog);
        return -1;
    }
    char *ptx = malloc(ptx_n);
    if (!ptx) {
        p_nvrtcDestroyProgram(&prog);
        return -1;
    }
    rc = p_nvrtcGetPTX(prog, ptx);
    p_nvrtcDestroyProgram(&prog);
    if (rc || p_cuModuleLoadData(&dev->module, ptx) || p_cuModuleGetFunction(&dev->function, dev->module, "sweep_sha1")) {
        free(ptx);
        return -1;
    }
    free(ptx);
    return 0;
}

static int cuda_init(void) {
    if (cuda_ready) return cuda_count > 0 ? 0 : -1;
    cuda_ready = 1;
    static const char *const cuda_names[] = {
#ifdef _WIN32
        "nvcuda.dll",
#else
        "libcuda.so.1", "libcuda.so",
#endif
        NULL
    };
    static const char *const nvrtc_names[] = {
#ifdef _WIN32
        "nvrtc64_130_0.dll", "nvrtc64_120_0.dll", "nvrtc64_110_0.dll", "nvrtc64.dll",
#else
        "libnvrtc.so", "libnvrtc.so.12", "libnvrtc.so.11",
#endif
        NULL
    };
    void *cuda = gv_dlopen_any(cuda_names);
    void *nvrtc = gv_dlopen_any(nvrtc_names);
    if (!cuda || !nvrtc || cuda_bind(cuda, nvrtc) || p_cuInit(0)) {
        snprintf(cuda_error, sizeof(cuda_error), "CUDA driver or NVRTC not found");
        return -1;
    }
    int nd = 0;
    if (p_cuDeviceGetCount(&nd) || nd <= 0) {
        snprintf(cuda_error, sizeof(cuda_error), "no CUDA device");
        return -1;
    }
    if (nd > GV_GPU_MAX) nd = GV_GPU_MAX;
    for (int i = 0; i < nd; ++i) {
        cuda_device *dev = &cuda_devs[cuda_count];
        memset(dev, 0, sizeof(*dev));
        int ordinal = 0, major = 0, minor = 0;
        if (p_cuDeviceGet(&ordinal, i)) continue;
        dev->ordinal = ordinal;
        if (p_cuDevicePrimaryCtxRetain(&dev->context, ordinal) || p_cuCtxSetCurrent(dev->context)) continue;
        p_cuDeviceGetAttribute(&major, 75, ordinal);
        p_cuDeviceGetAttribute(&minor, 76, ordinal);
        if (major < 5) continue;
        if (cuda_compile(dev, major, minor)) continue;
        if (p_cuMemAlloc(&dev->words, 80 * sizeof(uint32_t)) || p_cuMemAlloc(&dev->mask, 40) || p_cuMemAlloc(&dev->value, 20) ||
            p_cuMemAlloc(&dev->hits, 128) || p_cuMemAlloc(&dev->hit_n, 4)) continue;
        p_cuDeviceGetName(dev->name, (int)sizeof(dev->name), ordinal);
        dev->name[sizeof(dev->name) - 1] = 0;
        ++cuda_count;
    }
    if (!cuda_count) {
        if (!cuda_error[0]) snprintf(cuda_error, sizeof(cuda_error), "no CUDA device accepted the sweep kernel");
        return -1;
    }
    return 0;
}

static int cuda_sweep(int device, const uint32_t words[16], uint32_t time_base, uint32_t count,
                      const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                      uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count) {
    if (device < 0 || device >= cuda_count || !count) return -1;
    cuda_device *dev = &cuda_devs[device];
    if (p_cuCtxSetCurrent(dev->context)) return -1;
    static const uint8_t no_star[20];
    if (!star) star = no_star;
    uint32_t maskw[10], valuew[5];
    pack5(mask, maskw);
    pack5(star, maskw + 5);
    pack5(value, valuew);
    if (hit_cap > 32) hit_cap = 32;
    uint32_t sched[80];
    sha1_const_sched(words, sched);
    if (p_cuMemcpyHtoD(dev->words, sched, sizeof(sched)) || p_cuMemcpyHtoD(dev->mask, maskw, sizeof(maskw)) ||
        p_cuMemcpyHtoD(dev->value, valuew, 20) || p_cuMemsetD8(dev->hit_n, 0, 4)) return -1;
    unsigned int threads = (count + 3u) / 4u;
    unsigned int block = 256;
    unsigned int grid = (threads + block - 1u) / block;
    void *args[] = {
        &dev->words, &dev->mask, &dev->value, &time_base, &count, &dev->hits, &dev->hit_n, &hit_cap
    };
    if (p_cuLaunchKernel(dev->function, grid, 1, 1, block, 1, 1, 0, NULL, args, NULL) || p_cuCtxSynchronize()) return -1;
    uint32_t n = 0, found[32];
    if (p_cuMemcpyDtoH(&n, dev->hit_n, 4)) return -1;
    if (n > hit_cap) n = hit_cap;
    if (n && hit_ts && p_cuMemcpyDtoH(found, dev->hits, n * 4u)) return -1;
    if (n && hit_ts) memcpy(hit_ts, found, n * sizeof(uint32_t));
    if (hit_count) *hit_count = n;
    return 0;
}

const char *gpu_kind_name(gv_gpu_kind kind) {
    if (kind == GV_GPU_CUDA) return "cuda";
    if (kind == GV_GPU_VULKAN) return "vulkan";
    if (kind == GV_GPU_OPENCL) return "opencl";
    if (kind == GV_GPU_METAL) return "metal";
    return "cpu-sweep";
}

static int gpu_self_test(gv_gpu_kind kind, int device) {
    uint8_t pub[32], fingerprint[20], mask[20];
    for (int i = 0; i < 32; ++i) pub[i] = (uint8_t)(i * 7 + 1);
    uint32_t words[16], created = 1700000000u, hits[4], n = 0;
    pgp_fingerprint_words(pub, created, words);
    sha1_block64(words, fingerprint);
    memset(mask, 0xff, sizeof(mask));
    if (gpu_sweep(kind, device, words, created + 8u, 16, mask, fingerprint, NULL, hits, 4, &n, NULL)) return -1;
    for (uint32_t i = 0; i < n; ++i) if (hits[i] == created) return 0;
    return -1;
}

gv_gpu_kind gpu_select(const char *backend, int *devices, char *err, size_t err_n) {
    if (devices) *devices = 0;
    if (err && err_n) err[0] = 0;
    if (!backend) return GV_GPU_NONE;
    int want_cuda = !strcmp(backend, "auto") || !strcmp(backend, "cuda");
    int want_vulkan = !strcmp(backend, "auto") || !strcmp(backend, "vulkan");
    int want_opencl = !strcmp(backend, "auto") || !strcmp(backend, "opencl");
    int want_metal = !strcmp(backend, "auto") || !strcmp(backend, "metal");
    if (want_cuda && cuda_init() == 0) {
        if (gpu_self_test(GV_GPU_CUDA, 0) == 0) {
            if (devices) *devices = cuda_count;
            return GV_GPU_CUDA;
        }
        snprintf(cuda_error, sizeof(cuda_error), "CUDA sweep self-test failed");
    }
    if (want_metal && metal_available()) {
        if (gpu_self_test(GV_GPU_METAL, 0) == 0) {
            if (devices) *devices = 1;
            return GV_GPU_METAL;
        }
    }
    if (want_vulkan && vulkan_init() == 0) {
        if (gpu_self_test(GV_GPU_VULKAN, 0) == 0) {
            if (devices) *devices = vulkan_count;
            return GV_GPU_VULKAN;
        }
        snprintf(vulkan_error, sizeof(vulkan_error), "Vulkan sweep self-test failed");
    }
    if (want_opencl && opencl_init() == 0) {
        if (gpu_self_test(GV_GPU_OPENCL, 0) == 0) {
            if (devices) *devices = opencl_count;
            return GV_GPU_OPENCL;
        }
        snprintf(opencl_error, sizeof(opencl_error), "OpenCL sweep self-test failed");
    }
    if (err && err_n && strcmp(backend, "auto")) {
        const char *why = !strcmp(backend, "cuda") ? cuda_error :
                          !strcmp(backend, "vulkan") ? vulkan_error :
                          !strcmp(backend, "opencl") ? opencl_error : "GPU sweep is unavailable";
        snprintf(err, err_n, "%s", why[0] ? why : "GPU sweep is unavailable");
    }
    return GV_GPU_NONE;
}

int gpu_sweep(gv_gpu_kind kind, int device, const uint32_t words[16], uint32_t time_base,
              uint32_t count, const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
              uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count, uint32_t *mix) {
    if (mix) *mix = 0;
    if (hit_count) *hit_count = 0;
    if (kind == GV_GPU_METAL) return metal_sweep(words, time_base, count, mask, value, star, hit_ts, hit_cap, hit_count, mix);
    if (kind == GV_GPU_CUDA) return cuda_sweep(device, words, time_base, count, mask, value, star, hit_ts, hit_cap, hit_count);
    if (kind == GV_GPU_VULKAN) return vulkan_sweep(device, words, time_base, count, mask, value, star, hit_ts, hit_cap, hit_count);
    if (kind == GV_GPU_OPENCL) return opencl_sweep(device, words, time_base, count, mask, value, star, hit_ts, hit_cap, hit_count);
    return -1;
}

void gpu_print_devices(void) {
    if (cuda_init() == 0) {
        for (int i = 0; i < cuda_count; ++i) printf("CUDA GPU %d: %s\n", i, cuda_devs[i].name);
    } else {
        printf("CUDA: %s\n", cuda_error[0] ? cuda_error : "unavailable");
    }
    vulkan_print();
    opencl_print();
    metal_print_device();
}
