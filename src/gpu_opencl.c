#include "gpu_kernel.h"
#include "sha1_block.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#define GV_OCL_MAX 8
#define CL_SUCCESS 0
#define CL_DEVICE_TYPE_GPU 4u
#define CL_DEVICE_NAME 0x102B
#define CL_DEVICE_VENDOR 0x102C
#define CL_DEVICE_VENDOR 0x102C
#define CL_DEVICE_MAX_WORK_GROUP_SIZE 0x1004
#define CL_PROGRAM_BUILD_LOG 0x1183
#define CL_MEM_READ_ONLY 4u
#define CL_MEM_WRITE_ONLY 2u
#define CL_MEM_READ_WRITE 1u

typedef int32_t cl_int;
typedef uint32_t cl_uint;
typedef uint64_t cl_ulong;
typedef struct _cl_platform_id *cl_platform_id;
typedef struct _cl_device_id *cl_device_id;
typedef struct _cl_context *cl_context;
typedef struct _cl_command_queue *cl_command_queue;
typedef struct _cl_mem *cl_mem;
typedef struct _cl_program *cl_program;
typedef struct _cl_kernel *cl_kernel;

typedef cl_int (*cl_get_platform_ids_t)(cl_uint, cl_platform_id *, cl_uint *);
typedef cl_int (*cl_get_device_ids_t)(cl_platform_id, cl_ulong, cl_uint, cl_device_id *, cl_uint *);
typedef cl_int (*cl_get_device_info_t)(cl_device_id, cl_uint, size_t, void *, size_t *);
typedef cl_context (*cl_create_context_t)(const intptr_t *, cl_uint, const cl_device_id *, void *, void *, cl_int *);
typedef cl_command_queue (*cl_create_queue_t)(cl_context, cl_device_id, cl_ulong, cl_int *);
typedef cl_command_queue (*cl_create_queue_props_t)(cl_context, cl_device_id, const cl_ulong *, cl_int *);
typedef cl_program (*cl_create_program_t)(cl_context, cl_uint, const char **, const size_t *, cl_int *);
typedef cl_int (*cl_build_program_t)(cl_program, cl_uint, const cl_device_id *, const char *, void *, void *);
typedef cl_int (*cl_get_build_info_t)(cl_program, cl_device_id, cl_uint, size_t, void *, size_t *);
typedef cl_kernel (*cl_create_kernel_t)(cl_program, const char *, cl_int *);
typedef cl_mem (*cl_create_buffer_t)(cl_context, cl_ulong, size_t, void *, cl_int *);
typedef cl_int (*cl_set_arg_t)(cl_kernel, cl_uint, size_t, const void *);
typedef cl_int (*cl_enqueue_write_t)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, const void *, cl_uint, const void *, void *);
typedef cl_int (*cl_enqueue_read_t)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, void *, cl_uint, const void *, void *);
typedef cl_int (*cl_enqueue_ndrange_t)(cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *, const size_t *, cl_uint, const void *, void *);

static cl_get_platform_ids_t p_clGetPlatformIDs;
static cl_get_device_ids_t p_clGetDeviceIDs;
static cl_get_device_info_t p_clGetDeviceInfo;
static cl_create_context_t p_clCreateContext;
static cl_create_queue_t p_clCreateCommandQueue;
static cl_create_queue_props_t p_clCreateCommandQueueWithProperties;
static cl_create_program_t p_clCreateProgramWithSource;
static cl_build_program_t p_clBuildProgram;
static cl_get_build_info_t p_clGetProgramBuildInfo;
static cl_create_kernel_t p_clCreateKernel;
static cl_create_buffer_t p_clCreateBuffer;
static cl_set_arg_t p_clSetKernelArg;
static cl_enqueue_write_t p_clEnqueueWriteBuffer;
static cl_enqueue_read_t p_clEnqueueReadBuffer;
static cl_enqueue_ndrange_t p_clEnqueueNDRangeKernel;

typedef struct {
    cl_command_queue queue;
    cl_kernel kernel;
    cl_mem words, mask, value, hits, hit_n;
    size_t local;
    char name[160];
} ocl_device;

static ocl_device ocl_devs[GV_OCL_MAX];
int opencl_count;
char opencl_error[256];
static int opencl_ready;

static void *ocl_dlopen(const char *name) {
#ifdef _WIN32
    return (void *)LoadLibraryA(name);
#else
    return dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
}
static void *ocl_dlsym(void *lib, const char *name) {
#ifdef _WIN32
    return (void *)(intptr_t)GetProcAddress((HMODULE)lib, name);
#else
    return dlsym(lib, name);
#endif
}
static int ocl_sym(void *lib, void **dst, const char *name) {
    *dst = ocl_dlsym(lib, name);
    return *dst ? 0 : -1;
}

int opencl_init(void) {
    if (opencl_ready) return opencl_count > 0 ? 0 : -1;
    opencl_ready = 1;
    const char *names[] = {
#ifdef _WIN32
        "OpenCL.dll",
#else
        "libOpenCL.so.1", "libOpenCL.so",
        "/System/Library/Frameworks/OpenCL.framework/OpenCL",
#endif
        NULL
    };
    void *lib = NULL;
    for (int i = 0; names[i]; ++i) if ((lib = ocl_dlopen(names[i]))) break;
    if (!lib ||
        ocl_sym(lib, (void **)&p_clGetPlatformIDs, "clGetPlatformIDs") ||
        ocl_sym(lib, (void **)&p_clGetDeviceIDs, "clGetDeviceIDs") ||
        ocl_sym(lib, (void **)&p_clGetDeviceInfo, "clGetDeviceInfo") ||
        ocl_sym(lib, (void **)&p_clCreateContext, "clCreateContext") ||
        ocl_sym(lib, (void **)&p_clCreateProgramWithSource, "clCreateProgramWithSource") ||
        ocl_sym(lib, (void **)&p_clBuildProgram, "clBuildProgram") ||
        ocl_sym(lib, (void **)&p_clGetProgramBuildInfo, "clGetProgramBuildInfo") ||
        ocl_sym(lib, (void **)&p_clCreateKernel, "clCreateKernel") ||
        ocl_sym(lib, (void **)&p_clCreateBuffer, "clCreateBuffer") ||
        ocl_sym(lib, (void **)&p_clSetKernelArg, "clSetKernelArg") ||
        ocl_sym(lib, (void **)&p_clEnqueueWriteBuffer, "clEnqueueWriteBuffer") ||
        ocl_sym(lib, (void **)&p_clEnqueueReadBuffer, "clEnqueueReadBuffer") ||
        ocl_sym(lib, (void **)&p_clEnqueueNDRangeKernel, "clEnqueueNDRangeKernel")) {
        snprintf(opencl_error, sizeof(opencl_error), "OpenCL runtime not found");
        return -1;
    }
    p_clCreateCommandQueue = NULL;
    p_clCreateCommandQueueWithProperties = NULL;
    (void)ocl_sym(lib, (void **)&p_clCreateCommandQueue, "clCreateCommandQueue");
    (void)ocl_sym(lib, (void **)&p_clCreateCommandQueueWithProperties, "clCreateCommandQueueWithProperties");
    if (!p_clCreateCommandQueue && !p_clCreateCommandQueueWithProperties) {
        snprintf(opencl_error, sizeof(opencl_error), "OpenCL queue entry point missing");
        return -1;
    }
    cl_platform_id platforms[8];
    cl_uint np = 0;
    if (p_clGetPlatformIDs(8, platforms, &np) != CL_SUCCESS || !np) {
        snprintf(opencl_error, sizeof(opencl_error), "no OpenCL platform");
        return -1;
    }
    for (cl_uint p = 0; p < np && opencl_count < GV_OCL_MAX; ++p) {
        cl_device_id found[GV_OCL_MAX];
        cl_uint nd = 0;
        if (p_clGetDeviceIDs(platforms[p], CL_DEVICE_TYPE_GPU, GV_OCL_MAX, found, &nd) != CL_SUCCESS) continue;
        for (cl_uint d = 0; d < nd && opencl_count < GV_OCL_MAX; ++d) {
            cl_int err = 0;
            ocl_device *dev = &ocl_devs[opencl_count];
            memset(dev, 0, sizeof(*dev));
            cl_context context = p_clCreateContext(NULL, 1, &found[d], NULL, NULL, &err);
            if (!context || err) continue;
            if (p_clCreateCommandQueue)
                dev->queue = p_clCreateCommandQueue(context, found[d], 0, &err);
            else
                dev->queue = p_clCreateCommandQueueWithProperties(context, found[d], NULL, &err);
            if (!dev->queue || err) continue;
            const char *src = gpu_kernel_source;
            size_t len = strlen(src);
            cl_program program = p_clCreateProgramWithSource(context, 1, &src, &len, &err);
            if (!program || err) continue;
            err = p_clBuildProgram(program, 1, &found[d], "-cl-std=CL1.2", NULL, NULL);
            if (err) {
                char log[512];
                p_clGetProgramBuildInfo(program, found[d], CL_PROGRAM_BUILD_LOG, sizeof(log) - 1, log, NULL);
                log[sizeof(log) - 1] = 0;
                snprintf(opencl_error, sizeof(opencl_error), "OpenCL build failed: %.180s", log);
                continue;
            }
            dev->kernel = p_clCreateKernel(program, "sweep_sha1", &err);
            if (!dev->kernel || err) continue;
            dev->words = p_clCreateBuffer(context, CL_MEM_READ_ONLY, 80 * sizeof(uint32_t), NULL, &err);
            dev->mask = p_clCreateBuffer(context, CL_MEM_READ_ONLY, 40, NULL, &err);
            dev->value = p_clCreateBuffer(context, CL_MEM_READ_ONLY, 20, NULL, &err);
            dev->hits = p_clCreateBuffer(context, CL_MEM_WRITE_ONLY, 128, NULL, &err);
            dev->hit_n = p_clCreateBuffer(context, CL_MEM_READ_WRITE, 4, NULL, &err);
            if (!dev->words || !dev->mask || !dev->value || !dev->hits || !dev->hit_n) continue;
            size_t group = 256;
            p_clGetDeviceInfo(found[d], CL_DEVICE_MAX_WORK_GROUP_SIZE, sizeof(group), &group, NULL);
            dev->local = group >= 256 ? 256 : group >= 64 ? 64 : group;
            char vendor[64] = {0}, name[96] = {0};
            p_clGetDeviceInfo(found[d], CL_DEVICE_VENDOR, sizeof(vendor), vendor, NULL);
            p_clGetDeviceInfo(found[d], CL_DEVICE_NAME, sizeof(name), name, NULL);
            snprintf(dev->name, sizeof(dev->name), "%.48s %.96s", vendor, name);
            ++opencl_count;
        }
    }
    if (!opencl_count) {
        if (!opencl_error[0]) snprintf(opencl_error, sizeof(opencl_error), "no OpenCL GPU accepted the sweep kernel");
        return -1;
    }
    return 0;
}

int opencl_sweep(int device, const uint32_t words[16], uint32_t time_base, uint32_t count,
                 const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                 uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count) {
    if (device < 0 || device >= opencl_count || !count) return -1;
    ocl_device *dev = &ocl_devs[device];
    static const uint8_t no_star[20];
    if (!star) star = no_star;
    uint32_t maskw[10], valuew[5], zero = 0;
    for (int i = 0; i < 5; ++i) {
        maskw[i] = ((uint32_t)mask[4 * i] << 24) | ((uint32_t)mask[4 * i + 1] << 16) |
                   ((uint32_t)mask[4 * i + 2] << 8) | mask[4 * i + 3];
        maskw[i + 5] = ((uint32_t)star[4 * i] << 24) | ((uint32_t)star[4 * i + 1] << 16) |
                       ((uint32_t)star[4 * i + 2] << 8) | star[4 * i + 3];
        valuew[i] = ((uint32_t)value[4 * i] << 24) | ((uint32_t)value[4 * i + 1] << 16) |
                    ((uint32_t)value[4 * i + 2] << 8) | value[4 * i + 3];
    }
    if (hit_cap > 32) hit_cap = 32;
    uint32_t sched[80];
    sha1_const_sched(words, sched);
    if (p_clEnqueueWriteBuffer(dev->queue, dev->words, 1, 0, sizeof(sched), sched, 0, NULL, NULL) ||
        p_clEnqueueWriteBuffer(dev->queue, dev->mask, 1, 0, sizeof(maskw), maskw, 0, NULL, NULL) ||
        p_clEnqueueWriteBuffer(dev->queue, dev->value, 1, 0, 20, valuew, 0, NULL, NULL) ||
        p_clEnqueueWriteBuffer(dev->queue, dev->hit_n, 1, 0, 4, &zero, 0, NULL, NULL)) return -1;
    if (p_clSetKernelArg(dev->kernel, 0, sizeof(dev->words), &dev->words) ||
        p_clSetKernelArg(dev->kernel, 1, sizeof(dev->mask), &dev->mask) ||
        p_clSetKernelArg(dev->kernel, 2, sizeof(dev->value), &dev->value) ||
        p_clSetKernelArg(dev->kernel, 3, sizeof(time_base), &time_base) ||
        p_clSetKernelArg(dev->kernel, 4, sizeof(count), &count) ||
        p_clSetKernelArg(dev->kernel, 5, sizeof(dev->hits), &dev->hits) ||
        p_clSetKernelArg(dev->kernel, 6, sizeof(dev->hit_n), &dev->hit_n) ||
        p_clSetKernelArg(dev->kernel, 7, sizeof(hit_cap), &hit_cap)) return -1;
    size_t threads = count;
    size_t local = dev->local ? dev->local : 64;
    size_t global = (threads + local - 1) / local * local;
    if (p_clEnqueueNDRangeKernel(dev->queue, dev->kernel, 1, NULL, &global, &local, 0, NULL, NULL)) return -1;
    uint32_t n = 0, found[32];
    if (p_clEnqueueReadBuffer(dev->queue, dev->hit_n, 1, 0, 4, &n, 0, NULL, NULL)) return -1;
    if (n > hit_cap) n = hit_cap;
    if (n && hit_ts && p_clEnqueueReadBuffer(dev->queue, dev->hits, 1, 0, n * 4u, found, 0, NULL, NULL)) return -1;
    if (n && hit_ts) memcpy(hit_ts, found, n * sizeof(uint32_t));
    if (hit_count) *hit_count = n;
    return 0;
}

void opencl_print(void) {
    if (opencl_init() == 0) {
        for (int i = 0; i < opencl_count; ++i) printf("OpenCL GPU %d: %s (fallback)\n", i, ocl_devs[i].name);
    } else {
        printf("OpenCL: %s\n", opencl_error[0] ? opencl_error : "unavailable");
    }
}
