#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include "metal_search.h"
#include "metal_source.h"
#include "sha1_block.h"
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static id<MTLDevice> g_device;
static id<MTLCommandQueue> g_queue;
static id<MTLComputePipelineState> g_pipeline;
static char g_name[128];
static char g_error[512];
static int g_ready;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void metal_init_once(void) {
    @autoreleasepool {
        g_device = MTLCreateSystemDefaultDevice();
        if (!g_device) {
            snprintf(g_error, sizeof(g_error), "no Metal device");
            return;
        }
        snprintf(g_name, sizeof(g_name), "%s", [[g_device name] UTF8String]);
        NSError *error = nil;
        NSString *source = [NSString stringWithUTF8String:metal_shader_source];
        id<MTLLibrary> library = [g_device newLibraryWithSource:source options:nil error:&error];
        if (!library) {
            const char *msg = error.localizedDescription.UTF8String;
            snprintf(g_error, sizeof(g_error), "%s", msg ? msg : "shader compile failed");
            return;
        }
        id<MTLFunction> function = [library newFunctionWithName:@"sweep_sha1"];
        if (!function) {
            snprintf(g_error, sizeof(g_error), "sweep_sha1 missing");
            return;
        }
        g_pipeline = [g_device newComputePipelineStateWithFunction:function error:&error];
        if (!g_pipeline) {
            snprintf(g_error, sizeof(g_error), "pipeline failed");
            return;
        }
        g_queue = [g_device newCommandQueue];
        if (!g_queue) {
            snprintf(g_error, sizeof(g_error), "command queue failed");
            return;
        }
        g_ready = 1;
    }
}

int metal_available(void) {
    pthread_once(&g_once, metal_init_once);
    return g_ready;
}

void metal_print_device(void) {
    if (metal_available()) printf("GPU: %s (Metal timestamp sweep ready)\n", g_name);
    else printf("GPU: Metal sweep unavailable%s%s\n", g_error[0] ? ": " : "", g_error);
}

static void pack5(const uint8_t in[20], uint32_t out[5]) {
    for (int i = 0; i < 5; ++i) {
        out[i] = ((uint32_t)in[4 * i] << 24) | ((uint32_t)in[4 * i + 1] << 16) |
                 ((uint32_t)in[4 * i + 2] << 8) | in[4 * i + 3];
    }
}

int metal_sweep(const uint32_t words[16], uint32_t time_base, uint32_t count,
                const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count, uint32_t *mix) {
    if (hit_count) *hit_count = 0;
    if (!metal_available() || !count || (uint64_t)count > (uint64_t)time_base + 1u) return -1;
    @autoreleasepool {
        static const uint8_t no_star[20];
        if (!star) star = no_star;
        uint32_t maskw[10], valuew[5], params[3], sched[80];
        pack5(mask, maskw);
        pack5(star, maskw + 5);
        pack5(value, valuew);
        sha1_const_sched(words, sched);
        params[0] = time_base;
        params[1] = count;
        params[2] = hit_cap;
        static id<MTLBuffer> hit_n;
        static id<MTLBuffer> hits;
        if (!hit_n) {
            uint32_t zero = 0;
            hit_n = [g_device newBufferWithBytes:&zero length:sizeof(zero) options:MTLResourceStorageModeShared];
            hits = [g_device newBufferWithLength:32 * sizeof(uint32_t) options:MTLResourceStorageModeShared];
        }
        if (!hit_n || !hits) return -1;
        *(uint32_t *)hit_n.contents = 0;
        id<MTLCommandBuffer> command = [g_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [command computeCommandEncoder];
        if (!command || !enc) return -1;
        [enc setComputePipelineState:g_pipeline];
        [enc setBytes:sched length:sizeof(sched) atIndex:0];
        [enc setBytes:maskw length:sizeof(maskw) atIndex:1];
        [enc setBytes:valuew length:sizeof(valuew) atIndex:2];
        [enc setBytes:params length:sizeof(params) atIndex:3];
        [enc setBuffer:hit_n offset:0 atIndex:4];
        [enc setBuffer:hits offset:0 atIndex:5];
        NSUInteger width = g_pipeline.maxTotalThreadsPerThreadgroup;
        if (width > 256) width = 256;
        if (width < 32) width = 32;
        NSUInteger threads = count;
        NSUInteger groups = (threads + width - 1) / width;
        [enc dispatchThreadgroups:MTLSizeMake(groups, 1, 1)
             threadsPerThreadgroup:MTLSizeMake(width, 1, 1)];
        [enc endEncoding];
        [command commit];
        [command waitUntilCompleted];
        if (command.status != MTLCommandBufferStatusCompleted) return -1;
        uint32_t n = *(uint32_t *)hit_n.contents;
        if (n > hit_cap) n = hit_cap;
        if (n && hit_ts) memcpy(hit_ts, hits.contents, n * sizeof(uint32_t));
        if (hit_count) *hit_count = n;
        if (mix) *mix = n ^ count ^ time_base;
        return 0;
    }
}
