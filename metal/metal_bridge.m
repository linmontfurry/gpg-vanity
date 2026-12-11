#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdio.h>
void metal_print_device(void) {
    @autoreleasepool {
        id<MTLDevice> device=MTLCreateSystemDefaultDevice();
        if(device) printf("GPU: %s (Metal available)\n",[[device name] UTF8String]);
        else puts("GPU: no Metal device available");
    }
}
