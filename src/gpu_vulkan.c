#include "sha1_block.h"
#include "vulkan_shader.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#define GV_VK_MAX 8
#define VK_SUCCESS 0
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3
#define VK_STRUCTURE_TYPE_SUBMIT_INFO 4
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5
#define VK_STRUCTURE_TYPE_FENCE_CREATE_INFO 8
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO 12
#define VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO 16
#define VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO 18
#define VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO 29
#define VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO 30
#define VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO 32
#define VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO 33
#define VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO 34
#define VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET 35
#define VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO 39
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO 40
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO 42
#define VK_QUEUE_COMPUTE_BIT 0x2u
#define VK_BUFFER_USAGE_STORAGE_BUFFER_BIT 0x20u
#define VK_MEMORY_HOST_VISIBLE 0x2u
#define VK_MEMORY_HOST_COHERENT 0x4u
#define VK_SHARING_MODE_EXCLUSIVE 0
#define VK_DESCRIPTOR_TYPE_STORAGE_BUFFER 7
#define VK_SHADER_STAGE_COMPUTE_BIT 0x20u
#define VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT 0x2u
#define VK_COMMAND_BUFFER_LEVEL_PRIMARY 0
#define VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT 1u
#define VK_PIPELINE_BIND_POINT_COMPUTE 1
#define VK_PHYSICAL_DEVICE_TYPE_CPU 4u

typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef struct VkInstance_T *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T *VkDevice;
typedef struct VkQueue_T *VkQueue;
typedef struct VkCommandPool_T *VkCommandPool;
typedef struct VkCommandBuffer_T *VkCommandBuffer;
typedef struct VkBuffer_T *VkBuffer;
typedef struct VkDeviceMemory_T *VkDeviceMemory;
typedef struct VkShaderModule_T *VkShaderModule;
typedef struct VkPipeline_T *VkPipeline;
typedef struct VkPipelineLayout_T *VkPipelineLayout;
typedef struct VkDescriptorSetLayout_T *VkDescriptorSetLayout;
typedef struct VkDescriptorPool_T *VkDescriptorPool;
typedef struct VkDescriptorSet_T *VkDescriptorSet;
typedef struct VkFence_T *VkFence;
typedef void (*PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (*PFN_vkGetInstanceProcAddr)(VkInstance, const char *);

typedef struct { uint32_t sType; const void *pNext; const char *pApplicationName; uint32_t applicationVersion;
    const char *pEngineName; uint32_t engineVersion; uint32_t apiVersion; } VkApplicationInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames; uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames; } VkInstanceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; uint32_t queueCount;
    const float *pQueuePriorities; } VkDeviceQueueCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo *pQueueCreateInfos; uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames; const void *pEnabledFeatures; } VkDeviceCreateInfo;
typedef struct { VkFlags queueFlags; uint32_t queueCount; uint32_t timestampValidBits; uint32_t width, height, depth; } VkQueueFamilyProperties;
typedef struct { VkFlags propertyFlags; uint32_t heapIndex; } VkMemoryType;
typedef struct { VkDeviceSize size; VkFlags flags; } VkMemoryHeap;
typedef struct { uint32_t memoryTypeCount; VkMemoryType memoryTypes[32]; uint32_t memoryHeapCount; VkMemoryHeap memoryHeaps[16]; } VkPhysicalDeviceMemoryProperties;
typedef struct { uint32_t sType; const void *pNext; VkDeviceSize allocationSize; uint32_t memoryTypeIndex; } VkMemoryAllocateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; VkDeviceSize size; VkFlags usage; uint32_t sharingMode;
    uint32_t queueFamilyIndexCount; const uint32_t *pQueueFamilyIndices; } VkBufferCreateInfo;
typedef struct { VkDeviceSize size; VkDeviceSize alignment; uint32_t memoryTypeBits; } VkMemoryRequirements;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; size_t codeSize; const uint32_t *pCode; } VkShaderModuleCreateInfo;
typedef struct { uint32_t binding; uint32_t descriptorType; uint32_t descriptorCount; VkFlags stageFlags; const void *pImmutableSamplers; } VkDescriptorSetLayoutBinding;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t bindingCount; const VkDescriptorSetLayoutBinding *pBindings; } VkDescriptorSetLayoutCreateInfo;
typedef struct { VkFlags stageFlags; uint32_t offset; uint32_t size; } VkPushConstantRange;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t setLayoutCount; const VkDescriptorSetLayout *pSetLayouts;
    uint32_t pushConstantRangeCount; const VkPushConstantRange *pPushConstantRanges; } VkPipelineLayoutCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; VkPipelineLayout layout; } VkPipelineShaderStageCreateInfoWait;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t stage; VkShaderModule module; const char *pName; const void *pSpecializationInfo; } VkPipelineShaderStageCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; VkPipelineShaderStageCreateInfo stage; VkPipelineLayout layout; VkPipeline basePipelineHandle; int32_t basePipelineIndex; } VkComputePipelineCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t maxSets; uint32_t poolSizeCount; const void *pPoolSizes; } VkDescriptorPoolCreateInfoHead;
typedef struct { uint32_t type; uint32_t descriptorCount; } VkDescriptorPoolSize;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t maxSets; uint32_t poolSizeCount; const VkDescriptorPoolSize *pPoolSizes; } VkDescriptorPoolCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkDescriptorPool descriptorPool; uint32_t descriptorSetCount; const VkDescriptorSetLayout *pSetLayouts; } VkDescriptorSetAllocateInfo;
typedef struct { VkBuffer buffer; VkDeviceSize offset; VkDeviceSize range; } VkDescriptorBufferInfo;
typedef struct { uint32_t sType; const void *pNext; VkDescriptorSet dstSet; uint32_t dstBinding; uint32_t dstArrayElement; uint32_t descriptorCount;
    uint32_t descriptorType; const void *pImageInfo; const VkDescriptorBufferInfo *pBufferInfo; const void *pTexelBufferView; } VkWriteDescriptorSet;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; } VkCommandPoolCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkCommandPool commandPool; uint32_t level; uint32_t commandBufferCount; } VkCommandBufferAllocateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const void *pInheritanceInfo; } VkCommandBufferBeginInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; } VkFenceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; uint32_t waitSemaphoreCount; const void *pWaitSemaphores; const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount; const VkCommandBuffer *pCommandBuffers; uint32_t signalSemaphoreCount; const void *pSignalSemaphores; } VkSubmitInfo;

typedef VkResult (*PFN_vkCreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *);
typedef void (*PFN_vkDestroyInstance)(VkInstance, const void *);
typedef VkResult (*PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef void (*PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, void *);
typedef void (*PFN_vkGetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t *, VkQueueFamilyProperties *);
typedef void (*PFN_vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *);
typedef VkResult (*PFN_vkCreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo *, const void *, VkDevice *);
typedef void (*PFN_vkDestroyDevice)(VkDevice, const void *);
typedef void (*PFN_vkGetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *);
typedef VkResult (*PFN_vkCreateBuffer)(VkDevice, const VkBufferCreateInfo *, const void *, VkBuffer *);
typedef void (*PFN_vkGetBufferMemoryRequirements)(VkDevice, VkBuffer, VkMemoryRequirements *);
typedef VkResult (*PFN_vkAllocateMemory)(VkDevice, const VkMemoryAllocateInfo *, const void *, VkDeviceMemory *);
typedef VkResult (*PFN_vkBindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
typedef VkResult (*PFN_vkMapMemory)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **);
typedef VkResult (*PFN_vkCreateShaderModule)(VkDevice, const VkShaderModuleCreateInfo *, const void *, VkShaderModule *);
typedef VkResult (*PFN_vkCreateDescriptorSetLayout)(VkDevice, const VkDescriptorSetLayoutCreateInfo *, const void *, VkDescriptorSetLayout *);
typedef VkResult (*PFN_vkCreatePipelineLayout)(VkDevice, const VkPipelineLayoutCreateInfo *, const void *, VkPipelineLayout *);
typedef VkResult (*PFN_vkCreateComputePipelines)(VkDevice, VkPipeline, uint32_t, const VkComputePipelineCreateInfo *, const void *, VkPipeline *);
typedef VkResult (*PFN_vkCreateDescriptorPool)(VkDevice, const VkDescriptorPoolCreateInfo *, const void *, VkDescriptorPool *);
typedef VkResult (*PFN_vkAllocateDescriptorSets)(VkDevice, const VkDescriptorSetAllocateInfo *, VkDescriptorSet *);
typedef void (*PFN_vkUpdateDescriptorSets)(VkDevice, uint32_t, const VkWriteDescriptorSet *, uint32_t, const void *);
typedef VkResult (*PFN_vkCreateCommandPool)(VkDevice, const VkCommandPoolCreateInfo *, const void *, VkCommandPool *);
typedef VkResult (*PFN_vkAllocateCommandBuffers)(VkDevice, const VkCommandBufferAllocateInfo *, VkCommandBuffer *);
typedef VkResult (*PFN_vkCreateFence)(VkDevice, const VkFenceCreateInfo *, const void *, VkFence *);
typedef VkResult (*PFN_vkResetFences)(VkDevice, uint32_t, const VkFence *);
typedef VkResult (*PFN_vkWaitForFences)(VkDevice, uint32_t, const VkFence *, uint32_t, uint64_t);
typedef VkResult (*PFN_vkResetCommandPool)(VkDevice, VkCommandPool, VkFlags);
typedef VkResult (*PFN_vkBeginCommandBuffer)(VkCommandBuffer, const VkCommandBufferBeginInfo *);
typedef VkResult (*PFN_vkEndCommandBuffer)(VkCommandBuffer);
typedef void (*PFN_vkCmdBindPipeline)(VkCommandBuffer, uint32_t, VkPipeline);
typedef void (*PFN_vkCmdBindDescriptorSets)(VkCommandBuffer, uint32_t, VkPipelineLayout, uint32_t, uint32_t, const VkDescriptorSet *, uint32_t, const uint32_t *);
typedef void (*PFN_vkCmdPushConstants)(VkCommandBuffer, VkPipelineLayout, VkFlags, uint32_t, uint32_t, const void *);
typedef void (*PFN_vkCmdDispatch)(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
typedef VkResult (*PFN_vkQueueSubmit)(VkQueue, uint32_t, const VkSubmitInfo *, VkFence);

static PFN_vkGetInstanceProcAddr p_vkGetInstanceProcAddr;
static PFN_vkCreateInstance p_vkCreateInstance;
static PFN_vkDestroyInstance p_vkDestroyInstance;
static PFN_vkEnumeratePhysicalDevices p_vkEnumeratePhysicalDevices;
static PFN_vkGetPhysicalDeviceProperties p_vkGetPhysicalDeviceProperties;
static PFN_vkGetPhysicalDeviceQueueFamilyProperties p_vkGetPhysicalDeviceQueueFamilyProperties;
static PFN_vkGetPhysicalDeviceMemoryProperties p_vkGetPhysicalDeviceMemoryProperties;
static PFN_vkCreateDevice p_vkCreateDevice;
static PFN_vkGetDeviceQueue p_vkGetDeviceQueue;
static PFN_vkCreateBuffer p_vkCreateBuffer;
static PFN_vkGetBufferMemoryRequirements p_vkGetBufferMemoryRequirements;
static PFN_vkAllocateMemory p_vkAllocateMemory;
static PFN_vkBindBufferMemory p_vkBindBufferMemory;
static PFN_vkMapMemory p_vkMapMemory;
static PFN_vkCreateShaderModule p_vkCreateShaderModule;
static PFN_vkCreateDescriptorSetLayout p_vkCreateDescriptorSetLayout;
static PFN_vkCreatePipelineLayout p_vkCreatePipelineLayout;
static PFN_vkCreateComputePipelines p_vkCreateComputePipelines;
static PFN_vkCreateDescriptorPool p_vkCreateDescriptorPool;
static PFN_vkAllocateDescriptorSets p_vkAllocateDescriptorSets;
static PFN_vkUpdateDescriptorSets p_vkUpdateDescriptorSets;
static PFN_vkCreateCommandPool p_vkCreateCommandPool;
static PFN_vkAllocateCommandBuffers p_vkAllocateCommandBuffers;
static PFN_vkCreateFence p_vkCreateFence;
static PFN_vkResetFences p_vkResetFences;
static PFN_vkWaitForFences p_vkWaitForFences;
static PFN_vkResetCommandPool p_vkResetCommandPool;
static PFN_vkBeginCommandBuffer p_vkBeginCommandBuffer;
static PFN_vkEndCommandBuffer p_vkEndCommandBuffer;
static PFN_vkCmdBindPipeline p_vkCmdBindPipeline;
static PFN_vkCmdBindDescriptorSets p_vkCmdBindDescriptorSets;
static PFN_vkCmdPushConstants p_vkCmdPushConstants;
static PFN_vkCmdDispatch p_vkCmdDispatch;
static PFN_vkQueueSubmit p_vkQueueSubmit;

typedef struct {
    uint32_t *words, *mask, *value, *hits, *hit_n;
    VkDevice device;
    VkQueue queue;
    VkCommandPool pool;
    VkCommandBuffer cmd;
    VkPipeline pipeline;
    VkPipelineLayout layout;
    VkDescriptorSet set;
    VkFence fence;
    char name[160];
} vk_device;

static vk_device vk_devs[GV_VK_MAX];
int vulkan_count;
char vulkan_error[256];
static int vulkan_ready;

static void *vk_dlopen(const char *name) {
#ifdef _WIN32
    return (void *)LoadLibraryA(name);
#else
    return dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
}
static void *vk_dlsym(void *lib, const char *name) {
#ifdef _WIN32
    return (void *)(intptr_t)GetProcAddress((HMODULE)lib, name);
#else
    return dlsym(lib, name);
#endif
}
static int vk_memory_type(const VkPhysicalDeviceMemoryProperties *mem, uint32_t bits) {
    for (uint32_t i = 0; i < mem->memoryTypeCount; ++i) {
        if ((bits & (1u << i)) && (mem->memoryTypes[i].propertyFlags & (VK_MEMORY_HOST_VISIBLE | VK_MEMORY_HOST_COHERENT)) ==
            (VK_MEMORY_HOST_VISIBLE | VK_MEMORY_HOST_COHERENT)) return (int)i;
    }
    return -1;
}

static int vk_buffer(VkDevice device, const VkPhysicalDeviceMemoryProperties *mem, VkDeviceSize size, VkBuffer *buffer, VkDeviceMemory *memory, void **mapped) {
    VkBufferCreateInfo info = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, size, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL};
    if (p_vkCreateBuffer(device, &info, NULL, buffer)) return -1;
    VkMemoryRequirements req;
    p_vkGetBufferMemoryRequirements(device, *buffer, &req);
    int type = vk_memory_type(mem, req.memoryTypeBits);
    if (type < 0) return -1;
    VkMemoryAllocateInfo alloc = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, req.size, (uint32_t)type};
    if (p_vkAllocateMemory(device, &alloc, NULL, memory) || p_vkBindBufferMemory(device, *buffer, *memory, 0)) return -1;
    return p_vkMapMemory(device, *memory, 0, req.size, 0, mapped);
}

int vulkan_init(void) {
    if (vulkan_ready) return vulkan_count > 0 ? 0 : -1;
    vulkan_ready = 1;
    const char *names[] = {
#ifdef _WIN32
        "vulkan-1.dll",
#else
        "libvulkan.so.1", "libvulkan.so", "libvulkan.1.dylib", "libvulkan.dylib",
#endif
        NULL
    };
    void *lib = NULL;
    for (int i = 0; names[i]; ++i) if ((lib = vk_dlopen(names[i]))) break;
    if (!lib) {
        snprintf(vulkan_error, sizeof(vulkan_error), "Vulkan loader not found");
        return -1;
    }
    p_vkGetInstanceProcAddr = vk_dlsym(lib, "vkGetInstanceProcAddr");
    if (!p_vkGetInstanceProcAddr) return -1;
    p_vkCreateInstance = (void *)p_vkGetInstanceProcAddr(NULL, "vkCreateInstance");
    if (!p_vkCreateInstance) return -1;
    VkApplicationInfo app = {VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "gpg-vanity", 0, "gpg-vanity", 0, 1u << 22};
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL};
    VkInstance instance = NULL;
    if (p_vkCreateInstance(&ici, NULL, &instance)) {
        snprintf(vulkan_error, sizeof(vulkan_error), "vkCreateInstance failed");
        return -1;
    }
#define LOAD_INST(name) name = (void *)p_vkGetInstanceProcAddr(instance, (#name) + 2)
    LOAD_INST(p_vkDestroyInstance);
    LOAD_INST(p_vkEnumeratePhysicalDevices);
    LOAD_INST(p_vkGetPhysicalDeviceProperties);
    LOAD_INST(p_vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD_INST(p_vkGetPhysicalDeviceMemoryProperties);
    LOAD_INST(p_vkCreateDevice);
#undef LOAD_INST
    if (!p_vkEnumeratePhysicalDevices || !p_vkCreateDevice) return -1;
    uint32_t np = 0;
    p_vkEnumeratePhysicalDevices(instance, &np, NULL);
    if (!np) {
        snprintf(vulkan_error, sizeof(vulkan_error), "no Vulkan device");
        return -1;
    }
    if (np > 16) np = 16;
    VkPhysicalDevice physical[16];
    p_vkEnumeratePhysicalDevices(instance, &np, physical);
    for (uint32_t i = 0; i < np && vulkan_count < GV_VK_MAX; ++i) {
        unsigned char props[1024];
        memset(props, 0, sizeof(props));
        p_vkGetPhysicalDeviceProperties(physical[i], props);
        uint32_t device_type = 0;
        memcpy(&device_type, props + 16, sizeof(device_type));
        if (device_type == VK_PHYSICAL_DEVICE_TYPE_CPU) continue;
        uint32_t nq = 0;
        p_vkGetPhysicalDeviceQueueFamilyProperties(physical[i], &nq, NULL);
        if (!nq || nq > 32) continue;
        VkQueueFamilyProperties families[32];
        p_vkGetPhysicalDeviceQueueFamilyProperties(physical[i], &nq, families);
        uint32_t family = UINT32_MAX;
        for (uint32_t q = 0; q < nq; ++q) if (families[q].queueFlags & VK_QUEUE_COMPUTE_BIT) { family = q; break; }
        if (family == UINT32_MAX) continue;
        float priority = 1.0f;
        VkDeviceQueueCreateInfo qinfo = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, family, 1, &priority};
        VkDeviceCreateInfo dinfo = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qinfo, 0, NULL, 0, NULL, NULL};
        VkDevice device = NULL;
        if (p_vkCreateDevice(physical[i], &dinfo, NULL, &device)) continue;
        PFN_vkVoidFunction (*getdev)(VkDevice, const char *) = (void *)p_vkGetInstanceProcAddr(instance, "vkGetDeviceProcAddr");
        if (!getdev) continue;
#define LOAD_DEV(fn) fn = (void *)getdev(device, (#fn) + 2); if (!fn) continue
        LOAD_DEV(p_vkGetDeviceQueue);
        LOAD_DEV(p_vkCreateBuffer);
        LOAD_DEV(p_vkGetBufferMemoryRequirements);
        LOAD_DEV(p_vkAllocateMemory);
        LOAD_DEV(p_vkBindBufferMemory);
        LOAD_DEV(p_vkMapMemory);
        LOAD_DEV(p_vkCreateShaderModule);
        LOAD_DEV(p_vkCreateDescriptorSetLayout);
        LOAD_DEV(p_vkCreatePipelineLayout);
        LOAD_DEV(p_vkCreateComputePipelines);
        LOAD_DEV(p_vkCreateDescriptorPool);
        LOAD_DEV(p_vkAllocateDescriptorSets);
        LOAD_DEV(p_vkUpdateDescriptorSets);
        LOAD_DEV(p_vkCreateCommandPool);
        LOAD_DEV(p_vkAllocateCommandBuffers);
        LOAD_DEV(p_vkCreateFence);
        LOAD_DEV(p_vkResetFences);
        LOAD_DEV(p_vkWaitForFences);
        LOAD_DEV(p_vkResetCommandPool);
        LOAD_DEV(p_vkBeginCommandBuffer);
        LOAD_DEV(p_vkEndCommandBuffer);
        LOAD_DEV(p_vkCmdBindPipeline);
        LOAD_DEV(p_vkCmdBindDescriptorSets);
        LOAD_DEV(p_vkCmdPushConstants);
        LOAD_DEV(p_vkCmdDispatch);
        LOAD_DEV(p_vkQueueSubmit);
#undef LOAD_DEV
        vk_device *dev = &vk_devs[vulkan_count];
        memset(dev, 0, sizeof(*dev));
        dev->device = device;
        p_vkGetDeviceQueue(device, family, 0, &dev->queue);
        VkPhysicalDeviceMemoryProperties mem;
        p_vkGetPhysicalDeviceMemoryProperties(physical[i], &mem);
        VkDeviceMemory mw, mm, mv, mh, mn;
        void *pw, *pm, *pv, *ph, *pn;
        VkBuffer bw, bm, bv, bh, bn;
        if (vk_buffer(device, &mem, 80 * sizeof(uint32_t), &bw, &mw, &pw) || vk_buffer(device, &mem, 40, &bm, &mm, &pm) ||
            vk_buffer(device, &mem, 32, &bv, &mv, &pv) || vk_buffer(device, &mem, 128, &bh, &mh, &ph) ||
            vk_buffer(device, &mem, 4, &bn, &mn, &pn)) continue;
        dev->words = pw; dev->mask = pm; dev->value = pv; dev->hits = ph; dev->hit_n = pn;
        VkShaderModuleCreateInfo sinfo = {VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof(gv_vulkan_spirv), gv_vulkan_spirv};
        VkShaderModule shader = NULL;
        if (p_vkCreateShaderModule(device, &sinfo, NULL, &shader)) continue;
        VkDescriptorSetLayoutBinding binds[5];
        for (uint32_t b = 0; b < 5; ++b) {
            binds[b].binding = b;
            binds[b].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            binds[b].descriptorCount = 1;
            binds[b].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
            binds[b].pImmutableSamplers = NULL;
        }
        VkDescriptorSetLayoutCreateInfo linfo = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 5, binds};
        VkDescriptorSetLayout set_layout = NULL;
        if (p_vkCreateDescriptorSetLayout(device, &linfo, NULL, &set_layout)) continue;
        VkPushConstantRange push = {VK_SHADER_STAGE_COMPUTE_BIT, 0, 12};
        VkPipelineLayoutCreateInfo plinfo = {VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 1, &set_layout, 1, &push};
        if (p_vkCreatePipelineLayout(device, &plinfo, NULL, &dev->layout)) continue;
        VkComputePipelineCreateInfo pipe = {VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, NULL, 0,
            {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_COMPUTE_BIT, shader, "main", NULL},
            dev->layout, NULL, -1};
        if (p_vkCreateComputePipelines(device, NULL, 1, &pipe, NULL, &dev->pipeline)) continue;
        VkDescriptorPoolSize pool_size = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 5};
        VkDescriptorPoolCreateInfo pool_info = {VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, 1, 1, &pool_size};
        VkDescriptorPool pool = NULL;
        if (p_vkCreateDescriptorPool(device, &pool_info, NULL, &pool)) continue;
        VkDescriptorSetAllocateInfo set_info = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, pool, 1, &set_layout};
        if (p_vkAllocateDescriptorSets(device, &set_info, &dev->set)) continue;
        VkBuffer buffers[5] = {bw, bm, bv, bh, bn};
        VkDeviceSize sizes[5] = {80 * sizeof(uint32_t), 40, 32, 128, 4};
        VkWriteDescriptorSet writes[5];
        VkDescriptorBufferInfo infos[5];
        for (uint32_t b = 0; b < 5; ++b) {
            infos[b].buffer = buffers[b]; infos[b].offset = 0; infos[b].range = sizes[b];
            writes[b].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            writes[b].pNext = NULL;
            writes[b].dstSet = dev->set;
            writes[b].dstBinding = b;
            writes[b].dstArrayElement = 0;
            writes[b].descriptorCount = 1;
            writes[b].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            writes[b].pImageInfo = NULL;
            writes[b].pBufferInfo = &infos[b];
            writes[b].pTexelBufferView = NULL;
        }
        p_vkUpdateDescriptorSets(device, 5, writes, 0, NULL);
        VkCommandPoolCreateInfo poolc = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, family};
        if (p_vkCreateCommandPool(device, &poolc, NULL, &dev->pool)) continue;
        VkCommandBufferAllocateInfo cbinfo = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, dev->pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1};
        if (p_vkAllocateCommandBuffers(device, &cbinfo, &dev->cmd)) continue;
        VkFenceCreateInfo fence = {VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0};
        if (p_vkCreateFence(device, &fence, NULL, &dev->fence)) continue;
        memcpy(dev->name, props + 20, 120);
        dev->name[119] = 0;
        ++vulkan_count;
    }
    if (!vulkan_count) {
        if (!vulkan_error[0]) snprintf(vulkan_error, sizeof(vulkan_error), "no Vulkan device accepted the sweep shader");
        return -1;
    }
    return 0;
}

int vulkan_sweep(int device, const uint32_t words[16], uint32_t time_base, uint32_t count,
                 const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                 uint32_t *hit_ts, uint32_t hit_cap, uint32_t *hit_count) {
    if (device < 0 || device >= vulkan_count || !count) return -1;
    vk_device *dev = &vk_devs[device];
    static const uint8_t no_star[20];
    if (!star) star = no_star;
    uint32_t maskw[10], valuew[5];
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
    memcpy(dev->words, sched, sizeof(sched));
    memcpy(dev->mask, maskw, sizeof(maskw));
    memcpy(dev->value, valuew, 20);
    *dev->hit_n = 0;
    if (p_vkResetCommandPool(dev->device, dev->pool, 0)) return -1;
    VkCommandBufferBeginInfo begin = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL};
    if (p_vkBeginCommandBuffer(dev->cmd, &begin)) return -1;
    p_vkCmdBindPipeline(dev->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, dev->pipeline);
    p_vkCmdBindDescriptorSets(dev->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, dev->layout, 0, 1, &dev->set, 0, NULL);
    uint32_t push[3] = {time_base, count, hit_cap};
    p_vkCmdPushConstants(dev->cmd, dev->layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, 12, push);
    uint32_t groups = ((count + 3u) / 4u + 255u) / 256u;
    p_vkCmdDispatch(dev->cmd, groups ? groups : 1u, 1, 1);
    if (p_vkEndCommandBuffer(dev->cmd)) return -1;
    if (p_vkResetFences(dev->device, 1, &dev->fence)) return -1;
    VkSubmitInfo submit = {VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &dev->cmd, 0, NULL};
    if (p_vkQueueSubmit(dev->queue, 1, &submit, dev->fence)) return -1;
    if (p_vkWaitForFences(dev->device, 1, &dev->fence, 1, UINT64_MAX)) return -1;
    uint32_t n = *dev->hit_n;
    if (n > hit_cap) n = hit_cap;
    if (n && hit_ts) memcpy(hit_ts, dev->hits, n * sizeof(uint32_t));
    if (hit_count) *hit_count = n;
    return 0;
}

void vulkan_print(void) {
    if (vulkan_init() == 0) {
        for (int i = 0; i < vulkan_count; ++i) printf("Vulkan GPU %d: %s\n", i, vk_devs[i].name);
    } else {
        printf("Vulkan: %s\n", vulkan_error[0] ? vulkan_error : "unavailable");
    }
}
