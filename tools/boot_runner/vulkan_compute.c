#include <stdio.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <string.h>
#include <vulkan/vulkan.h>
#include "vulkan_compute.h"

static atomic_flag g_vk_lock = ATOMIC_FLAG_INIT;

static void vk_lock_acquire(void) {
    while (atomic_flag_test_and_set_explicit(&g_vk_lock, memory_order_acquire)) {}
}

static void vk_lock_release(void) {
    atomic_flag_clear_explicit(&g_vk_lock, memory_order_release);
}

typedef struct cached_spv_pipe {
    char       path[512];
    VkPipeline pipeline;
} cached_spv_pipe_t;

typedef struct persistent_vk_ctx {
    bool                             initialized;
    VkInstance                       instance;
    VkPhysicalDevice                 gpu;
    VkPhysicalDeviceProperties       gpu_props;
    VkPhysicalDeviceMemoryProperties mem_props;
    uint32_t                         q_family;
    VkDevice                         device;
    VkQueue                          queue;
    VkCommandPool                    cmd_pool;
    VkCommandBuffer                  cmd;
    VkFence                          fence;

    /* 36 MiB persistent host-visible staging + SSBO buffer */
    VkBuffer                         staging;
    VkDeviceMemory                   staging_mem;
    uint8_t                         *mapped;
    size_t                           staging_bytes;

    /* Cached upload compute layout & pipelines */
    VkDescriptorSetLayout            upload_ds_layout;
    VkPipelineLayout                 upload_pipe_layout;
    VkDescriptorPool                 upload_ds_pool;
    VkDescriptorSet                  upload_dset;
    cached_spv_pipe_t                upload_pipes[16];
    unsigned                         upload_pipe_count;

    /* Cached buffer-fill compute layout & pipelines */
    VkDescriptorSetLayout            fill_ds_layout;
    VkPipelineLayout                 fill_pipe_layout;
    VkDescriptorPool                 fill_ds_pool;
    VkDescriptorSet                  fill_dset;
    cached_spv_pipe_t                fill_pipes[8];
    unsigned                         fill_pipe_count;

    /* Cached fullscreen draw resources (1920x1080 + 1025x3 LUT) */
    bool                             fs_ready;
    uint32_t                         fs_width;
    uint32_t                         fs_height;
    uint32_t                         fs_lut_width;
    bool                             fs_scene_bgra;
    VkImage                          fs_scene_img;
    VkImageView                      fs_scene_view;
    VkDeviceMemory                   fs_scene_mem;
    VkImage                          fs_lut_img;
    VkImageView                      fs_lut_view;
    VkDeviceMemory                   fs_lut_mem;
    VkImage                          fs_target_img;
    VkImageView                      fs_target_view;
    VkDeviceMemory                   fs_target_mem;
    VkSampler                        fs_sampler;
    VkDescriptorSetLayout            fs_ds_layout;
    VkDescriptorPool                 fs_ds_pool;
    VkDescriptorSet                  fs_dset;
    VkPipelineLayout                 fs_pipe_layout;
    VkPipeline                       fs_pipeline;
    unsigned                         logged_uploads;
    unsigned                         logged_draws;
} persistent_vk_ctx_t;

static persistent_vk_ctx_t g_vk;

static uint32_t find_vk_mem_type(VkPhysicalDeviceMemoryProperties props, uint32_t bits, VkMemoryPropertyFlags flags) {
    for (uint32_t i = 0U; i < props.memoryTypeCount; ++i) {
        if ((bits & (1U << i)) && (props.memoryTypes[i].propertyFlags & flags) == flags) return i;
    }
    return UINT32_MAX;
}

static VkResult load_live_spv_module(VkDevice device, const char *path, VkShaderModule *out_mod) {
    static uint32_t code[16384];
    FILE *fp = fopen(path, "rb");
    if (!fp) return VK_ERROR_INITIALIZATION_FAILED;
    size_t sz = fread(code, 1U, sizeof(code), fp);
    fclose(fp);
    if (sz < 20U || sz >= sizeof(code) || (sz % 4U) != 0U || code[0] != 0x07230203U) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkShaderModuleCreateInfo ci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = sz,
        .pCode = code
    };
    return vkCreateShaderModule(device, &ci, NULL, out_mod);
}

static bool ensure_vk_ctx_locked(void) {
    if (g_vk.initialized) return g_vk.device != VK_NULL_HANDLE;
    g_vk.initialized = true;

    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_3};
    VkInstanceCreateInfo ici = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app};
    if (vkCreateInstance(&ici, NULL, &g_vk.instance) != VK_SUCCESS) return false;

    VkPhysicalDevice devs[16];
    uint32_t dev_count = 16U;
    if (vkEnumeratePhysicalDevices(g_vk.instance, &dev_count, devs) != VK_SUCCESS || dev_count == 0U) return false;

    for (uint32_t i = 0U; i < dev_count && !g_vk.gpu; ++i) {
        VkPhysicalDeviceProperties p;
        vkGetPhysicalDeviceProperties(devs[i], &p);
        if (p.apiVersion < VK_API_VERSION_1_3 ||
            p.limits.maxViewportDimensions[0] < 16384U ||
            p.limits.maxViewportDimensions[1] < 16384U) continue;

        VkPhysicalDeviceVulkan13Features f13 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES};
        VkPhysicalDeviceVulkan12Features f12 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, .pNext = &f13};
        VkPhysicalDeviceVulkan11Features f11 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES, .pNext = &f12};
        VkPhysicalDeviceFeatures2 f2 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, .pNext = &f11};
        vkGetPhysicalDeviceFeatures2(devs[i], &f2);
        if (!f2.features.geometryShader || !f2.features.shaderInt64 || !f2.features.shaderInt16 ||
            !f2.features.shaderStorageImageReadWithoutFormat || !f2.features.shaderStorageImageWriteWithoutFormat ||
            !f2.features.shaderStorageImageExtendedFormats ||
            !f11.storageBuffer16BitAccess || !f11.shaderDrawParameters ||
            !f12.shaderInt8 || !f12.storageBuffer8BitAccess || !f13.dynamicRendering) continue;

        VkQueueFamilyProperties qf[32];
        uint32_t q_count = 32U;
        vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &q_count, qf);
        for (uint32_t j = 0U; j < q_count; ++j) {
            if ((qf[j].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)) ==
                (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)) {
                g_vk.gpu = devs[i];
                g_vk.q_family = j;
                g_vk.gpu_props = p;
                break;
            }
        }
    }
    if (!g_vk.gpu) return false;

    vkGetPhysicalDeviceMemoryProperties(g_vk.gpu, &g_vk.mem_props);
    const float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = g_vk.q_family, .queueCount = 1U, .pQueuePriorities = &prio
    };
    VkPhysicalDeviceVulkan13Features ef13 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES, .dynamicRendering = VK_TRUE
    };
    VkPhysicalDeviceVulkan12Features ef12 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
        .pNext = &ef13, .storageBuffer8BitAccess = VK_TRUE, .shaderInt8 = VK_TRUE
    };
    VkPhysicalDeviceVulkan11Features ef11 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
        .pNext = &ef12, .storageBuffer16BitAccess = VK_TRUE, .shaderDrawParameters = VK_TRUE
    };
    VkPhysicalDeviceFeatures ebase = {
        .geometryShader = VK_TRUE,
        .shaderStorageImageExtendedFormats = VK_TRUE,
        .shaderStorageImageReadWithoutFormat = VK_TRUE,
        .shaderStorageImageWriteWithoutFormat = VK_TRUE,
        .shaderInt64 = VK_TRUE,
        .shaderInt16 = VK_TRUE
    };
    VkDeviceCreateInfo dci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .pNext = &ef11, .queueCreateInfoCount = 1U, .pQueueCreateInfos = &qci, .pEnabledFeatures = &ebase
    };
    if (vkCreateDevice(g_vk.gpu, &dci, NULL, &g_vk.device) != VK_SUCCESS) return false;
    vkGetDeviceQueue(g_vk.device, g_vk.q_family, 0U, &g_vk.queue);

    VkCommandPoolCreateInfo cpci = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
        .queueFamilyIndex = g_vk.q_family
    };
    if (vkCreateCommandPool(g_vk.device, &cpci, NULL, &g_vk.cmd_pool) != VK_SUCCESS) return false;
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = g_vk.cmd_pool, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1U
    };
    if (vkAllocateCommandBuffers(g_vk.device, &cbai, &g_vk.cmd) != VK_SUCCESS) return false;
    VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    if (vkCreateFence(g_vk.device, &fci, NULL, &g_vk.fence) != VK_SUCCESS) return false;

    g_vk.staging_bytes = 36U * 1024U * 1024U;
    VkBufferCreateInfo bci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = g_vk.staging_bytes,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT
    };
    if (vkCreateBuffer(g_vk.device, &bci, NULL, &g_vk.staging) != VK_SUCCESS) return false;
    VkMemoryRequirements breq;
    vkGetBufferMemoryRequirements(g_vk.device, g_vk.staging, &breq);
    uint32_t m_idx = find_vk_mem_type(
        g_vk.mem_props, breq.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT
    );
    if (m_idx == UINT32_MAX) return false;
    VkMemoryAllocateInfo bai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = breq.size, .memoryTypeIndex = m_idx
    };
    if (vkAllocateMemory(g_vk.device, &bai, NULL, &g_vk.staging_mem) != VK_SUCCESS ||
        vkBindBufferMemory(g_vk.device, g_vk.staging, g_vk.staging_mem, 0U) != VK_SUCCESS ||
        vkMapMemory(g_vk.device, g_vk.staging_mem, 0U, g_vk.staging_bytes, 0U, (void **)&g_vk.mapped) != VK_SUCCESS) {
        return false;
    }

    /* Pre-create upload compute layout & descriptor set */
    VkDescriptorSetLayoutBinding ub[3] = {
        {0U, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1U, VK_SHADER_STAGE_COMPUTE_BIT, NULL},
        {1U, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1U, VK_SHADER_STAGE_COMPUTE_BIT, NULL},
        {2U, VK_DESCRIPTOR_TYPE_STORAGE_IMAGE,  1U, VK_SHADER_STAGE_COMPUTE_BIT, NULL},
    };
    VkDescriptorSetLayoutCreateInfo udl = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 3U, .pBindings = ub};
    VkPushConstantRange upcr = {VK_SHADER_STAGE_COMPUTE_BIT, 0U, 128U};
    if (vkCreateDescriptorSetLayout(g_vk.device, &udl, NULL, &g_vk.upload_ds_layout) != VK_SUCCESS) return false;
    VkPipelineLayoutCreateInfo upl = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1U, .pSetLayouts = &g_vk.upload_ds_layout,
        .pushConstantRangeCount = 1U, .pPushConstantRanges = &upcr
    };
    if (vkCreatePipelineLayout(g_vk.device, &upl, NULL, &g_vk.upload_pipe_layout) != VK_SUCCESS) return false;
    VkDescriptorPoolSize ups[2] = {{VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4U}, {VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, 2U}};
    VkDescriptorPoolCreateInfo upc = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 2U, .poolSizeCount = 2U, .pPoolSizes = ups};
    if (vkCreateDescriptorPool(g_vk.device, &upc, NULL, &g_vk.upload_ds_pool) != VK_SUCCESS) return false;
    VkDescriptorSetAllocateInfo uda = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = g_vk.upload_ds_pool, .descriptorSetCount = 1U, .pSetLayouts = &g_vk.upload_ds_layout
    };
    if (vkAllocateDescriptorSets(g_vk.device, &uda, &g_vk.upload_dset) != VK_SUCCESS) return false;

    /* Pre-create buffer-fill compute layout & descriptor set */
    VkDescriptorSetLayoutBinding fb[2] = {
        {0U, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1U, VK_SHADER_STAGE_COMPUTE_BIT, NULL},
        {1U, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1U, VK_SHADER_STAGE_COMPUTE_BIT, NULL}
    };
    VkDescriptorSetLayoutCreateInfo fdl = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 2U, .pBindings = fb};
    if (vkCreateDescriptorSetLayout(g_vk.device, &fdl, NULL, &g_vk.fill_ds_layout) != VK_SUCCESS) return false;
    VkPipelineLayoutCreateInfo fpl = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1U, .pSetLayouts = &g_vk.fill_ds_layout,
        .pushConstantRangeCount = 1U, .pPushConstantRanges = &upcr
    };
    if (vkCreatePipelineLayout(g_vk.device, &fpl, NULL, &g_vk.fill_pipe_layout) != VK_SUCCESS) return false;
    VkDescriptorPoolSize fps = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4U};
    VkDescriptorPoolCreateInfo fpc = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 2U, .poolSizeCount = 1U, .pPoolSizes = &fps};
    if (vkCreateDescriptorPool(g_vk.device, &fpc, NULL, &g_vk.fill_ds_pool) != VK_SUCCESS) return false;
    VkDescriptorSetAllocateInfo fda = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = g_vk.fill_ds_pool, .descriptorSetCount = 1U, .pSetLayouts = &g_vk.fill_ds_layout
    };
    if (vkAllocateDescriptorSets(g_vk.device, &fda, &g_vk.fill_dset) != VK_SUCCESS) return false;

    return true;
}

static VkPipeline get_or_build_cs_pipe(
    cached_spv_pipe_t *cache, unsigned *count, unsigned cap,
    VkPipelineLayout layout, const char *spirv_path
) {
    for (unsigned i = 0U; i < *count; ++i) {
        if (strcmp(cache[i].path, spirv_path) == 0) return cache[i].pipeline;
    }
    VkShaderModule mod = VK_NULL_HANDLE;
    if (load_live_spv_module(g_vk.device, spirv_path, &mod) != VK_SUCCESS) return VK_NULL_HANDLE;
    VkComputePipelineCreateInfo cpci = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage = {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                  .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = mod, .pName = "main"},
        .layout = layout
    };
    VkPipeline pipe = VK_NULL_HANDLE;
    VkResult st = vkCreateComputePipelines(g_vk.device, VK_NULL_HANDLE, 1U, &cpci, NULL, &pipe);
    vkDestroyShaderModule(g_vk.device, mod, NULL);
    if (st != VK_SUCCESS) return VK_NULL_HANDLE;
    if (*count < cap) {
        snprintf(cache[*count].path, sizeof(cache[*count].path), "%s", spirv_path);
        cache[*count].pipeline = pipe;
        (*count)++;
    }
    return pipe;
}

static bool submit_and_wait_locked(void) {
    if (vkEndCommandBuffer(g_vk.cmd) != VK_SUCCESS) return false;
    if (vkResetFences(g_vk.device, 1U, &g_vk.fence) != VK_SUCCESS) return false;
    VkSubmitInfo si = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1U, .pCommandBuffers = &g_vk.cmd};
    if (vkQueueSubmit(g_vk.queue, 1U, &si, g_vk.fence) != VK_SUCCESS) return false;
    return vkWaitForFences(g_vk.device, 1U, &g_vk.fence, VK_TRUE, 10000000000ULL) == VK_SUCCESS;
}

bool bbios_vulkan_verify_upload(
    const char *spirv_path, const uint32_t constants[8],
    const void *input, const uint32_t extent[3], bbios_upload_kind_t upload,
    uint32_t groups, void *output_pixels
) {
    enum { input_offset = 65536, output_offset = 131072 };
    const bool row = upload == BBIOS_UPLOAD_R32_ROW;
    const bool volume = upload == BBIOS_UPLOAD_R8_VOLUME;
    const bool fill = upload == BBIOS_UPLOAD_RGBA8_CLEAR;
    const uint64_t pixels = (uint64_t)extent[0] * extent[1] * extent[2];
    size_t pixel_bytes = 4U;
    VkFormat format = VK_FORMAT_R8G8B8A8_UNORM;
    switch (upload) {
        case BBIOS_UPLOAD_R32_ROW: format = VK_FORMAT_R32_SFLOAT; break;
        case BBIOS_UPLOAD_R8_VOLUME:
        case BBIOS_UPLOAD_R8: format = VK_FORMAT_R8_UNORM; pixel_bytes = 1U; break;
        case BBIOS_UPLOAD_RG32: format = VK_FORMAT_R32G32_SFLOAT; pixel_bytes = 8U; break;
        case BBIOS_UPLOAD_RGBA32: format = VK_FORMAT_R32G32B32A32_SFLOAT; pixel_bytes = 16U; break;
        default: break;
    }
    const uint32_t texel_count = constants[0], start = constants[1];
    if (!pixels || pixels > input_offset / pixel_bytes || !texel_count ||
        start > pixels || texel_count > pixels - start ||
        groups != (texel_count + 63U) / 64U) return false;
    if (volume && (texel_count != pixels || start ||
                   constants[2] != extent[0] || constants[3] != extent[0] * extent[1] ||
                   constants[4] || constants[5] || constants[6])) return false;
    if (row && constants[4]) return false;
    if (!row && !volume && (constants[2] != extent[0] || constants[4] || constants[5])) return false;

    vk_lock_acquire();
    bool complete = false;
    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory image_memory = VK_NULL_HANDLE;
    VkImageView view = VK_NULL_HANDLE;

    if (!ensure_vk_ctx_locked()) goto cleanup;

    VkPipeline pipeline = get_or_build_cs_pipe(
        g_vk.upload_pipes, &g_vk.upload_pipe_count, 16U, g_vk.upload_pipe_layout, spirv_path
    );
    if (!pipeline) goto cleanup;

    const size_t constants_bytes = 8U * sizeof(uint32_t);
    const size_t input_bytes = (size_t)texel_count * pixel_bytes;
    memcpy(g_vk.mapped, constants, constants_bytes);
    memcpy(g_vk.mapped + input_offset, input, input_bytes);

    VkImageType image_type = row ? VK_IMAGE_TYPE_1D : volume ? VK_IMAGE_TYPE_3D : VK_IMAGE_TYPE_2D;
    VkImageViewType view_type = row ? VK_IMAGE_VIEW_TYPE_1D_ARRAY : volume ? VK_IMAGE_VIEW_TYPE_3D :
        upload == BBIOS_UPLOAD_RGBA8_ARRAY ? VK_IMAGE_VIEW_TYPE_2D_ARRAY : VK_IMAGE_VIEW_TYPE_2D;
    VkExtent3D image_extent = {extent[0], extent[1], extent[2]};
    VkImageCreateInfo image_info = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = image_type, .format = format, .extent = image_extent,
        .mipLevels = 1U, .arrayLayers = 1U, .samples = VK_SAMPLE_COUNT_1_BIT, .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_STORAGE_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT
    };
    if (vkCreateImage(g_vk.device, &image_info, NULL, &image) != VK_SUCCESS) goto cleanup;
    VkMemoryRequirements req;
    vkGetImageMemoryRequirements(g_vk.device, image, &req);
    uint32_t m_idx = find_vk_mem_type(g_vk.mem_props, req.memoryTypeBits, 0);
    if (m_idx == UINT32_MAX) goto cleanup;
    VkMemoryAllocateInfo ma = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = req.size, .memoryTypeIndex = m_idx};
    if (vkAllocateMemory(g_vk.device, &ma, NULL, &image_memory) != VK_SUCCESS ||
        vkBindImageMemory(g_vk.device, image, image_memory, 0U) != VK_SUCCESS) goto cleanup;

    VkImageSubresourceRange range = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .levelCount = 1U, .layerCount = 1U};
    VkImageViewCreateInfo iv = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = image,
        .viewType = view_type, .format = format, .subresourceRange = range
    };
    if (vkCreateImageView(g_vk.device, &iv, NULL, &view) != VK_SUCCESS) goto cleanup;

    VkDescriptorBufferInfo db[2] = {{g_vk.staging, 0U, constants_bytes}, {g_vk.staging, input_offset, input_bytes}};
    VkDescriptorImageInfo di = {.imageView = view, .imageLayout = VK_IMAGE_LAYOUT_GENERAL};
    VkWriteDescriptorSet descriptors[3] = {
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = g_vk.upload_dset, .dstBinding = 0U,
         .descriptorCount = 1U, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &db[0]},
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = g_vk.upload_dset, .dstBinding = 1U,
         .descriptorCount = 1U, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &db[1]},
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = g_vk.upload_dset, .dstBinding = 2U,
         .descriptorCount = 1U, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, .pImageInfo = &di},
    };
    vkUpdateDescriptorSets(g_vk.device, 3U, descriptors, 0U, NULL);

    VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    if (vkResetCommandBuffer(g_vk.cmd, 0U) != VK_SUCCESS || vkBeginCommandBuffer(g_vk.cmd, &begin) != VK_SUCCESS) goto cleanup;

    VkImageMemoryBarrier image_barrier = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = image, .subresourceRange = range, .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
        .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT
    };
    vkCmdPipelineBarrier(g_vk.cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0U, 0U, NULL, 0U, NULL, 1U, &image_barrier);
    VkClearColorValue clear = {.float32 = {1.0f, 1.0f, 1.0f, 1.0f}};
    vkCmdClearColorImage(g_vk.cmd, image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &clear, 1U, &range);
    image_barrier.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    image_barrier.newLayout = VK_IMAGE_LAYOUT_GENERAL;
    image_barrier.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    image_barrier.dstAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
    vkCmdPipelineBarrier(g_vk.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 0U, NULL, 0U, NULL, 1U, &image_barrier);

    uint32_t push_data[32] = {0};
    vkCmdPushConstants(g_vk.cmd, g_vk.upload_pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(push_data), push_data);
    vkCmdBindPipeline(g_vk.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
    vkCmdBindDescriptorSets(g_vk.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, g_vk.upload_pipe_layout, 0U, 1U, &g_vk.upload_dset, 0U, NULL);
    vkCmdDispatch(g_vk.cmd, groups, 1U, 1U);

    image_barrier.oldLayout = VK_IMAGE_LAYOUT_GENERAL;
    image_barrier.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    image_barrier.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
    image_barrier.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    vkCmdPipelineBarrier(g_vk.cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0U, 0U, NULL, 0U, NULL, 1U, &image_barrier);

    VkBufferImageCopy copy = {
        .bufferOffset = output_offset,
        .imageSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1U},
        .imageExtent = image_extent
    };
    vkCmdCopyImageToBuffer(g_vk.cmd, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, g_vk.staging, 1U, &copy);
    VkMemoryBarrier barrier = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT};
    vkCmdPipelineBarrier(g_vk.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &barrier, 0U, NULL, 0U, NULL);

    if (!submit_and_wait_locked()) goto cleanup;

    const unsigned char *values = g_vk.mapped + output_offset + (size_t)start * pixel_bytes;
    const unsigned char *expected = input;
    const unsigned char zero[4] = {0};
    unsigned mismatches = 0U;
    for (size_t i = 0U; i < texel_count; ++i) {
        const unsigned char *actual = values + i * pixel_bytes;
        const unsigned char *source = fill ? zero : expected + i * pixel_bytes;
        if (memcmp(actual, source, pixel_bytes) != 0) ++mismatches;
    }
    if (g_vk.logged_uploads < 8U || mismatches != 0U) {
        ++g_vk.logged_uploads;
        char output[320];
        snprintf(output, sizeof(output), "Live Vulkan boot dispatch | %s | %u pixels | mismatches=%u",
                 g_vk.gpu_props.deviceName, texel_count, mismatches);
        puts(output);
    }
    complete = (mismatches == 0U);
    if (complete) memcpy(output_pixels, values, input_bytes);

cleanup:
    if (g_vk.device) {
        if (view) vkDestroyImageView(g_vk.device, view, NULL);
        if (image) vkDestroyImage(g_vk.device, image, NULL);
        if (image_memory) vkFreeMemory(g_vk.device, image_memory, NULL);
    }
    vk_lock_release();
    return complete;
}

static bool create_persistent_image(
    VkImage *out_img, VkImageView *out_view, VkDeviceMemory *out_mem,
    VkImageType type, VkImageViewType view_type, VkFormat format,
    VkExtent3D extent, uint32_t layers, VkImageUsageFlags usage
) {
    VkImageCreateInfo ci = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = type, .format = format, .extent = extent,
        .mipLevels = 1U, .arrayLayers = layers, .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL, .usage = usage
    };
    if (vkCreateImage(g_vk.device, &ci, NULL, out_img) != VK_SUCCESS) return false;
    VkMemoryRequirements req;
    vkGetImageMemoryRequirements(g_vk.device, *out_img, &req);
    uint32_t m_idx = find_vk_mem_type(g_vk.mem_props, req.memoryTypeBits, 0);
    if (m_idx == UINT32_MAX) return false;
    VkMemoryAllocateInfo ai = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = req.size, .memoryTypeIndex = m_idx};
    if (vkAllocateMemory(g_vk.device, &ai, NULL, out_mem) != VK_SUCCESS ||
        vkBindImageMemory(g_vk.device, *out_img, *out_mem, 0U) != VK_SUCCESS) return false;
    VkImageViewCreateInfo vi = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
        .image = *out_img, .viewType = view_type, .format = format,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0U, 1U, 0U, layers}
    };
    return vkCreateImageView(g_vk.device, &vi, NULL, out_view) == VK_SUCCESS;
}

static void transition_vk_img(
    VkCommandBuffer cmd, VkImage img, uint32_t layers,
    VkImageLayout old_l, VkImageLayout new_l,
    VkAccessFlags src_a, VkAccessFlags dst_a,
    VkPipelineStageFlags src_s, VkPipelineStageFlags dst_s
) {
    VkImageMemoryBarrier b = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = src_a, .dstAccessMask = dst_a,
        .oldLayout = old_l, .newLayout = new_l,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = img,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0U, 1U, 0U, layers}
    };
    vkCmdPipelineBarrier(cmd, src_s, dst_s, 0U, 0U, NULL, 0U, NULL, 1U, &b);
}

static bool ensure_fs_draw_pipeline_locked(
    const char *vs_path, const char *ps_path, const char *gs_path,
    uint32_t width, uint32_t height, uint32_t lut_width, bool scene_bgra,
    size_t clip_offset
) {
    if (g_vk.fs_ready && g_vk.fs_width == width && g_vk.fs_height == height &&
        g_vk.fs_lut_width == lut_width && g_vk.fs_scene_bgra == scene_bgra) {
        return true;
    }
    if (g_vk.fs_ready) return false;

    const VkFormat target_fmt = VK_FORMAT_R8G8B8A8_UNORM;
    const VkImageUsageFlags samp_usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    if (!create_persistent_image(&g_vk.fs_scene_img, &g_vk.fs_scene_view, &g_vk.fs_scene_mem,
                                 VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D,
                                 scene_bgra ? VK_FORMAT_B8G8R8A8_UNORM : VK_FORMAT_R8G8B8A8_UNORM,
                                 (VkExtent3D){width, height, 1U}, 1U, samp_usage)) return false;
    if (!create_persistent_image(&g_vk.fs_lut_img, &g_vk.fs_lut_view, &g_vk.fs_lut_mem,
                                 VK_IMAGE_TYPE_1D, VK_IMAGE_VIEW_TYPE_1D_ARRAY, VK_FORMAT_R32_SFLOAT,
                                 (VkExtent3D){lut_width, 1U, 1U}, 3U, samp_usage)) return false;
    if (!create_persistent_image(&g_vk.fs_target_img, &g_vk.fs_target_view, &g_vk.fs_target_mem,
                                 VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D, target_fmt,
                                 (VkExtent3D){width, height, 1U}, 1U,
                                 VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT)) return false;

    VkSamplerCreateInfo sci = {
        .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
        .magFilter = VK_FILTER_LINEAR, .minFilter = VK_FILTER_LINEAR,
        .mipmapMode = VK_SAMPLER_MIPMAP_MODE_NEAREST,
        .addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeV = VK_SAMPLER_ADDRESS_MODE_REPEAT,
        .addressModeW = VK_SAMPLER_ADDRESS_MODE_REPEAT
    };
    if (vkCreateSampler(g_vk.device, &sci, NULL, &g_vk.fs_sampler) != VK_SUCCESS) return false;

    VkShaderModule vs_mod = VK_NULL_HANDLE, ps_mod = VK_NULL_HANDLE, gs_mod = VK_NULL_HANDLE;
    if (load_live_spv_module(g_vk.device, vs_path, &vs_mod) != VK_SUCCESS ||
        load_live_spv_module(g_vk.device, ps_path, &ps_mod) != VK_SUCCESS ||
        load_live_spv_module(g_vk.device, gs_path, &gs_mod) != VK_SUCCESS) {
        if (vs_mod) vkDestroyShaderModule(g_vk.device, vs_mod, NULL);
        if (ps_mod) vkDestroyShaderModule(g_vk.device, ps_mod, NULL);
        if (gs_mod) vkDestroyShaderModule(g_vk.device, gs_mod, NULL);
        return false;
    }

    VkDescriptorSetLayoutBinding dslb[4] = {
        {0U, VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 1U, VK_SHADER_STAGE_FRAGMENT_BIT, NULL},
        {1U, VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 1U, VK_SHADER_STAGE_FRAGMENT_BIT, NULL},
        {2U, VK_DESCRIPTOR_TYPE_SAMPLER,       1U, VK_SHADER_STAGE_FRAGMENT_BIT, NULL},
        {3U, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,1U, VK_SHADER_STAGE_VERTEX_BIT,   NULL},
    };
    VkDescriptorSetLayoutCreateInfo dslci = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 4U, .pBindings = dslb};
    if (vkCreateDescriptorSetLayout(g_vk.device, &dslci, NULL, &g_vk.fs_ds_layout) != VK_SUCCESS) return false;

    VkDescriptorPoolSize dps[3] = {
        {VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 2U},
        {VK_DESCRIPTOR_TYPE_SAMPLER, 1U},
        {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1U}
    };
    VkDescriptorPoolCreateInfo dpci = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 1U, .poolSizeCount = 3U, .pPoolSizes = dps};
    if (vkCreateDescriptorPool(g_vk.device, &dpci, NULL, &g_vk.fs_ds_pool) != VK_SUCCESS) return false;
    VkDescriptorSetAllocateInfo dsai = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = g_vk.fs_ds_pool, .descriptorSetCount = 1U, .pSetLayouts = &g_vk.fs_ds_layout
    };
    if (vkAllocateDescriptorSets(g_vk.device, &dsai, &g_vk.fs_dset) != VK_SUCCESS) return false;

    VkDescriptorImageInfo dii[3] = {
        {VK_NULL_HANDLE, g_vk.fs_scene_view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL},
        {VK_NULL_HANDLE, g_vk.fs_lut_view,   VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL},
        {g_vk.fs_sampler, VK_NULL_HANDLE,    VK_IMAGE_LAYOUT_UNDEFINED}
    };
    VkDescriptorBufferInfo clip_dbi = {g_vk.staging, clip_offset, 256U};
    VkWriteDescriptorSet wds[4] = {0};
    for (uint32_t i = 0U; i < 4U; ++i) {
        wds[i] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = g_vk.fs_dset, .dstBinding = i, .descriptorCount = 1U,
            .descriptorType = dslb[i].descriptorType,
            .pImageInfo = i < 3U ? &dii[i] : NULL,
            .pBufferInfo = i == 3U ? &clip_dbi : NULL
        };
    }
    vkUpdateDescriptorSets(g_vk.device, 4U, wds, 0U, NULL);

    const VkShaderStageFlags push_stages = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT;
    VkPushConstantRange pcr = {push_stages, 0U, 128U};
    VkPipelineLayoutCreateInfo plci = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1U, .pSetLayouts = &g_vk.fs_ds_layout,
        .pushConstantRangeCount = 1U, .pPushConstantRanges = &pcr
    };
    if (vkCreatePipelineLayout(g_vk.device, &plci, NULL, &g_vk.fs_pipe_layout) != VK_SUCCESS) return false;

    VkPipelineShaderStageCreateInfo stages[3] = {
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_VERTEX_BIT,   .module = vs_mod, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_GEOMETRY_BIT, .module = gs_mod, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_FRAGMENT_BIT, .module = ps_mod, .pName = "main"}
    };
    VkPipelineVertexInputStateCreateInfo vis = {.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    VkPipelineInputAssemblyStateCreateInfo ias = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
        .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST
    };
    VkViewport vp = {0.0f, 0.0f, 16384.0f, 16384.0f, 0.0f, 1.0f};
    VkRect2D sc = {{0, 0}, {width, height}};
    VkPipelineViewportStateCreateInfo vps = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
        .viewportCount = 1U, .pViewports = &vp, .scissorCount = 1U, .pScissors = &sc
    };
    VkPipelineRasterizationStateCreateInfo rs = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
        .polygonMode = VK_POLYGON_MODE_FILL, .cullMode = VK_CULL_MODE_NONE, .lineWidth = 1.0f
    };
    VkPipelineMultisampleStateCreateInfo ms = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
        .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT
    };
    VkPipelineColorBlendAttachmentState cba = {.colorWriteMask = 0xFU};
    VkPipelineColorBlendStateCreateInfo cbs = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
        .attachmentCount = 1U, .pAttachments = &cba
    };
    VkPipelineRenderingCreateInfo rci = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO,
        .colorAttachmentCount = 1U, .pColorAttachmentFormats = &target_fmt
    };
    VkGraphicsPipelineCreateInfo gpci = {
        .sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
        .pNext = &rci, .stageCount = 3U, .pStages = stages,
        .pVertexInputState = &vis, .pInputAssemblyState = &ias,
        .pViewportState = &vps, .pRasterizationState = &rs,
        .pMultisampleState = &ms, .pColorBlendState = &cbs, .layout = g_vk.fs_pipe_layout
    };
    VkResult st = vkCreateGraphicsPipelines(g_vk.device, VK_NULL_HANDLE, 1U, &gpci, NULL, &g_vk.fs_pipeline);
    vkDestroyShaderModule(g_vk.device, vs_mod, NULL);
    vkDestroyShaderModule(g_vk.device, ps_mod, NULL);
    vkDestroyShaderModule(g_vk.device, gs_mod, NULL);
    if (st != VK_SUCCESS) return false;

    g_vk.fs_width = width;
    g_vk.fs_height = height;
    g_vk.fs_lut_width = lut_width;
    g_vk.fs_scene_bgra = scene_bgra;
    g_vk.fs_ready = true;
    return true;
}

bool bbios_vulkan_execute_fullscreen_draw(
    const char                        *vs_spirv_path,
    const char                        *ps_spirv_path,
    const char                        *geom_spirv_path,
    const bbios_gfx_fullscreen_draw_t *draw,
    const uint8_t                     *linear_scene_bgra,
    const uint8_t                     *linear_lut_f32,
    uint8_t                           *out_linear_rgba,
    uint32_t                          *out_nonzero_pixels
) {
    if (!vs_spirv_path || !ps_spirv_path || !geom_spirv_path || !draw ||
        !linear_scene_bgra || !linear_lut_f32 || !out_linear_rgba) {
        return false;
    }
    const uint32_t width     = draw->width;
    const uint32_t height    = draw->height;
    const uint32_t lut_width = draw->lut_width;
    const size_t image_bytes = (size_t)width * height * 4U;
    const size_t lut_offset  = (image_bytes + 255U) & ~255U;
    const size_t clip_offset = lut_offset + 16384U - 256U;
    const size_t out_offset  = lut_offset + 16384U;
    const size_t total_bytes = out_offset + image_bytes;

    vk_lock_acquire();
    bool ok = false;
    if (!ensure_vk_ctx_locked() || total_bytes > g_vk.staging_bytes) goto cleanup;
    if (!ensure_fs_draw_pipeline_locked(vs_spirv_path, ps_spirv_path, geom_spirv_path,
                                        width, height, lut_width, draw->scene_is_bgra, clip_offset)) goto cleanup;

    memcpy(g_vk.mapped, linear_scene_bgra, image_bytes);
    memcpy(g_vk.mapped + lut_offset, linear_lut_f32, (size_t)lut_width * 3U * sizeof(float));
    memset(g_vk.mapped + clip_offset, 0, 256U);

    VkCommandBufferBeginInfo cbbi = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    if (vkResetCommandBuffer(g_vk.cmd, 0U) != VK_SUCCESS || vkBeginCommandBuffer(g_vk.cmd, &cbbi) != VK_SUCCESS) goto cleanup;

    transition_vk_img(g_vk.cmd, g_vk.fs_scene_img, 1U, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                      0U, VK_ACCESS_TRANSFER_WRITE_BIT, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT);
    VkBufferImageCopy bic_scene = {
        .bufferOffset = 0U, .imageExtent = {width, height, 1U},
        .imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0U, 0U, 1U}
    };
    vkCmdCopyBufferToImage(g_vk.cmd, g_vk.staging, g_vk.fs_scene_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1U, &bic_scene);
    transition_vk_img(g_vk.cmd, g_vk.fs_scene_img, 1U, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                      VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT,
                      VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);

    transition_vk_img(g_vk.cmd, g_vk.fs_lut_img, 3U, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                      0U, VK_ACCESS_TRANSFER_WRITE_BIT, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT);
    VkBufferImageCopy bic_lut = {
        .bufferOffset = lut_offset, .imageExtent = {lut_width, 1U, 1U},
        .imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0U, 0U, 3U}
    };
    vkCmdCopyBufferToImage(g_vk.cmd, g_vk.staging, g_vk.fs_lut_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1U, &bic_lut);
    transition_vk_img(g_vk.cmd, g_vk.fs_lut_img, 3U, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                      VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT,
                      VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);

    transition_vk_img(g_vk.cmd, g_vk.fs_target_img, 1U, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                      0U, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
                      VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT);

    VkRect2D sc = {{0, 0}, {width, height}};
    VkRenderingAttachmentInfo att = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
        .imageView = g_vk.fs_target_view, .imageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
        .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        .clearValue = {.color = {.float32 = {1.0f, 0.0f, 1.0f, 1.0f}}}
    };
    VkRenderingInfo ri = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
        .renderArea = sc, .layerCount = 1U, .colorAttachmentCount = 1U, .pColorAttachments = &att
    };
    const VkShaderStageFlags push_stages = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT;
    vkCmdBeginRendering(g_vk.cmd, &ri);
    vkCmdBindPipeline(g_vk.cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, g_vk.fs_pipeline);
    vkCmdBindDescriptorSets(g_vk.cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, g_vk.fs_pipe_layout, 0U, 1U, &g_vk.fs_dset, 0U, NULL);
    vkCmdPushConstants(g_vk.cmd, g_vk.fs_pipe_layout, push_stages, 0U, sizeof(draw->push_constants), draw->push_constants);
    vkCmdDraw(g_vk.cmd, 3U, 1U, 0U, 0U);
    vkCmdEndRendering(g_vk.cmd);

    transition_vk_img(g_vk.cmd, g_vk.fs_target_img, 1U, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                      VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT,
                      VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT);
    VkBufferImageCopy out_bic = {
        .bufferOffset = out_offset, .imageExtent = {width, height, 1U},
        .imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0U, 0U, 1U}
    };
    vkCmdCopyImageToBuffer(g_vk.cmd, g_vk.fs_target_img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, g_vk.staging, 1U, &out_bic);
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    vkCmdPipelineBarrier(g_vk.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb, 0U, NULL, 0U, NULL);

    if (!submit_and_wait_locked()) goto cleanup;

    const uint8_t *color = g_vk.mapped + out_offset;
    const uint8_t sentinel[4] = {255U, 0U, 255U, 255U};
    uint32_t written = 0U;
    uint32_t nonzero_rgb = 0U;
    uint8_t sample_rgba[4] = {color[0], color[1], color[2], color[3]};
    for (size_t i = 0U; i < image_bytes; i += 4U) {
        if (memcmp(color + i, sentinel, 4U) != 0) ++written;
        if ((color[i] | color[i + 1U] | color[i + 2U]) != 0U) {
            if (nonzero_rgb == 0U) memcpy(sample_rgba, color + i, 4U);
            ++nonzero_rgb;
        }
    }

    if (g_vk.logged_draws < 4U) {
        ++g_vk.logged_draws;
        char msg[280];
        snprintf(msg, sizeof(msg),
                 "Live Vulkan fullscreen draw | device=%s | extent=%ux%u | written=%u/%u | nonzero_rgb=%u | sample RGBA=%u,%u,%u,%u",
                 g_vk.gpu_props.deviceName, width, height, written, width * height, nonzero_rgb,
                 sample_rgba[0], sample_rgba[1], sample_rgba[2], sample_rgba[3]);
        puts(msg);
        fflush(stdout);
    }

    if (written == width * height) {
        memcpy(out_linear_rgba, color, image_bytes);
        if (out_nonzero_pixels) *out_nonzero_pixels = nonzero_rgb;
        ok = true;
    }

cleanup:
    vk_lock_release();
    return ok;
}

bool bbios_vulkan_execute_buffer_fill(
    const char                        *spirv_path,
    const bbios_compute_buffer_fill_t *fill,
    void                              *output_bytes
) {
    if (!spirv_path || !fill || !output_bytes || fill->dst_bytes == 0U || fill->dst_bytes > 32U * 1024U * 1024U) {
        return false;
    }
    const size_t src_bytes = 256U;
    const size_t total_bytes = src_bytes + fill->dst_bytes;

    vk_lock_acquire();
    bool ok = false;
    if (!ensure_vk_ctx_locked() || total_bytes > g_vk.staging_bytes) goto cleanup;

    VkPipeline pipeline = get_or_build_cs_pipe(
        g_vk.fill_pipes, &g_vk.fill_pipe_count, 8U, g_vk.fill_pipe_layout, spirv_path
    );
    if (!pipeline) goto cleanup;

    memset(g_vk.mapped, 0, src_bytes);
    memcpy(g_vk.mapped, fill->clear_words, sizeof(fill->clear_words));

    VkDescriptorBufferInfo dbi[2] = {
        {g_vk.staging, 0U, sizeof(fill->clear_words)},
        {g_vk.staging, src_bytes, fill->dst_bytes}
    };
    VkWriteDescriptorSet wds[2] = {
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = g_vk.fill_dset, .dstBinding = 0U,
         .descriptorCount = 1U, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &dbi[0]},
        {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = g_vk.fill_dset, .dstBinding = 1U,
         .descriptorCount = 1U, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &dbi[1]}
    };
    vkUpdateDescriptorSets(g_vk.device, 2U, wds, 0U, NULL);

    VkCommandBufferBeginInfo cbbi = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    if (vkResetCommandBuffer(g_vk.cmd, 0U) != VK_SUCCESS || vkBeginCommandBuffer(g_vk.cmd, &cbbi) != VK_SUCCESS) goto cleanup;

    uint32_t push_zero[32] = {0};
    vkCmdBindPipeline(g_vk.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
    vkCmdBindDescriptorSets(g_vk.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, g_vk.fill_pipe_layout, 0U, 1U, &g_vk.fill_dset, 0U, NULL);
    vkCmdPushConstants(g_vk.cmd, g_vk.fill_pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(push_zero), push_zero);
    vkCmdDispatch(g_vk.cmd, fill->groups, 1U, 1U);
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    vkCmdPipelineBarrier(g_vk.cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb, 0U, NULL, 0U, NULL);

    if (!submit_and_wait_locked()) goto cleanup;

    memcpy(output_bytes, g_vk.mapped + src_bytes, fill->dst_bytes);
    ok = true;

cleanup:
    vk_lock_release();
    return ok;
}
