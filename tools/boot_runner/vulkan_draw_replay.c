#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>

/* Offline replay of the first fullscreen draw. Input files come from the live
 * guest capture. The render target and its readback live only on the host. */
typedef struct replay_image {
    VkImage image;
    VkImageView view;
    VkDeviceMemory memory;
    VkExtent3D extent;
    uint32_t layers;
} replay_image_t;

static uint32_t memory_type(VkPhysicalDeviceMemoryProperties properties, uint32_t bits,
                            VkMemoryPropertyFlags flags) {
    for (uint32_t i = 0; i < properties.memoryTypeCount; ++i) {
        if ((bits & (1U << i)) && (properties.memoryTypes[i].propertyFlags & flags) == flags) return i;
    }
    return UINT32_MAX;
}

static VkResult create_image(VkDevice device, VkPhysicalDeviceMemoryProperties properties,
                             replay_image_t *image, VkImageType type, VkImageViewType view,
                             VkFormat format, VkImageUsageFlags usage) {
    const VkImageCreateInfo config = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .imageType = type,
        .format = format, .extent = image->extent, .mipLevels = 1, .arrayLayers = image->layers,
        .samples = VK_SAMPLE_COUNT_1_BIT, .tiling = VK_IMAGE_TILING_OPTIMAL, .usage = usage};
    VkResult status = vkCreateImage(device, &config, NULL, &image->image);
    if (status != VK_SUCCESS) return status;
    VkMemoryRequirements req;
    vkGetImageMemoryRequirements(device, image->image, &req);
    const uint32_t index = memory_type(properties, req.memoryTypeBits, 0);
    if (index == UINT32_MAX) return VK_ERROR_FEATURE_NOT_PRESENT;
    const VkMemoryAllocateInfo alloc = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size, .memoryTypeIndex = index};
    status = vkAllocateMemory(device, &alloc, NULL, &image->memory);
    if (status != VK_SUCCESS) return status;
    status = vkBindImageMemory(device, image->image, image->memory, 0);
    if (status != VK_SUCCESS) return status;
    const VkImageViewCreateInfo view_config = {.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
        .image = image->image, .viewType = view, .format = format,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, image->layers}};
    return vkCreateImageView(device, &view_config, NULL, &image->view);
}

static bool read_exact(const char *path, void *destination, size_t size) {
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    const bool ok = fread(destination, 1, size, file) == size;
    return fclose(file) == 0 && ok;
}

static VkResult open_shader(VkDevice device, const char *path, VkShaderModule *shader) {
    uint32_t code[4096];
    FILE *file = fopen(path, "rb");
    if (!file) return VK_ERROR_INITIALIZATION_FAILED;
    const size_t size = fread(code, 1, sizeof(code), file);
    fclose(file);
    if (size < 20 || size >= sizeof(code) || size % 4 || code[0] != 0x07230203U) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    const VkShaderModuleCreateInfo cfg = {.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = size, .pCode = code};
    return vkCreateShaderModule(device, &cfg, NULL, shader);
}

static void transition(VkCommandBuffer cmd, const replay_image_t *image,
                       VkImageLayout old_layout, VkImageLayout new_layout,
                       VkAccessFlags src, VkAccessFlags dst,
                       VkPipelineStageFlags before, VkPipelineStageFlags after) {
    const VkImageMemoryBarrier barrier = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = src, .dstAccessMask = dst, .oldLayout = old_layout, .newLayout = new_layout,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = image->image, .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, image->layers}};
    vkCmdPipelineBarrier(cmd, before, after, 0, 0, NULL, 0, NULL, 1, &barrier);
}

static VkBufferImageCopy image_copy(const replay_image_t *image, VkDeviceSize offset) {
    return (VkBufferImageCopy){.bufferOffset = offset, .imageExtent = image->extent,
        .imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, image->layers}};
}

#define CHECK(call) do { \
    const VkResult status = (call); \
    if (status != VK_SUCCESS) { \
        char message[256]; \
        snprintf(message, sizeof(message), "%s failed (%d)", #call, status); \
        puts(message); \
        goto cleanup; \
    } \
} while (0)

int main(int argc, char **argv) {
    if (argc != 8) {
        puts("Usage: vulkan_draw_replay vertex.spv pixel.spv rectlist.spv scene.bgra lookup.f32 push.bin output.rgba");
        return 2;
    }
    enum { width = 1920, height = 1080, lut_width = 1025, image_bytes = width * height * 4,
           lut_offset = image_bytes, output_offset = lut_offset + 16384, buffer_bytes = output_offset + image_bytes };
    replay_image_t scene = {.extent = {width, height, 1}, .layers = 1};
    replay_image_t lut = {.extent = {lut_width, 1, 1}, .layers = 3};
    replay_image_t target = {.extent = {width, height, 1}, .layers = 1};
    VkInstance instance = VK_NULL_HANDLE;
    VkDevice device = VK_NULL_HANDLE;
    VkBuffer staging = VK_NULL_HANDLE;
    VkDeviceMemory staging_memory = VK_NULL_HANDLE;
    VkShaderModule vertex = VK_NULL_HANDLE, pixel = VK_NULL_HANDLE, geometry = VK_NULL_HANDLE;
    VkSampler sampler = VK_NULL_HANDLE;
    VkDescriptorSetLayout layout = VK_NULL_HANDLE;
    VkDescriptorPool descriptors = VK_NULL_HANDLE;
    VkPipelineLayout pipeline_layout = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
    VkCommandPool commands = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    uint8_t *mapped = NULL;
    int result = 1;
    uint8_t push[128];
    if (!read_exact(argv[6], push, sizeof(push))) goto cleanup;

    const VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_3};
    const VkInstanceCreateInfo instance_info = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app};
    CHECK(vkCreateInstance(&instance_info, NULL, &instance));
    VkPhysicalDevice devices[16], gpu = VK_NULL_HANDLE;
    uint32_t count = 16, family = 0;
    CHECK(vkEnumeratePhysicalDevices(instance, &count, devices));
    VkPhysicalDeviceProperties selected = {0};
    for (uint32_t i = 0; i < count && !gpu; ++i) {
        VkPhysicalDeviceProperties props;
        vkGetPhysicalDeviceProperties(devices[i], &props);
        if (props.apiVersion < VK_API_VERSION_1_3 || props.limits.maxViewportDimensions[0] < 16384 ||
            props.limits.maxViewportDimensions[1] < 16384) continue;
        VkPhysicalDeviceVulkan13Features f13 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES};
        VkPhysicalDeviceVulkan12Features f12 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, .pNext = &f13};
        VkPhysicalDeviceVulkan11Features f11 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES, .pNext = &f12};
        VkPhysicalDeviceFeatures2 f = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, .pNext = &f11};
        vkGetPhysicalDeviceFeatures2(devices[i], &f);
        if (!f.features.geometryShader || !f.features.shaderInt64 || !f.features.shaderInt16 || !f11.storageBuffer16BitAccess ||
            !f11.shaderDrawParameters || !f12.shaderInt8 || !f12.storageBuffer8BitAccess || !f13.dynamicRendering) continue;
        VkQueueFamilyProperties queues[32];
        uint32_t queue_count = 32;
        vkGetPhysicalDeviceQueueFamilyProperties(devices[i], &queue_count, queues);
        for (uint32_t j = 0; j < queue_count; ++j) {
            if (!(queues[j].queueFlags & VK_QUEUE_GRAPHICS_BIT)) continue;
            gpu = devices[i];
            family = j;
            selected = props;
            break;
        }
    }
    if (!gpu) { puts("No device supports the captured shaders"); goto cleanup; }
    const float priority = 1.0f;
    const VkDeviceQueueCreateInfo queue_info = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = family, .queueCount = 1, .pQueuePriorities = &priority};
    const VkPhysicalDeviceVulkan13Features f13 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
        .dynamicRendering = VK_TRUE};
    const VkPhysicalDeviceVulkan12Features f12 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
        .pNext = (void *)&f13, .storageBuffer8BitAccess = VK_TRUE, .shaderInt8 = VK_TRUE};
    const VkPhysicalDeviceVulkan11Features f11 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
        .pNext = (void *)&f12, .storageBuffer16BitAccess = VK_TRUE, .shaderDrawParameters = VK_TRUE};
    const VkPhysicalDeviceFeatures base = {.geometryShader = VK_TRUE, .shaderInt64 = VK_TRUE, .shaderInt16 = VK_TRUE};
    const VkDeviceCreateInfo device_info = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .pNext = &f11, .queueCreateInfoCount = 1, .pQueueCreateInfos = &queue_info, .pEnabledFeatures = &base};
    CHECK(vkCreateDevice(gpu, &device_info, NULL, &device));
    VkQueue queue;
    vkGetDeviceQueue(device, family, 0, &queue);
    VkPhysicalDeviceMemoryProperties memory;
    vkGetPhysicalDeviceMemoryProperties(gpu, &memory);
    const VkBufferCreateInfo buffer_info = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = buffer_bytes,
        .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT};
    CHECK(vkCreateBuffer(device, &buffer_info, NULL, &staging));
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(device, staging, &req);
    const uint32_t host_memory = memory_type(memory, req.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (host_memory == UINT32_MAX) goto cleanup;
    const VkMemoryAllocateInfo staging_info = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size, .memoryTypeIndex = host_memory};
    CHECK(vkAllocateMemory(device, &staging_info, NULL, &staging_memory));
    CHECK(vkBindBufferMemory(device, staging, staging_memory, 0));
    CHECK(vkMapMemory(device, staging_memory, 0, buffer_bytes, 0, (void **)&mapped));
    if (!read_exact(argv[4], mapped, image_bytes) ||
        !read_exact(argv[5], mapped + lut_offset, lut_width * 3 * sizeof(float))) goto cleanup;
    const VkFormat target_format = VK_FORMAT_R8G8B8A8_UNORM;
    const VkImageUsageFlags sampled = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    CHECK(create_image(device, memory, &scene, VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D, VK_FORMAT_B8G8R8A8_UNORM, sampled));
    CHECK(create_image(device, memory, &lut, VK_IMAGE_TYPE_1D, VK_IMAGE_VIEW_TYPE_1D_ARRAY, VK_FORMAT_R32_SFLOAT, sampled));
    CHECK(create_image(device, memory, &target, VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D, target_format,
        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT));
    const VkSamplerCreateInfo sampler_info = {.sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
        .magFilter = VK_FILTER_LINEAR, .minFilter = VK_FILTER_LINEAR, .mipmapMode = VK_SAMPLER_MIPMAP_MODE_NEAREST,
        .addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE, .addressModeV = VK_SAMPLER_ADDRESS_MODE_REPEAT,
        .addressModeW = VK_SAMPLER_ADDRESS_MODE_REPEAT};
    CHECK(vkCreateSampler(device, &sampler_info, NULL, &sampler));
    CHECK(open_shader(device, argv[1], &vertex));
    CHECK(open_shader(device, argv[2], &pixel));
    CHECK(open_shader(device, argv[3], &geometry));
    const VkDescriptorSetLayoutBinding bindings[] = {
        {0, VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 1, VK_SHADER_STAGE_FRAGMENT_BIT, NULL},
        {1, VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 1, VK_SHADER_STAGE_FRAGMENT_BIT, NULL},
        {2, VK_DESCRIPTOR_TYPE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, NULL},
        {3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_VERTEX_BIT, NULL}
    };
    const VkDescriptorSetLayoutCreateInfo layout_info = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = 4, .pBindings = bindings};
    CHECK(vkCreateDescriptorSetLayout(device, &layout_info, NULL, &layout));
    const VkDescriptorPoolSize sizes[] = {{VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 2},
        {VK_DESCRIPTOR_TYPE_SAMPLER, 1}, {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1}};
    const VkDescriptorPoolCreateInfo pool_info = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
        .maxSets = 1, .poolSizeCount = 3, .pPoolSizes = sizes};
    CHECK(vkCreateDescriptorPool(device, &pool_info, NULL, &descriptors));
    VkDescriptorSet set;
    const VkDescriptorSetAllocateInfo set_info = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = descriptors, .descriptorSetCount = 1, .pSetLayouts = &layout};
    CHECK(vkAllocateDescriptorSets(device, &set_info, &set));
    const VkDescriptorImageInfo image_infos[] = {
        {VK_NULL_HANDLE, scene.view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL},
        {VK_NULL_HANDLE, lut.view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL}, {sampler}
    };
    const VkDescriptorBufferInfo clip_planes = {staging, lut_offset + 16384 - 256, 256};
    memset(mapped + clip_planes.offset, 0, 256);
    VkWriteDescriptorSet writes[4] = {0};
    for (uint32_t i = 0; i < 4; ++i) {
        writes[i] = (VkWriteDescriptorSet){.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = set,
            .dstBinding = i, .descriptorCount = 1, .descriptorType = bindings[i].descriptorType,
            .pImageInfo = i < 3 ? &image_infos[i] : NULL, .pBufferInfo = i == 3 ? &clip_planes : NULL};
    }
    vkUpdateDescriptorSets(device, 4, writes, 0, NULL);
    const VkShaderStageFlags stages = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT;
    const VkPushConstantRange push_range = {stages, 0, sizeof(push)};
    const VkPipelineLayoutCreateInfo pipeline_layout_info = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1, .pSetLayouts = &layout, .pushConstantRangeCount = 1, .pPushConstantRanges = &push_range};
    CHECK(vkCreatePipelineLayout(device, &pipeline_layout_info, NULL, &pipeline_layout));
    const VkPipelineShaderStageCreateInfo shaders[] = {
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_VERTEX_BIT, .module = vertex, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_GEOMETRY_BIT, .module = geometry, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_FRAGMENT_BIT, .module = pixel, .pName = "main"}
    };
    const VkPipelineVertexInputStateCreateInfo vertices = {.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    const VkPipelineInputAssemblyStateCreateInfo assembly = {.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
        .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST};
    const VkViewport viewport = {0, 0, 16384, 16384, 0, 1};
    const VkRect2D scissor = {{0, 0}, {width, height}};
    const VkPipelineViewportStateCreateInfo view = {.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
        .viewportCount = 1, .pViewports = &viewport, .scissorCount = 1, .pScissors = &scissor};
    const VkPipelineRasterizationStateCreateInfo raster = {.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
        .polygonMode = VK_POLYGON_MODE_FILL, .cullMode = VK_CULL_MODE_NONE, .lineWidth = 1};
    const VkPipelineMultisampleStateCreateInfo multi = {.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
        .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT};
    const VkPipelineColorBlendAttachmentState attachment = {.colorWriteMask = 15};
    const VkPipelineColorBlendStateCreateInfo blend = {.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &attachment};
    const VkPipelineRenderingCreateInfo rendering_info = {.sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO,
        .colorAttachmentCount = 1, .pColorAttachmentFormats = &target_format};
    const VkGraphicsPipelineCreateInfo pipeline_info = {.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
        .pNext = &rendering_info, .stageCount = 3, .pStages = shaders, .pVertexInputState = &vertices,
        .pInputAssemblyState = &assembly, .pViewportState = &view, .pRasterizationState = &raster,
        .pMultisampleState = &multi, .pColorBlendState = &blend, .layout = pipeline_layout};
    CHECK(vkCreateGraphicsPipelines(device, VK_NULL_HANDLE, 1, &pipeline_info, NULL, &pipeline));
    const VkCommandPoolCreateInfo command_pool = {.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .queueFamilyIndex = family};
    CHECK(vkCreateCommandPool(device, &command_pool, NULL, &commands));
    VkCommandBuffer cmd;
    const VkCommandBufferAllocateInfo cmd_info = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = commands, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1};
    CHECK(vkAllocateCommandBuffers(device, &cmd_info, &cmd));
    const VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    CHECK(vkBeginCommandBuffer(cmd, &begin));
    const replay_image_t *inputs[] = {&scene, &lut};
    const VkDeviceSize offsets[] = {0, lut_offset};
    for (unsigned i = 0; i < 2; ++i) {
        transition(cmd, inputs[i], VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 0,
            VK_ACCESS_TRANSFER_WRITE_BIT, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT);
        const VkBufferImageCopy copy = image_copy(inputs[i], offsets[i]);
        vkCmdCopyBufferToImage(cmd, staging, inputs[i]->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &copy);
        transition(cmd, inputs[i], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
            VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
            VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);
    }
    transition(cmd, &target, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, 0,
        VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT);
    const VkRenderingAttachmentInfo target_attachment = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
        .imageView = target.view, .imageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
        .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        .clearValue = {.color = {.float32 = {1, 0, 1, 1}}}};
    const VkRenderingInfo render = {.sType = VK_STRUCTURE_TYPE_RENDERING_INFO, .renderArea = scissor,
        .layerCount = 1, .colorAttachmentCount = 1, .pColorAttachments = &target_attachment};
    vkCmdBeginRendering(cmd, &render);
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline_layout, 0, 1, &set, 0, NULL);
    vkCmdPushConstants(cmd, pipeline_layout, stages, 0, sizeof(push), push);
    vkCmdDraw(cmd, 3, 1, 0, 0);
    vkCmdEndRendering(cmd);
    transition(cmd, &target, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
        VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT);
    const VkBufferImageCopy copy = image_copy(&target, output_offset);
    vkCmdCopyImageToBuffer(cmd, target.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, staging, 1, &copy);
    const VkMemoryBarrier host_read = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT};
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &host_read, 0, NULL, 0, NULL);
    CHECK(vkEndCommandBuffer(cmd));
    const VkFenceCreateInfo fence_info = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    CHECK(vkCreateFence(device, &fence_info, NULL, &fence));
    const VkSubmitInfo submit = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmd};
    CHECK(vkQueueSubmit(queue, 1, &submit, fence));
    CHECK(vkWaitForFences(device, 1, &fence, VK_TRUE, 10000000000ULL));
    unsigned written = 0;
    const uint8_t *color = mapped + output_offset;
    const uint8_t sentinel[] = {255, 0, 255, 255};
    for (size_t i = 0; i < image_bytes; i += 4) if (memcmp(color + i, sentinel, 4)) ++written;
    char message[256];
    snprintf(message, sizeof(message),
             "Vulkan draw | device=%s | extent=%ux%u | pixels changed=%u/%u | first RGBA=%u,%u,%u,%u",
             selected.deviceName, width, height, written, width * height, color[0], color[1], color[2], color[3]);
    puts(message);
    if (written != width * height) goto cleanup;
    FILE *output = fopen(argv[7], "wb");
    if (!output) goto cleanup;
    const bool saved = fwrite(color, 1, image_bytes, output) == image_bytes;
    if (fclose(output) == 0 && saved) result = 0;

cleanup:
    if (device) {
        vkDeviceWaitIdle(device);
        vkDestroyFence(device, fence, NULL);
        vkDestroyCommandPool(device, commands, NULL);
        vkDestroyPipeline(device, pipeline, NULL);
        vkDestroyPipelineLayout(device, pipeline_layout, NULL);
        vkDestroyDescriptorPool(device, descriptors, NULL);
        vkDestroyDescriptorSetLayout(device, layout, NULL);
        vkDestroyShaderModule(device, vertex, NULL);
        vkDestroyShaderModule(device, pixel, NULL);
        vkDestroyShaderModule(device, geometry, NULL);
        vkDestroySampler(device, sampler, NULL);
        const replay_image_t *images[] = {&target, &lut, &scene};
        for (unsigned i = 0; i < 3; ++i) {
            vkDestroyImageView(device, images[i]->view, NULL);
            vkDestroyImage(device, images[i]->image, NULL);
            vkFreeMemory(device, images[i]->memory, NULL);
        }
        if (mapped) vkUnmapMemory(device, staging_memory);
        vkDestroyBuffer(device, staging, NULL);
        vkFreeMemory(device, staging_memory, NULL);
        vkDestroyDevice(device, NULL);
    }
    if (instance) vkDestroyInstance(instance, NULL);
    return result;
}
