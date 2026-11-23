#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <vulkan/vulkan.h>

/* Windows boot diagnostic for a supplied SPIR-V variant with two read-only
 * storage buffers, 128 bytes of push constants and one R32_FLOAT storage image. */
#define CHECK(call) do { \
    const VkResult status = (call); \
    if (status != VK_SUCCESS) { \
        char message[160]; \
        snprintf(message, sizeof(message), "Vulkan boot dispatch | %s failed (%d)", #call, status); \
        puts(message); \
        goto cleanup; \
    } \
} while (0)

bool bbios_vulkan_verify_first_dispatch(const char *spirv_path, const uint32_t constants[8],
                                        const uint32_t *input, uint32_t pixels, uint32_t groups,
                                        uint32_t *output_pixels) {
    enum { input_offset = 16384, output_offset = 32768, bytes = 49152 };
    if (!pixels || pixels > input_offset / sizeof(uint32_t) || constants[0] != pixels ||
        constants[1] != 0 || constants[4] != 0 || groups != (pixels + 63U) / 64U) {
        return false;
    }

    const size_t constants_bytes = 8 * sizeof(uint32_t);
    const size_t input_bytes = pixels * sizeof(uint32_t);
    uint32_t code[4096];
    FILE *shader_file = fopen(spirv_path, "rb");
    if (!shader_file) return false;
    const size_t size = fread(code, 1, sizeof(code), shader_file);
    fclose(shader_file);
    if (size < 5 * sizeof(uint32_t) || size == sizeof(code) ||
        size % sizeof(uint32_t) || code[0] != 0x07230203U) return false;

    VkInstance instance = VK_NULL_HANDLE;
    VkDevice device = VK_NULL_HANDLE;
    VkDeviceMemory allocation = VK_NULL_HANDLE, image_memory = VK_NULL_HANDLE;
    VkBuffer buffer = VK_NULL_HANDLE;
    VkImage image = VK_NULL_HANDLE;
    VkImageView view = VK_NULL_HANDLE;
    VkDescriptorSetLayout layout = VK_NULL_HANDLE;
    VkDescriptorPool pool = VK_NULL_HANDLE;
    VkPipelineLayout pipelineLayout = VK_NULL_HANDLE;
    VkShaderModule shader = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
    VkCommandPool commandPool = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    unsigned char *host_data = NULL;
    bool complete = false;

    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_3 };
    VkInstanceCreateInfo init = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app };
    CHECK(vkCreateInstance(&init, 0, &instance));
    uint32_t count = 8;
    VkPhysicalDevice devices[8];
    CHECK(vkEnumeratePhysicalDevices(instance, &count, devices));
    if (!count) goto cleanup;
    VkPhysicalDevice gpu = VK_NULL_HANDLE;
    VkPhysicalDeviceFeatures features = {0};
    for (uint32_t i = 0; i < count; ++i) {
        vkGetPhysicalDeviceFeatures(devices[i], &features);
        if (features.shaderStorageImageReadWithoutFormat && features.shaderStorageImageWriteWithoutFormat &&
            features.shaderStorageImageExtendedFormats && features.shaderInt64 && features.shaderInt16) {
            gpu = devices[i];
            break;
        }
    }
    if (!gpu) goto cleanup;
    const VkPhysicalDeviceFeatures enabled = {
        .shaderStorageImageReadWithoutFormat = VK_TRUE, .shaderStorageImageWriteWithoutFormat = VK_TRUE,
        .shaderStorageImageExtendedFormats = VK_TRUE, .shaderInt64 = VK_TRUE, .shaderInt16 = VK_TRUE
    };
    VkPhysicalDeviceVulkan12Features v12 = { .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
        .storageBuffer8BitAccess = VK_TRUE, .shaderInt8 = VK_TRUE };
    VkPhysicalDeviceVulkan11Features v11 = { .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
        .pNext = &v12, .storageBuffer16BitAccess = VK_TRUE };
    VkPhysicalDeviceProperties properties;
    vkGetPhysicalDeviceProperties(gpu, &properties);
    VkQueueFamilyProperties families[32];
    count = 32;
    vkGetPhysicalDeviceQueueFamilyProperties(gpu, &count, families);
    uint32_t index = 0;
    while (index < count && !(families[index].queueFlags & VK_QUEUE_COMPUTE_BIT)) ++index;
    if (index == count) goto cleanup;
    float priority = 1;
    VkDeviceQueueCreateInfo qc = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = index, .queueCount = 1, .pQueuePriorities = &priority };
    VkDeviceCreateInfo dc = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qc, .pEnabledFeatures = &enabled, .pNext = &v11 };
    CHECK(vkCreateDevice(gpu, &dc, 0, &device));
    VkQueue queue;
    vkGetDeviceQueue(device, index, 0, &queue);
    VkBufferCreateInfo bc = { .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = bytes, .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT };
    CHECK(vkCreateBuffer(device, &bc, 0, &buffer));
    VkMemoryRequirements req;
    VkPhysicalDeviceMemoryProperties memory;
    vkGetBufferMemoryRequirements(device, buffer, &req);
    vkGetPhysicalDeviceMemoryProperties(gpu, &memory);
    uint32_t type = 0;
    const VkMemoryPropertyFlags host = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    for (; type < memory.memoryTypeCount; ++type)
        if ((req.memoryTypeBits & (1u << type)) && (memory.memoryTypes[type].propertyFlags & host) == host) break;
    if (type == memory.memoryTypeCount) goto cleanup;
    VkMemoryAllocateInfo ma = { .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = req.size, .memoryTypeIndex = type };
    CHECK(vkAllocateMemory(device, &ma, 0, &allocation));
    CHECK(vkBindBufferMemory(device, buffer, allocation, 0));
    CHECK(vkMapMemory(device, allocation, 0, bytes, 0, (void **)&host_data));
    memcpy(host_data, constants, constants_bytes);
    memcpy(host_data + input_offset, input, input_bytes);
    VkImageCreateInfo image_info = { .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = VK_IMAGE_TYPE_1D, .format = VK_FORMAT_R32_SFLOAT, .extent = { pixels, 1, 1 },
        .mipLevels = 1, .arrayLayers = 1, .samples = VK_SAMPLE_COUNT_1_BIT, .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_STORAGE_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT };
    CHECK(vkCreateImage(device, &image_info, 0, &image));
    vkGetImageMemoryRequirements(device, image, &req);
    type = 0;
    while (type < memory.memoryTypeCount && !(req.memoryTypeBits & (1U << type))) ++type;
    if (type == memory.memoryTypeCount) goto cleanup;
    ma.allocationSize = req.size;
    ma.memoryTypeIndex = type;
    CHECK(vkAllocateMemory(device, &ma, 0, &image_memory));
    CHECK(vkBindImageMemory(device, image, image_memory, 0));
    const VkImageSubresourceRange range = { .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .levelCount = 1, .layerCount = 1 };
    VkImageViewCreateInfo iv = { .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = image,
        .viewType = VK_IMAGE_VIEW_TYPE_1D_ARRAY, .format = VK_FORMAT_R32_SFLOAT, .subresourceRange = range };
    CHECK(vkCreateImageView(device, &iv, 0, &view));
    const VkDescriptorSetLayoutBinding bindings[] = {
        {0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, 0},
        {1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, 0},
        {2, VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, 1, VK_SHADER_STAGE_COMPUTE_BIT, 0},
    };
    VkDescriptorSetLayoutCreateInfo dl = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 3, .pBindings = bindings };
    CHECK(vkCreateDescriptorSetLayout(device, &dl, 0, &layout));
    const VkDescriptorPoolSize pool_sizes[] = {{VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 2}, {VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, 1}};
    VkDescriptorPoolCreateInfo pc = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 1, .poolSizeCount = 2, .pPoolSizes = pool_sizes };
    CHECK(vkCreateDescriptorPool(device, &pc, 0, &pool));
    VkDescriptorSetAllocateInfo da = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, .descriptorPool = pool, .descriptorSetCount = 1, .pSetLayouts = &layout };
    VkDescriptorSet ds;
    CHECK(vkAllocateDescriptorSets(device, &da, &ds));
    const VkDescriptorBufferInfo db[] = {{buffer, 0, constants_bytes}, {buffer, input_offset, input_bytes}};
    const VkDescriptorImageInfo di = { .imageView = view, .imageLayout = VK_IMAGE_LAYOUT_GENERAL };
    const VkWriteDescriptorSet descriptors[] = {
        { .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = ds, .dstBinding = 0,
          .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &db[0] },
        { .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = ds, .dstBinding = 1,
          .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &db[1] },
        { .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = ds, .dstBinding = 2,
          .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, .pImageInfo = &di },
    };
    vkUpdateDescriptorSets(device, 3, descriptors, 0, 0);
    const VkPushConstantRange push_range = { .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT, .size = 128 };
    VkPipelineLayoutCreateInfo pl = { .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1, .pSetLayouts = &layout, .pushConstantRangeCount = 1, .pPushConstantRanges = &push_range };
    CHECK(vkCreatePipelineLayout(device, &pl, 0, &pipelineLayout));
    VkShaderModuleCreateInfo sm = { .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = size, .pCode = code };
    CHECK(vkCreateShaderModule(device, &sm, 0, &shader));
    VkComputePipelineCreateInfo cp = { .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage = { .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = shader, .pName = "main" }, .layout = pipelineLayout };
    CHECK(vkCreateComputePipelines(device, 0, 1, &cp, 0, &pipeline));
    VkCommandPoolCreateInfo cl = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = index };
    CHECK(vkCreateCommandPool(device, &cl, 0, &commandPool));
    VkCommandBufferAllocateInfo ca = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = commandPool, .commandBufferCount = 1 };
    VkCommandBuffer command;
    CHECK(vkAllocateCommandBuffers(device, &ca, &command));
    VkCommandBufferBeginInfo begin = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
    CHECK(vkBeginCommandBuffer(command, &begin));
    VkImageMemoryBarrier image_barrier = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = image, .subresourceRange = range, .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
        .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT };
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, 0, 0, 0, 1, &image_barrier);
    const VkClearColorValue clear = { .float32 = {-1.0f} };
    vkCmdClearColorImage(command, image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &clear, 1, &range);
    image_barrier.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    image_barrier.newLayout = VK_IMAGE_LAYOUT_GENERAL;
    image_barrier.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    image_barrier.dstAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0, 0, 0, 0, 0, 1, &image_barrier);
    const uint32_t push_data[32] = {0};
    vkCmdPushConstants(command, pipelineLayout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(push_data), push_data);
    vkCmdBindPipeline(command, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
    vkCmdBindDescriptorSets(command, VK_PIPELINE_BIND_POINT_COMPUTE, pipelineLayout, 0, 1, &ds, 0, 0);
    vkCmdDispatch(command, groups, 1, 1);
    image_barrier.oldLayout = VK_IMAGE_LAYOUT_GENERAL;
    image_barrier.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    image_barrier.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
    image_barrier.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, 0, 0, 0, 1, &image_barrier);
    const VkBufferImageCopy copy = { .bufferOffset = output_offset,
        .imageSubresource = { .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1 }, .imageExtent = { pixels, 1, 1 } };
    vkCmdCopyImageToBuffer(command, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buffer, 1, &copy);
    VkMemoryBarrier barrier = { .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT };
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &barrier, 0, 0, 0, 0);
    CHECK(vkEndCommandBuffer(command));
    VkFenceCreateInfo fc = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    CHECK(vkCreateFence(device, &fc, 0, &fence));
    VkSubmitInfo submit = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &command };
    CHECK(vkQueueSubmit(queue, 1, &submit, fence));
    CHECK(vkWaitForFences(device, 1, &fence, VK_TRUE, 10000000000ULL));
    const uint32_t *values = (const uint32_t *)(host_data + output_offset);
    unsigned mismatches = 0;
    for (uint32_t i = 0; i < pixels; ++i) if (values[i] != input[i]) ++mismatches;
    char output[320];
    snprintf(output, sizeof(output), "Live Vulkan boot dispatch | %s | %u pixels | mismatches=%u",
             properties.deviceName, (unsigned)pixels, mismatches);
    puts(output);
    complete = mismatches == 0;
    if (complete) memcpy(output_pixels, values, input_bytes);

cleanup:
    if (device) {
        vkDeviceWaitIdle(device);
        if (host_data) vkUnmapMemory(device, allocation);
        vkDestroyFence(device, fence, 0);
        vkDestroyCommandPool(device, commandPool, 0);
        vkDestroyPipeline(device, pipeline, 0);
        vkDestroyShaderModule(device, shader, 0);
        vkDestroyPipelineLayout(device, pipelineLayout, 0);
        vkDestroyDescriptorPool(device, pool, 0);
        vkDestroyDescriptorSetLayout(device, layout, 0);
        vkDestroyImageView(device, view, 0);
        vkDestroyImage(device, image, 0);
        vkFreeMemory(device, image_memory, 0);
        vkDestroyBuffer(device, buffer, 0);
        vkFreeMemory(device, allocation, 0);
        vkDestroyDevice(device, 0);
    }
    if (instance) vkDestroyInstance(instance, 0);
    return complete;
}
