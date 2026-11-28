#include "bbios/bbios_live_compute_metal.h"
#include "bbios/bbios_gpu_metal.h"
#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_hle.h"
#include "bbios/gnm_compute_upload.h"
#include "bbios/gnm_gfx_draw.h"

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach/mach.h>

#include <cstdio>
#include <cstring>
#include <mutex>

#if __has_feature(objc_arc)
#define BBIOS_RELEASE_LOCAL(object) ((void)0)
#else
#define BBIOS_RELEASE_LOCAL(object) [(object) release]
#endif

namespace {

struct QueueState {
    uint64_t ring;
    uint64_t readPointer;
    bbios_pm4_compute_queue_t compute;
    bool reportedFailure;
};

std::mutex queueMutex;
QueueState queues[64] = {};
id<MTLDevice> device = nil;
id<MTLCommandQueue> commandQueue = nil;
NSMutableDictionary<NSString *, id<MTLComputePipelineState>> *pipelines = nil;
NSString *shaderDirectory = nil;
unsigned completedDispatches = 0;
unsigned loggedBufferFills = 0;
uint32_t loggedUnsupportedHashes[16] = {};
unsigned loggedUnsupportedCount = 0;

bool readGuest(void *, uint64_t address, void *destination, size_t bytes) {
    vm_size_t copied = 0;
    if (!address || address > UINT64_MAX - bytes || !bytes) return false;
    return vm_read_overwrite(mach_task_self(), static_cast<vm_address_t>(address), bytes,
        reinterpret_cast<vm_address_t>(destination), &copied) == KERN_SUCCESS && copied == bytes;
}

bool writeGuest(void *, uint64_t address, const void *source, size_t bytes) {
    return bbios_hle_gpu_write(address, source, bytes);
}

id<MTLComputePipelineState> loadPipelineByHash(uint32_t shaderHash, uint32_t variant) {
    if (!device || !shaderDirectory) return nil;
    NSString *name = [NSString stringWithFormat:@"%08x_%u", shaderHash, variant];
    id<MTLComputePipelineState> pipeline = pipelines[name];
    if (pipeline) return pipeline;

    NSString *file = [shaderDirectory stringByAppendingPathComponent:
        [name stringByAppendingPathExtension:@"metal"]];
    NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:file error:nullptr];
    if (attributes.fileSize == 0 || attributes.fileSize > 65536) {
        char line[140];
        snprintf(line, sizeof(line), "Metal compute | cache ausente | shader=%08x | variante=%u",
            shaderHash, variant);
        bbios_guest_boot_log(line);
        return nil;
    }
    NSError *error = nil;
    NSString *source = [NSString stringWithContentsOfFile:file encoding:NSUTF8StringEncoding error:&error];
    id<MTLLibrary> library = source ? [device newLibraryWithSource:source options:nil error:&error] : nil;
    id<MTLFunction> function = [library newFunctionWithName:@"main0"];
    pipeline = function ? [device newComputePipelineStateWithFunction:function error:&error] : nil;
    if (pipeline) {
        pipelines[name] = pipeline;
    } else {
        NSString *message = [NSString stringWithFormat:@"Metal compute | falha no shader %@ | %@",
            name, error.localizedDescription ?: @"entrada main0 ausente"];
        bbios_guest_boot_log(message.UTF8String);
    }
    BBIOS_RELEASE_LOCAL(function);
    BBIOS_RELEASE_LOCAL(library);
    BBIOS_RELEASE_LOCAL(pipeline);
    return pipelines[name];
}

MTLPixelFormat pixelFormat(bbios_upload_kind_t kind) {
    switch (kind) {
        case BBIOS_UPLOAD_R32_ROW: return MTLPixelFormatR32Float;
        case BBIOS_UPLOAD_R8_VOLUME:
        case BBIOS_UPLOAD_R8: return MTLPixelFormatR8Unorm;
        case BBIOS_UPLOAD_RG32: return MTLPixelFormatRG32Float;
        case BBIOS_UPLOAD_RGBA32: return MTLPixelFormatRGBA32Float;
        default: return MTLPixelFormatRGBA8Unorm;
    }
}

bool dispatchBufferFill(const bbios_compute_buffer_fill_t &fill) {
    id<MTLComputePipelineState> pipeline = loadPipelineByHash(fill.shader_hash, 0U);
    if (!pipeline || pipeline.maxTotalThreadsPerThreadgroup < 64) return false;
    id<MTLBuffer> output = [device newBufferWithLength:fill.dst_bytes options:MTLResourceStorageModeShared];
    if (!output) return false;
    bool ok = false;
    id<MTLCommandBuffer> commands = [commandQueue commandBuffer];
    id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
    if (encoder) {
        uint32_t push[32] = {};
        [encoder setComputePipelineState:pipeline];
        [encoder setBytes:push length:sizeof(push) atIndex:0];
        [encoder setBytes:fill.clear_words length:sizeof(fill.clear_words) atIndex:1];
        [encoder setBuffer:output offset:0 atIndex:2];
        [encoder dispatchThreadgroups:MTLSizeMake(fill.groups, 1, 1)
            threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
        [encoder endEncoding];
        [commands commit];
        [commands waitUntilCompleted];
        if (commands.status == MTLCommandBufferStatusCompleted) {
            ok = writeGuest(nullptr, fill.dst_address, output.contents, fill.dst_bytes);
            if (ok && loggedBufferFills < 4U) {
                ++loggedBufferFills;
                uint32_t word0 = 0U;
                memcpy(&word0, output.contents, sizeof(word0));
                char line[180];
                snprintf(line, sizeof(line),
                    "Metal compute | buffer fill=%08x | dst=0x%llx | bytes=%zu | out0=0x%08x",
                    fill.shader_hash, static_cast<unsigned long long>(fill.dst_address),
                    fill.dst_bytes, word0);
                bbios_guest_boot_log(line);
            }
        } else {
            bbios_guest_boot_log(commands.error.localizedDescription.UTF8String);
        }
    }
    BBIOS_RELEASE_LOCAL(output);
    if (ok) ++completedDispatches;
    return ok;
}

bool dispatchScatterCopy(const bbios_compute_scatter_copy_t &copy) {
    id<MTLComputePipelineState> pipeline = loadPipelineByHash(copy.shader_hash, 0U);
    if (!pipeline || pipeline.maxTotalThreadsPerThreadgroup < 64) return false;
    id<MTLBuffer> cmdBuf = [device newBufferWithLength:copy.cmd_bytes options:MTLResourceStorageModeShared];
    id<MTLBuffer> srcBuf = [device newBufferWithLength:copy.src_bytes options:MTLResourceStorageModeShared];
    id<MTLBuffer> dstBuf = [device newBufferWithLength:copy.dst_bytes options:MTLResourceStorageModeShared];
    bool ok = false;
    if (cmdBuf && srcBuf && dstBuf &&
        readGuest(nullptr, copy.cmd_address, cmdBuf.contents, copy.cmd_bytes) &&
        readGuest(nullptr, copy.src_address, srcBuf.contents, copy.src_bytes) &&
        readGuest(nullptr, copy.dst_address, dstBuf.contents, copy.dst_bytes)) {
        id<MTLCommandBuffer> commands = [commandQueue commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
        if (encoder) {
            uint32_t push[32] = {};
            push[4] = copy.dst_limit_dwords; /* AuxData.ud_regs0.x */
            [encoder setComputePipelineState:pipeline];
            [encoder setBytes:push length:sizeof(push) atIndex:0];
            [encoder setBuffer:cmdBuf offset:0 atIndex:1];
            [encoder setBuffer:srcBuf offset:0 atIndex:2];
            [encoder setBuffer:dstBuf offset:0 atIndex:3];
            [encoder dispatchThreadgroups:MTLSizeMake(copy.groups, 1, 1)
                threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
            [encoder endEncoding];
            [commands commit];
            [commands waitUntilCompleted];
            if (commands.status == MTLCommandBufferStatusCompleted) {
                ok = writeGuest(nullptr, copy.dst_address, dstBuf.contents, copy.dst_bytes);
                if (ok && loggedBufferFills < 8U) {
                    ++loggedBufferFills;
                    char line[180];
                    snprintf(line, sizeof(line),
                        "Metal compute | scatter copy=%08x | dst=0x%llx | bytes=%zu | groups=%u",
                        copy.shader_hash, static_cast<unsigned long long>(copy.dst_address),
                        copy.dst_bytes, copy.groups);
                    bbios_guest_boot_log(line);
                }
            } else {
                bbios_guest_boot_log(commands.error.localizedDescription.UTF8String);
            }
        }
    }
    BBIOS_RELEASE_LOCAL(dstBuf);
    BBIOS_RELEASE_LOCAL(srcBuf);
    BBIOS_RELEASE_LOCAL(cmdBuf);
    if (ok) ++completedDispatches;
    return ok;
}

bool dispatchGuest(void *, const bbios_pm4_dispatch_t *dispatch,
                   const bbios_pm4_compute_state_t *state) {
    @autoreleasepool {
        bbios_compute_upload_t upload;
        if (!bbios_decode_compute_upload(dispatch, state, readGuest, nullptr, &upload)) {
            bbios_compute_buffer_fill_t fill;
            if (bbios_decode_compute_buffer_fill(dispatch, state, readGuest, nullptr, &fill)) {
                return dispatchBufferFill(fill);
            }
            bbios_compute_scatter_copy_t copy;
            if (bbios_decode_compute_scatter_copy(dispatch, state, readGuest, nullptr, &copy)) {
                return dispatchScatterCopy(copy);
            }
            uint32_t shaderHash = 0U;
            (void)bbios_read_orbshdr_hash(readGuest, nullptr, dispatch->program_address, &shaderHash, nullptr);
            bool alreadyLogged = false;
            for (unsigned i = 0; i < loggedUnsupportedCount; ++i) {
                if (loggedUnsupportedHashes[i] == shaderHash) {
                    alreadyLogged = true;
                    break;
                }
            }
            if (!alreadyLogged && loggedUnsupportedCount < 16U) {
                loggedUnsupportedHashes[loggedUnsupportedCount++] = shaderHash;
                const uint32_t *ud = state->registers + 0x40U;
                char line[260];
                snprintf(line, sizeof(line),
                    "Metal compute | shader sem suporte=%08x | groups=%u,%u,%u | ud0..7=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x",
                    shaderHash, dispatch->groups[0], dispatch->groups[1], dispatch->groups[2],
                    ud[0], ud[1], ud[2], ud[3], ud[4], ud[5], ud[6], ud[7]);
                bbios_guest_boot_log(line);
            }
            return false;
        }
        id<MTLComputePipelineState> pipeline = loadPipelineByHash(upload.shader_hash, upload.variant);
        if (!pipeline || pipeline.maxTotalThreadsPerThreadgroup < 64) return false;
        const size_t inputBytes = upload.count * upload.texel_bytes;
        const size_t rowBytes = (upload.width * upload.texel_bytes + 255U) & ~255U;
        const size_t sliceBytes = rowBytes * upload.height;
        MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:
            pixelFormat(upload.kind) width:upload.width height:upload.height mipmapped:NO];
        if (upload.kind == BBIOS_UPLOAD_R8_VOLUME) {
            descriptor.textureType = MTLTextureType3D;
            descriptor.depth = upload.depth;
        } else if (upload.kind == BBIOS_UPLOAD_R32_ROW || upload.kind == BBIOS_UPLOAD_RGBA8_ARRAY) {
            descriptor.textureType = MTLTextureType2DArray;
            descriptor.arrayLength = 1;
        }
        descriptor.storageMode = MTLStorageModePrivate;
        descriptor.usage = MTLTextureUsageShaderWrite;
        id<MTLTexture> texture = [device newTextureWithDescriptor:descriptor];
        id<MTLBuffer> input = [device newBufferWithLength:inputBytes options:MTLResourceStorageModeShared];
        id<MTLBuffer> readback = [device newBufferWithLength:sliceBytes * upload.depth
            options:MTLResourceStorageModeShared];
        bool ok = false;
        if (texture && input && readback && readGuest(nullptr, upload.input_address, input.contents, inputBytes)) {
            id<MTLCommandBuffer> commands = [commandQueue commandBuffer];
            id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
            if (encoder) {
                uint32_t push[32] = {};
                [encoder setComputePipelineState:pipeline];
                [encoder setBytes:push length:sizeof(push) atIndex:0];
                [encoder setBytes:upload.constants length:sizeof(upload.constants) atIndex:1];
                if (upload.kind != BBIOS_UPLOAD_RGBA8_CLEAR) [encoder setBuffer:input offset:0 atIndex:2];
                [encoder setTexture:texture atIndex:0];
                [encoder dispatchThreadgroups:MTLSizeMake(upload.groups, 1, 1)
                    threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
                [encoder endEncoding];
                id<MTLBlitCommandEncoder> blit = [commands blitCommandEncoder];
                if (blit) {
                    [blit copyFromTexture:texture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
                        sourceSize:MTLSizeMake(upload.width, upload.height, upload.depth)
                        toBuffer:readback destinationOffset:0 destinationBytesPerRow:rowBytes
                        destinationBytesPerImage:sliceBytes];
                    [blit endEncoding];
                    [commands commit];
                    [commands waitUntilCompleted];
                    if (commands.status == MTLCommandBufferStatusCompleted) {
                        NSMutableData *linear = [NSMutableData dataWithLength:inputBytes];
                        auto *output = static_cast<uint8_t *>(linear.mutableBytes);
                        const auto *source = static_cast<const uint8_t *>(readback.contents);
                        const size_t plane = upload.width * upload.height;
                        for (size_t i = 0; i < upload.count; ++i) {
                            const size_t p = upload.start + i;
                            memcpy(output + i * upload.texel_bytes,
                                source + (p / plane) * sliceBytes + (p / upload.width % upload.height) * rowBytes +
                                (p % upload.width) * upload.texel_bytes, upload.texel_bytes);
                        }
                        ok = bbios_commit_compute_upload(&upload, output, readGuest, writeGuest, nullptr);
                    } else {
                        bbios_guest_boot_log(commands.error.localizedDescription.UTF8String);
                    }
                }
            }
        }
        BBIOS_RELEASE_LOCAL(readback);
        BBIOS_RELEASE_LOCAL(input);
        BBIOS_RELEASE_LOCAL(texture);
        if (ok) ++completedDispatches;
        return ok;
    }
}

bool releaseGuest(void *, uint64_t address, uint64_t value, size_t bytes, uint32_t interrupt) {
    if (interrupt != 0 && interrupt != 2 && interrupt != 3) return false;
    if (!bbios_hle_gpu_signal(address, value, bytes)) return false;
    char line[160];
    snprintf(line, sizeof(line), "Metal compute | RELEASE_MEM=0x%llx | despachos=%u | IRQ=%u",
        static_cast<unsigned long long>(value), completedDispatches, interrupt);
    bbios_guest_boot_log(line);
    return true;
}

void consumeQueue(uint32_t id, uint32_t published) {
    static const bbios_pm4_compute_ops_t ops = {readGuest, dispatchGuest, releaseGuest};
    bbios_gnm_compute_queue_t mapping;
    if (!id || id > 64 || !bbios_hle_get_compute_queue(id, &mapping)) return;
    std::lock_guard lock(queueMutex);
    auto &slot = queues[id - 1];
    if (slot.ring != mapping.ring_address || slot.readPointer != mapping.read_address) {
        slot = {mapping.ring_address, mapping.read_address, {}, false};
    }
    if (slot.reportedFailure) return;
    if (bbios_pm4_execute_compute_queue(&slot.compute, slot.ring, mapping.ring_words, published, &ops, nullptr) &&
        bbios_hle_gpu_signal(slot.readPointer, slot.compute.cursor, sizeof(uint32_t))) return;
    slot.reportedFailure = true;
    char line[150];
    snprintf(line, sizeof(line), "Metal compute | fila interrompida | fila=%u | opcode=0x%02x | cursor=%u",
        id, slot.compute.failed_opcode, slot.compute.cursor);
    bbios_guest_boot_log(line);
}

} // namespace

extern "C" bool bbios_gpu_metal_run_compute_dispatch(
    void                            *context,
    const bbios_pm4_dispatch_t      *dispatch,
    const bbios_pm4_compute_state_t *state
) {
    std::lock_guard lock(queueMutex);
    if (!commandQueue || !dispatch || !state) return false;
    return dispatchGuest(context, dispatch, state);
}

extern "C" void bbios_gpu_start_live_compute(const char *documents) {
    if (!documents) return;
    @autoreleasepool {
        {
            std::lock_guard lock(queueMutex);
            if (!commandQueue) {
                device = MTLCreateSystemDefaultDevice();
                commandQueue = [device newCommandQueue];
                if (commandQueue) pipelines = [[NSMutableDictionary alloc] init];
            }
            if (!commandQueue) {
                bbios_guest_boot_log("Metal compute | fila Metal indisponivel");
                return;
            }
            NSString *root = [NSString stringWithUTF8String:documents];
            BBIOS_RELEASE_LOCAL(shaderDirectory);
            shaderDirectory = [[root stringByAppendingPathComponent:@"DiagnosticoMetal/Compute"] copy];
            memset(queues, 0, sizeof(queues));
            [pipelines removeAllObjects];
            completedDispatches = 0;
            loggedBufferFills = 0;
            loggedUnsupportedCount = 0;
            bbios_hle_set_compute_queue_notifier(consumeQueue);
            bbios_guest_boot_log("Metal compute | executor ligado a fila GNM");
        }
        bbios_gpu_start_live_graphics(documents);
    }
}
