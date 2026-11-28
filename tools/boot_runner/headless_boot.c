#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

#include "bbios/aot_abi.h"
#include "bbios/bbios_cpu.h"
#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_hle.h"
#include "bbios/bbios_memory.h"
#include "bbios/gnm_pm4.h"
#include "bbios/gnm_compute_queue.h"
#include "bbios/gnm_gfx_draw.h"

static _Thread_local bbios_x64_context_t *g_live_ctx = NULL;
static _Thread_local uint64_t g_live_stack_top = 0;
static uint64_t g_initial_stack_top = 0;
static uint64_t             g_live_base = 0ULL;
static uint64_t             g_live_span = 0ULL;
static atomic_bool          g_saw_main = false;
static atomic_bool          g_reached_submit = false;
#ifdef BBIOS_TEST_VULKAN
static atomic_uint          g_verified_vulkan_dispatches = 0;
static atomic_uint          g_completed_live_flips = 0;
static atomic_bool          g_graphics_wait_ready = false;
static atomic_bool          g_draw_packet_seen = false;
static atomic_bool          g_later_draw_seen = false;
static atomic_bool          g_nonblack_frame_seen = false;
static atomic_bool          g_patterned_frame_seen = false;
static atomic_uint          g_traced_flips = 0;
#endif

#if defined(BBIOS_TEST_THREADS)
static _Thread_local const char *g_recent_hle[8];
static _Thread_local unsigned g_recent_hle_count;
#endif

static void print_line(const char *s) {
    puts(s);
    fflush(stdout);
}

typedef struct pm4_wait_sample {
    uint64_t address;
    uint32_t value;
    bool read;
} pm4_wait_sample_t;

static bool read_pm4_wait_word(void *context, bool memory, uint64_t address, uint32_t *value) {
    pm4_wait_sample_t *sample = context;
    sample->address = address;
#ifdef _WIN32
    sample->read = memory && address <= UINTPTR_MAX &&
        ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)address,
                          value, sizeof(*value), NULL) != 0;
    if (sample->read) sample->value = *value;
    return sample->read;
#else
    (void)value;
    return false;
#endif
}

#if defined(BBIOS_TEST_THREADS) && defined(_WIN32)
#ifdef BBIOS_TEST_VULKAN
#include "vulkan_compute.h"

static bool read_compute_memory(void *context, uint64_t address, void *destination, size_t bytes);

static bool write_compute_memory(void *context, uint64_t address, const void *data, size_t bytes) {
    void *readback = malloc(bytes);
    if (!readback) return false;
    const bool valid = bbios_hle_gpu_write(address, data, bytes) &&
        read_compute_memory(context, address, readback, bytes) && memcmp(readback, data, bytes) == 0;
    free(readback);
    return valid;
}
#endif

static bool inspect_first_compute_inputs(HANDLE process, const uint32_t *user_data,
                                         const bbios_pm4_dispatch_t *dispatch, const bbios_pm4_compute_state_t *state,
                                         bool capture, uint32_t shader_hash) {
    (void)dispatch;
    const uint64_t table = ((uint64_t)(user_data[3] & 0xffffU) << 32) | user_data[2];
    uint32_t constants_desc[4], constants[8];
    uint8_t input[65536];
    if (!table ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)table, constants_desc,
                           sizeof(constants_desc), NULL)) return false;
    const uint64_t constants_address = ((uint64_t)(constants_desc[1] & 0xfffU) << 32) | constants_desc[0];
    const uint64_t input_address = ((uint64_t)(user_data[5] & 0xfffU) << 32) | user_data[4];
    const bool volume = shader_hash == 0x83450e2fU;
    const bool row = shader_hash == 0x306ce628U;
    const uint32_t *image = user_data + 8;
    const uint32_t format = (image[1] >> 20) & 0x3fU;
    const uint32_t number = (image[1] >> 26) & 0xfU;
    const size_t stride = format == 1 ? 1 : format == 11 ? 8 : format == 14 ? 16 : 4;
    const size_t input_count = user_data[6];
    if (!constants_address || !input_address || (user_data[5] >> 16 & 0x3fffU) != stride ||
        !input_count || input_count > sizeof(input) / stride ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)constants_address, constants,
                           sizeof(constants), NULL) ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)input_address, input,
                           input_count * stride, NULL)) {
        print_line("Compute shader capture | input buffers unavailable");
        return false;
    }
    if (capture) {
        FILE *output = fopen("build/pm4-first-compute-inputs.bin", "wb");
        if (output) {
            const bool complete = fwrite(constants, sizeof(constants), 1, output) == 1 &&
                fwrite(input, stride, input_count, output) == input_count;
            const int status = fclose(output);
            if (complete && status == 0) print_line("Compute shader capture | input buffers saved");
        }
    }
    bool executed = false;
#ifdef BBIOS_TEST_VULKAN
    const char *spirv_path = getenv("BBIOS_TEST_VULKAN_SPIRV");
    if (!spirv_path) return false;
    bbios_compute_upload_t upload;
    if (!bbios_decode_compute_upload(dispatch, state, read_compute_memory, process, &upload)) return false;
    char cached_path[1200];
    if (upload.kind != BBIOS_UPLOAD_R32_ROW) {
        const char *cache = getenv("BBIOS_TEST_VULKAN_CACHE");
        if (!cache) return false;
        const int length = snprintf(cached_path, sizeof(cached_path), "%s/0x%016llx_%u_v16.spv",
                                    cache, (unsigned long long)upload.shader_hash, upload.variant);
        if (length < 0 || (size_t)length >= sizeof(cached_path)) return false;
        spirv_path = cached_path;
    }
    const uint32_t extent[] = {upload.width, upload.height, upload.depth};
    void *output = malloc(upload.count * upload.texel_bytes);
    if (!output) return false;
    executed = bbios_vulkan_verify_upload(spirv_path, upload.constants, input, extent, upload.kind,
                                          upload.groups, output) &&
        bbios_commit_compute_upload(&upload, output, read_compute_memory, write_compute_memory, process);
    free(output);
    if (executed) {
        if (atomic_fetch_add(&g_verified_vulkan_dispatches, 1U) < 6U) {
            print_line("Live Vulkan boot dispatch | shared guest writeback verified");
        }
    }
#endif
    return executed;
}

static bool read_compute_shader_info(HANDLE process, uint64_t address, uint32_t metadata[8],
                                     const uint32_t **out_info) {
    // The opening literal points at the OrbShdr shader metadata in eight-byte units.
    uint32_t prologue[2];
    if (!address || address > UINTPTR_MAX ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)address, prologue, sizeof(prologue), NULL) ||
        prologue[0] != 0xbeeb03ffU) {
        print_line("Compute shader capture | unsupported prologue");
        return false;
    }
    const uint64_t metadata_offset = ((uint64_t)prologue[1] + 1U) * 8U;
    enum { max_shader_bytes = 256 * 1024 };
    if (metadata_offset > max_shader_bytes ||
        address > UINTPTR_MAX - metadata_offset - sizeof(uint32_t) * 8) {
        print_line("Compute shader capture | metadata outside capture limit");
        return false;
    }
    if (!ReadProcessMemory(process, (const void *)(uintptr_t)(address + metadata_offset),
                           metadata, sizeof(uint32_t) * 8, NULL)) {
        print_line("Compute shader capture | metadata unavailable");
        return false;
    }
    const uint32_t *info = metadata;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) info++;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) {
        print_line("Compute shader capture | missing OrbShdr metadata");
        return false;
    }
    const size_t code_bytes = info[2] >> 8;
    if (code_bytes < sizeof(prologue) || code_bytes > metadata_offset + sizeof(uint32_t) ||
        code_bytes % sizeof(uint32_t) != 0) {
        print_line("Compute shader capture | invalid code size");
        return false;
    }
    *out_info = info;
    return true;
}

static bool capture_compute_shader(const bbios_pm4_dispatch_t *dispatch,
                                   const bbios_pm4_compute_state_t *compute, bool first) {
    const bool capture = first && getenv("BBIOS_CAPTURE_COMPUTE_SHADER") != NULL;
#ifdef BBIOS_TEST_VULKAN
    if (!capture && !getenv("BBIOS_TEST_VULKAN_SPIRV")) return false;
#else
    if (!capture) return false;
#endif
    const uint64_t address = dispatch->program_address;

    HANDLE process = GetCurrentProcess();
    uint32_t metadata[8];
    const uint32_t *info;
    if (!read_compute_shader_info(process, address, metadata, &info)) return false;
    const size_t code_bytes = info[2] >> 8;
    const bool known_shader = info[4] == 0x306ce628U || info[4] == 0x83450e2fU || info[4] == 0xe2c27f0cU;
    bool executed = known_shader && info[5] == 0 &&
        inspect_first_compute_inputs(process, compute->registers + 0x40, dispatch, compute, capture, info[4]);
#ifdef BBIOS_TEST_VULKAN
    if (!executed && info[5] == 0) {
        bbios_compute_buffer_fill_t fill;
        const char *cache = getenv("BBIOS_TEST_VULKAN_CACHE");
        if (cache && bbios_decode_compute_buffer_fill(dispatch, compute, read_compute_memory, process, &fill)) {
            char spv_path[1200];
            snprintf(spv_path, sizeof(spv_path), "%s/0x%016llx_0_v16.spv", cache, (unsigned long long)fill.shader_hash);
            uint8_t *out_buf = malloc(fill.dst_bytes);
            if (out_buf) {
                if (bbios_vulkan_execute_buffer_fill(spv_path, &fill, out_buf) &&
                    write_compute_memory(process, fill.dst_address, out_buf, fill.dst_bytes)) {
                    atomic_fetch_add(&g_verified_vulkan_dispatches, 1U);
                    static atomic_uint s_logged_fills = 0U;
                    if (atomic_fetch_add(&s_logged_fills, 1U) < 4U) {
                        char fline[240];
                        uint32_t first_word = 0U;
                        memcpy(&first_word, out_buf, sizeof(first_word));
                        snprintf(fline, sizeof(fline),
                                 "Live Vulkan buffer fill | shader=%08x | dst=0x%llx | bytes=%llu | clear=%08x,%08x,%08x,%08x | out0=0x%08x",
                                 fill.shader_hash, (unsigned long long)fill.dst_address,
                                 (unsigned long long)fill.dst_bytes,
                                 fill.clear_words[0], fill.clear_words[1], fill.clear_words[2], fill.clear_words[3],
                                 first_word);
                        print_line(fline);
                    }
                    executed = true;
                }
                free(out_buf);
            }
        }
    }
#endif
    const uint32_t *user_data = compute->registers + 0x40;
    if (!executed && getenv("BBIOS_TEST_VULKAN_SPIRV")) {
        char line[380];
        snprintf(line, sizeof(line),
                 "Vulkan compute dispatch incomplete | shader metadata=0x%08x/%08x | "
                 "groups=%ux%ux%u | threads=%ux%ux%u | ud0..7=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x | "
                 "image=%08x,%08x,%08x,%08x,%08x,%08x",
                 info[4], info[5], dispatch->groups[0], dispatch->groups[1], dispatch->groups[2],
                 dispatch->threads[0], dispatch->threads[1], dispatch->threads[2],
                 user_data[0], user_data[1], user_data[2], user_data[3],
                 user_data[4], user_data[5], user_data[6], user_data[7],
                 user_data[8], user_data[9], user_data[10], user_data[11], user_data[12], user_data[13]);
        print_line(line);
    }
    if (!capture) return executed;
    void *code = malloc(code_bytes);
    if (!code) return executed;
    if (ReadProcessMemory(process, (const void *)(uintptr_t)address, code, code_bytes, NULL)) {
        FILE *output = fopen("build/pm4-first-compute-shader.gcn", "wb");
        if (output) {
            const size_t written = fwrite(code, 1, code_bytes, output);
            const int closed = fclose(output);
            if (written == code_bytes && closed == 0) {
                char line[100];
                snprintf(line, sizeof(line), "Compute shader capture | code bytes=%u", (unsigned)code_bytes);
                print_line(line);
                // The register and metadata snapshots are inputs for local shader replay.
                FILE *context = fopen("build/pm4-first-compute-context.bin", "wb");
                if (context) {
                    const bool complete = fwrite(info, 1, 28, context) == 28 &&
                        fwrite(compute->registers, sizeof(uint32_t),
                               sizeof(compute->registers) / sizeof(uint32_t), context) ==
                        sizeof(compute->registers) / sizeof(uint32_t);
                    const int close_status = fclose(context);
                    if (!complete || close_status != 0) {
                        print_line("Compute shader capture | context output incomplete");
                    }
                }
            } else {
                print_line("Compute shader capture | output incomplete");
            }
        } else {
            print_line("Compute shader capture | output unavailable");
        }
    } else {
        print_line("Compute shader capture | code unavailable");
    }
    free(code);
    return executed;
}

#ifdef BBIOS_TEST_VULKAN
static bool read_compute_memory(void *context, uint64_t address, void *destination, size_t bytes) {
    return ReadProcessMemory((HANDLE)context, (const void *)(uintptr_t)address,
                             destination, bytes, NULL) != 0;
}

static bool run_compute_dispatch(void *context, const bbios_pm4_dispatch_t *dispatch,
                                 const bbios_pm4_compute_state_t *state) {
    (void)context;
    const bool first = atomic_load(&g_verified_vulkan_dispatches) == 0;
    return capture_compute_shader(dispatch, state, first);
}

static bool inspect_compute_dispatch(void *context, const bbios_pm4_dispatch_t *dispatch,
                                     const bbios_pm4_compute_state_t *state) {
    uint32_t metadata[8];
    const uint32_t *info;
    const uint32_t *data = state->registers + 0x40;
    if (read_compute_shader_info((HANDLE)context, dispatch->program_address, metadata, &info)) {
        char line[220];
        snprintf(line, sizeof(line),
                 "Compute inventory | shader=%08x | groups=%ux%ux%u | count=%u | image=%08x/%08x/%08x/%08x",
                 info[4], dispatch->groups[0], dispatch->groups[1], dispatch->groups[2],
                 data[6], data[9] & 0xfff00000U, data[10], data[11], data[12]);
        print_line(line);
    }
    return true;
}

static bool inspect_compute_release(void *context, uint64_t address, uint64_t value,
                                    size_t bytes, uint32_t interrupt) {
    (void)context; (void)address; (void)value; (void)bytes; (void)interrupt;
    return true;
}

static bool release_compute_memory(void *context, uint64_t address, uint64_t value,
                                   size_t bytes, uint32_t interrupt) {
    if (interrupt != 0 && interrupt != 2 && interrupt != 3) return false;
    uint64_t readback = 0;
    const bool wrote = bbios_hle_gpu_signal(address, value, bytes) &&
        read_compute_memory(context, address, &readback, bytes) &&
        readback == (bytes == 4 ? (uint32_t)value : value);
    if (wrote) {
        char line[152];
        snprintf(line, sizeof(line), "RELEASE_MEM | verified write=0x%llx | bytes=%u | IRQ=%u (diagnostic only)",
                 (unsigned long long)value, (unsigned)bytes, interrupt);
        print_line(line);
    } else {
        char line[140];
        snprintf(line, sizeof(line), "RELEASE_MEM | write failed | address=0x%llx | value=0x%llx | bytes=%u | IRQ=%u",
                 (unsigned long long)address, (unsigned long long)value, (unsigned)bytes, interrupt);
        print_line(line);
    }
    return wrote;
}

static void execute_compute_submission(uint32_t queue, uint32_t published) {
    static struct {
        uint64_t ring, read_address;
        bbios_pm4_compute_queue_t state;
        bbios_pm4_compute_queue_t inventory;
    } queues[64];
    static atomic_flag lock = ATOMIC_FLAG_INIT;
    static const bbios_pm4_compute_ops_t ops = {
        read_compute_memory, run_compute_dispatch, release_compute_memory
    };
    static const bbios_pm4_compute_ops_t observer = {
        read_compute_memory, inspect_compute_dispatch, inspect_compute_release
    };
    bbios_gnm_compute_queue_t mapping;
    if (!queue || queue > sizeof(queues) / sizeof(queues[0]) ||
        !bbios_hle_get_compute_queue(queue, &mapping)) return;
    while (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {}
    const size_t index = queue - 1U;
    if (mapping.ring_address != queues[index].ring || mapping.read_address != queues[index].read_address) {
        queues[index].state = (bbios_pm4_compute_queue_t){0};
        queues[index].inventory = (bbios_pm4_compute_queue_t){0};
        queues[index].ring = mapping.ring_address;
        queues[index].read_address = mapping.read_address;
    }
    if (getenv("BBIOS_TEST_PM4_INVENTORY") && !queues[index].inventory.failed) {
        (void)bbios_pm4_execute_compute_queue(&queues[index].inventory, mapping.ring_address, mapping.ring_words,
                                              published, &observer, GetCurrentProcess());
    }
    bbios_pm4_compute_queue_t *state = &queues[index].state;
    const bool completed = !state->failed && bbios_pm4_execute_compute_queue(
        state, mapping.ring_address, mapping.ring_words, published, &ops, GetCurrentProcess()) &&
        bbios_hle_gpu_signal(mapping.read_address, state->cursor, sizeof(uint32_t));
    if (!completed && state->failed_opcode != UINT32_MAX) {
        char line[160];
        snprintf(line, sizeof(line), "Compute execution stopped | queue=%u | cursor=%u | published=%u | opcode=0x%02x | control=0x%08x",
                 queue, state->cursor, published, state->failed_opcode, state->packet_control);
        print_line(line);
        state->failed = true;
        state->failed_opcode = UINT32_MAX;
    }
    atomic_flag_clear_explicit(&lock, memory_order_release);
}
#endif

static void trace_first_compute_submit(uint32_t queue, uint32_t next_word) {
#ifdef BBIOS_TEST_VULKAN
    if (getenv("BBIOS_TEST_PM4_EXECUTE")) {
        execute_compute_submission(queue, next_word);
        return;
    }
#endif
    static atomic_bool captured;
    if (atomic_load(&captured)) return;
    bbios_gnm_compute_queue_t mapping;
    if (!bbios_hle_get_compute_queue(queue, &mapping) || next_word < 4 ||
        next_word > mapping.ring_words ||
        atomic_exchange(&captured, true)) return;

    uint32_t entry[4];
    if (!ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)mapping.ring_address,
                           entry, sizeof(entry), NULL)) {
        print_line("First compute submission | ring entry unavailable");
        return;
    }
    if ((entry[0] & 0xffffff00U) != 0xc0023f00U) {
        print_line("First compute submission | ring entry is not a four-DWORD INDIRECT_BUFFER");
        return;
    }
    uint64_t address = ((uint64_t)(entry[2] & 0xffffU) << 32) | (entry[1] & ~3U);
    const size_t count = entry[3] & 0xfffffU;
    uint32_t words[1024];
    if (!address || !count || count > sizeof(words) / sizeof(words[0]) ||
        !ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)address,
                           words, count * sizeof(words[0]), NULL)) {
        print_line("First compute submission | indirect buffer unavailable");
        return;
    }
    char line[160];
    snprintf(line, sizeof(line), "First compute submission | queue=%u | published DWORDs=%u | indirect DWORDs=%u",
             queue, next_word, (unsigned)count);
    print_line(line);
    bbios_pm4_compute_state_t compute = {0};
    bool shader_captured = false;
    for (size_t offset = 0; offset < count;) {
        const uint32_t header = words[offset];
        const uint32_t type = header >> 30;
        if (type == 2) {
            ++offset;
            continue;
        }
        const size_t size = ((header >> 16) & 0x3fffU) + 2U;
        if (type != 3 || size > count - offset) {
            snprintf(line, sizeof(line), "Compute packet framing stopped | DWORD=%u | header=0x%08x | remaining=%u",
                     (unsigned)offset, header, (unsigned)(count - offset));
            print_line(line);
            return;
        }
        snprintf(line, sizeof(line), "Compute packet | DWORD=%u | opcode=0x%02x | DWORDs=%u",
                 (unsigned)offset, (header >> 8) & 0xffU, (unsigned)size);
        print_line(line);
        const uint32_t opcode = (header >> 8) & 0xffU;
        if (opcode == 0x76) {
            bbios_pm4_compute_set_registers(&compute, words + offset, size);
        } else if (opcode == 0x15) {
            bbios_pm4_dispatch_t dispatch;
            if (bbios_pm4_compute_decode_dispatch(&compute, words + offset, size, &dispatch)) {
                snprintf(line, sizeof(line),
                         "DISPATCH_DIRECT | DWORD=%u | shader=0x%llx | groups=%ux%ux%u | threads=%ux%ux%u | initiator=0x%x",
                         (unsigned)offset, (unsigned long long)dispatch.program_address,
                         dispatch.groups[0], dispatch.groups[1], dispatch.groups[2],
                         dispatch.threads[0], dispatch.threads[1], dispatch.threads[2], dispatch.initiator);
                print_line(line);
                if (dispatch.initiator & 1U) {
                    capture_compute_shader(&dispatch, &compute, !shader_captured);
                    shader_captured = true;
                }
            }
        }
        offset += size;
    }
}

static void trace_compute_ring_target(uint64_t address) {
    uint32_t words[1024];
    bbios_gnm_compute_queue_t mapping;
    if (!bbios_hle_get_compute_queue(1, &mapping) ||
        mapping.ring_words > sizeof(words) / sizeof(words[0])) return;
    const size_t count = mapping.ring_words;
    if (!ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)mapping.ring_address,
                           words, count * sizeof(words[0]), NULL)) return;
    unsigned matches = 0;
    unsigned indirect = 0;
    unsigned indirect_matches = 0;
    for (size_t i = 0; i + 1 < count; ++i) {
        const uint32_t header = words[i];
        if ((header & 0xffffff00U) == 0xc0023300U ||
            (header & 0xffffff00U) == 0xc0023f00U) {
            if (i + 3 >= count) break;
            uint64_t target = ((uint64_t)(words[i + 2] & 0xffffU) << 32) | (words[i + 1] & ~3U);
            size_t length = words[i + 3] & 0xfffffU;
            uint32_t nested[1024];
            if (!target || target > UINTPTR_MAX || !length || length > sizeof(nested) / sizeof(nested[0])) continue;
            if (!ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)target,
                                   nested, length * sizeof(nested[0]), NULL)) continue;
            ++indirect;
            for (size_t j = 0; j + 1 < length; ++j) {
                if ((((uint64_t)nested[j + 1] << 32) | nested[j]) != address) continue;
                char buf[200];
                snprintf(buf, sizeof(buf),
                         "Compute indirect address match | ring word=%u | indirect word=%u | preceding=0x%08x,0x%08x,0x%08x | following=0x%08x",
                         (unsigned)i, (unsigned)j, j >= 3 ? nested[j - 3] : 0,
                         j >= 2 ? nested[j - 2] : 0, j >= 1 ? nested[j - 1] : 0,
                         j + 2 < length ? nested[j + 2] : 0);
                print_line(buf);
                ++indirect_matches;
            }
        }
        if ((((uint64_t)words[i + 1] << 32) | words[i]) != address) continue;
        char buf[180];
        uint32_t before = i >= 2 ? words[i - 2] : 0;
        uint32_t control = i >= 1 ? words[i - 1] : 0;
        uint32_t after = i + 2 < count ? words[i + 2] : 0;
        snprintf(buf, sizeof(buf),
                 "Compute ring address match | word=%u | preceding=0x%08x,0x%08x | following=0x%08x",
                 (unsigned)i, before, control, after);
        print_line(buf);
        ++matches;
    }
    if (!matches) print_line("Compute ring snapshot | no exact WAIT_REG_MEM address match");
    char buf[120];
    snprintf(buf, sizeof(buf), "Compute ring indirect snapshot | buffers=%u | address matches=%u",
             indirect, indirect_matches);
    print_line(buf);
}

#ifdef BBIOS_TEST_VULKAN
typedef struct draw_trace {
    uint32_t shader_registers[0x200];
    uint32_t context_registers[0x400];
    uint32_t primitive_type;
} draw_trace_t;

static bool capture_draw_texture(const uint32_t image[8], const char *path, size_t bytes) {
    const uint64_t address = (((uint64_t)(image[1] & 0x3fU) << 32) | image[0]) << 8;
    uint8_t *data = malloc(bytes);
    if (!data) return false;
    bool saved = false;
    if (address && read_compute_memory(GetCurrentProcess(), address, data, bytes)) {
        FILE *output = fopen(path, "wb");
        if (output) {
            saved = fwrite(data, 1, bytes, output) == bytes;
            if (fclose(output) != 0) saved = false;
        }
    }
    free(data);
    return saved;
}

static void capture_draw_registers(const draw_trace_t *trace, uint32_t vertices, uint32_t initiator) {
    if (!getenv("BBIOS_TEST_CAPTURE_DRAW")) return;
    const uint32_t *user = trace->shader_registers + 0x0c;
    const uint32_t *scene = user + 4;
    size_t width = (scene[2] & 0x3fffU) + 1;
    size_t height = ((scene[2] >> 14) & 0x3fffU) + 1;
    size_t pitch = ((scene[4] >> 13) & 0x3fffU) + 1;
    if ((scene[1] >> 20 & 0x3ffU) != 10 || (scene[3] >> 28) != 9 ||
        (scene[3] >> 20 & 31U) != 14 || pitch < width || pitch > 4096 || height > 4096) return;
    const uint64_t table_pointer = ((uint64_t)(user[3] & 0xffffU) << 32) | user[2];
    uint32_t lookup[8];
    if (!table_pointer || !read_compute_memory(GetCurrentProcess(), table_pointer, lookup, sizeof(lookup)) ||
        (lookup[1] >> 20 & 0x3ffU) != 0x1c4 || (lookup[3] >> 28) != 12 ||
        (lookup[3] >> 20 & 31U) != 13 || (lookup[2] >> 14 & 0x3fffU) != 0 ||
        (lookup[4] & 0x1fffU) != 2) return;
    const size_t lut_pitch = ((lookup[4] >> 13) & 0x3fffU) + 1;
    if (!capture_draw_texture(scene, "build/pm4-draw-scene.tiled", pitch * ((height + 63U) & ~63U) * 4U) ||
        !capture_draw_texture(lookup, "build/pm4-draw-lut.tiled", lut_pitch * 8U * 3U * 4U)) {
        print_line("Graphics draw capture | guest texture read failed");
        return;
    }
    FILE *output = fopen("build/pm4-first-draw-state.bin", "wb");
    if (!output) return;
    const uint32_t header[] = {vertices, initiator};
    const bool complete = fwrite(header, sizeof(header), 1, output) == 1 &&
        fwrite(trace, sizeof(*trace), 1, output) == 1 &&
        fwrite(lookup, sizeof(lookup), 1, output) == 1;
    if (fclose(output) == 0 && complete) print_line("Graphics draw capture | state and both guest textures saved");
}

static uint32_t draw_shader_hash(const draw_trace_t *trace, size_t low_register) {
    const uint32_t *regs = trace->shader_registers;
    const uint64_t address = (((uint64_t)(regs[low_register + 1] & 0xffU) << 32) |
                              regs[low_register]) << 8;
    uint32_t metadata[8];
    const uint32_t *info;
    return address && read_compute_shader_info(GetCurrentProcess(), address, metadata, &info) ? info[4] : 0;
}

static bool find_draw_packet(draw_trace_t *trace, const uint32_t *words, size_t count, unsigned depth,
                             bool after_initial_draw) {
    for (size_t offset = 0; offset < count;) {
        const uint32_t header = words[offset];
        if (header >> 30 == 2) {
            ++offset;
            continue;
        }
        const size_t length = ((header >> 16) & 0x3fffU) + 2U;
        if (header >> 30 != 3 || length > count - offset) return false;
        const uint32_t opcode = (header >> 8) & 0xffU;
        switch (opcode) {
            case 0x24: case 0x25: case 0x27: case 0x2c: case 0x2d:
            case 0x30: case 0x35: case 0x38: case 0x9d: {
                const uint32_t vertex = draw_shader_hash(trace, 0x48);
                const uint32_t pixel = draw_shader_hash(trace, 0x08);
                if (after_initial_draw && opcode == 0x2d && vertex == 0x89cda9e4U && pixel == 0x38d65b32U) break;
                char line[160];
                snprintf(line, sizeof(line), "Graphics draw packet received | opcode=0x%02x | packet DWORDs=%u | depth=%u | first argument=%u",
                         opcode, (unsigned)length, depth, words[offset + 1]);
                print_line(line);
                snprintf(line, sizeof(line), "Graphics shaders | vertex=%08x | pixel=%08x", vertex, pixel);
                print_line(line);
                snprintf(line, sizeof(line), "Graphics primitive | type=%u", trace->primitive_type);
                print_line(line);
                uint32_t *target = trace->context_registers + 0x318;
                snprintf(line, sizeof(line), "Graphics color target | register=%s | pitch=0x%08x | slice=0x%08x | info=0x%08x | attrib=0x%08x",
                         target[0] ? "set" : "absent", target[1], target[2], target[4], target[5]);
                print_line(line);
                if (!after_initial_draw && opcode == 0x2d && length == 3) {
                    capture_draw_registers(trace, words[offset + 1], words[offset + 2]);
                }
                return true;
            }
            case 0x3f:
                if (length == 4 && depth < 4) {
                    const uint64_t address = ((uint64_t)(words[offset + 2] & 0xffffU) << 32) |
                        (words[offset + 1] & ~3U);
                    const uint32_t nested_count = words[offset + 3] & 0xfffffU;
                    if (address && nested_count) {
                        uint32_t *nested = malloc(nested_count * sizeof(*nested));
                        if (!nested) return false;
                        const bool found = read_compute_memory(GetCurrentProcess(), address, nested,
                                                               nested_count * sizeof(*nested)) &&
                            find_draw_packet(trace, nested, nested_count, depth + 1, after_initial_draw);
                        free(nested);
                        if (found) return true;
                    }
                }
                break;
            case 0x69:
            case 0x76:
                if (length >= 3) {
                    const size_t range = opcode == 0x69 ?
                        sizeof(trace->context_registers) / sizeof(trace->context_registers[0]) :
                        sizeof(trace->shader_registers) / sizeof(trace->shader_registers[0]);
                    uint32_t *registers = opcode == 0x69 ? trace->context_registers : trace->shader_registers;
                    const uint32_t first = words[offset + 1] & 0xffffU;
                    for (size_t i = 2; i < length; ++i) {
                        const size_t reg = first + i - 2;
                        if (reg < range) registers[reg] = words[offset + i];
                    }
                }
                break;
            case 0x79:
                if (length >= 3) {
                    const uint32_t first = words[offset + 1] & 0xffffU;
                    if (first <= 0x242 && 0x242 - first < length - 2) {
                        trace->primitive_type = words[offset + 2 + 0x242 - first] & 0x3fU;
                    }
                }
                break;
            default:
                break;
        }
        offset += length;
    }
    return false;
}

static atomic_flag           g_gfx_exec_lock = ATOMIC_FLAG_INIT;
static bbios_pm4_gfx_state_t g_live_gfx_state;
static bbios_pm4_compute_state_t g_live_gfx_cs_state;
static bool                  g_live_gfx_state_init = false;
static uint64_t              g_last_scene_address = 0ULL;

static bool execute_live_fullscreen_draw(
    const bbios_gfx_fullscreen_draw_t *draw,
    const bbios_gnm_flip_request_t    *flip_req
) {
    const char *cache_dir = getenv("BBIOS_TEST_VULKAN_CACHE");
    const char *geom_spv  = getenv("BBIOS_TEST_RECTLIST_SPIRV");
    if (!cache_dir || !geom_spv) return false;

    char vs_spv[1200], ps_spv[1200];
    snprintf(vs_spv, sizeof(vs_spv), "%s/0x%016llx_0_v16.spv", cache_dir, (unsigned long long)draw->vs_hash);
    snprintf(ps_spv, sizeof(ps_spv), "%s/0x%016llx_0_v16.spv", cache_dir, (unsigned long long)draw->ps_hash);

    size_t scene_tiled_bytes = bbios_rgba8_2d_tiled_byte_size(
        draw->scene_pitch, draw->scene_padded_height, draw->scene_tile_mode
    );
    size_t lut_tiled_bytes   = (size_t)draw->lut_pitch * 8U * 3U * 4U;
    size_t linear_img_bytes  = (size_t)draw->width * draw->height * 4U;
    size_t linear_lut_bytes  = (size_t)draw->lut_width * 3U * 4U;
    size_t target_tiled_bytes = bbios_rgba8_2d_tiled_byte_size(
        draw->target_pitch, draw->target_padded_height, draw->target_tile_mode
    );
    if (!scene_tiled_bytes || !target_tiled_bytes) return false;

    uint8_t *scene_tiled  = malloc(scene_tiled_bytes);
    uint8_t *lut_tiled    = malloc(lut_tiled_bytes);
    uint8_t *scene_linear = malloc(linear_img_bytes);
    uint8_t *lut_linear   = malloc(linear_lut_bytes);
    uint8_t *out_rgba     = malloc(linear_img_bytes);
    uint8_t *target_tiled = malloc(target_tiled_bytes);

    bool ok = false;
    if (scene_tiled && lut_tiled && scene_linear && lut_linear && out_rgba && target_tiled &&
        read_compute_memory(GetCurrentProcess(), draw->scene_address, scene_tiled, scene_tiled_bytes) &&
        read_compute_memory(GetCurrentProcess(), draw->lut_address, lut_tiled, lut_tiled_bytes) &&
        read_compute_memory(GetCurrentProcess(), draw->target_address, target_tiled, target_tiled_bytes)) {

        g_last_scene_address = draw->scene_address;
        uint32_t scene_nonzero_words = 0U;
        const uint32_t *sw = (const uint32_t *)scene_tiled;
        for (size_t i = 0U; i < scene_tiled_bytes / 4U; ++i) {
            if ((sw[i] & 0x00FFFFFFU) != 0U) ++scene_nonzero_words;
        }

        uint32_t out_nonzero = 0U;
        if (bbios_detile_rgba8_2d(scene_tiled, scene_tiled_bytes, draw->width, draw->height,
                                  draw->scene_pitch, draw->scene_padded_height, draw->scene_tile_mode,
                                  false, scene_linear) &&
            bbios_detile_lut_r32_1d_array(lut_tiled, lut_tiled_bytes, draw->lut_width, draw->lut_pitch, lut_linear) &&
            bbios_vulkan_execute_fullscreen_draw(vs_spv, ps_spv, geom_spv, draw, scene_linear, lut_linear,
                                                 out_rgba, &out_nonzero) &&
            bbios_tile_rgba8_2d(out_rgba, draw->width, draw->height, draw->target_pitch, draw->target_padded_height,
                                draw->target_tile_mode, draw->target_is_bgra, target_tiled, target_tiled_bytes) &&
            write_compute_memory(GetCurrentProcess(), draw->target_address, target_tiled, target_tiled_bytes)) {

            uint64_t vo_addr = 0ULL;
            int32_t  vo_idx  = flip_req && flip_req->has_flip ? flip_req->buffer_index : -1;
            int64_t  vo_arg  = flip_req && flip_req->has_flip ? flip_req->flip_arg : -1;
            bbios_videoout_buffer_info_t vo_info;
            if (vo_idx >= 0 && bbios_hle_get_videoout_buffer(vo_idx, &vo_info)) {
                vo_addr = vo_info.address;
            }
            atomic_store(&g_draw_packet_seen, true);
            uint32_t varied_pixels = 0U;
            for (size_t px = 4U; px < linear_img_bytes; px += 4U) {
                if (memcmp(out_rgba + px, out_rgba, 4U) != 0) ++varied_pixels;
            }
            unsigned flip_num = atomic_fetch_add(&g_completed_live_flips, 1U) + 1U;
            if (flip_num <= 5U || (flip_num % 15U) == 0U || varied_pixels > 0U) {
                char line[360];
                snprintf(line, sizeof(line),
                         "Live VideoOut draw #%u | flip_buf=%d | flip_arg=0x%llx | vo_addr=0x%llx | cb0_addr=0x%llx | scene_addr=0x%llx | scene_nonzero=%u | out_nonzero=%u | varied_px=%u | rgba0=%u,%u,%u,%u",
                         flip_num, vo_idx, (unsigned long long)vo_arg, (unsigned long long)vo_addr,
                         (unsigned long long)draw->target_address, (unsigned long long)draw->scene_address,
                         scene_nonzero_words, out_nonzero, varied_pixels,
                         out_rgba[0], out_rgba[1], out_rgba[2], out_rgba[3]);
                print_line(line);
            }

            if (out_nonzero > 0U && !atomic_exchange(&g_nonblack_frame_seen, true)) {
                FILE *fp = fopen("build/live-nonblack-frame.rgba", "wb");
                if (fp) {
                    (void)fwrite(out_rgba, 1U, linear_img_bytes, fp);
                    fclose(fp);
                }
                print_line("Live non-black frame verified and saved to build/live-nonblack-frame.rgba");
            }
            if (varied_pixels > 0U && !atomic_exchange(&g_patterned_frame_seen, true)) {
                FILE *fp = fopen("build/live-patterned-frame.rgba", "wb");
                if (fp) {
                    (void)fwrite(out_rgba, 1U, linear_img_bytes, fp);
                    fclose(fp);
                }
                print_line("Live patterned scene frame verified and saved to build/live-patterned-frame.rgba");
            }
            ok = true;
        }
    }

    free(target_tiled);
    free(out_rgba);
    free(lut_linear);
    free(scene_linear);
    free(lut_tiled);
    free(scene_tiled);
    return ok;
}

static int execute_gfx_pm4_words(
    const uint32_t                 *words,
    size_t                          count,
    unsigned                        depth,
    const bbios_gnm_flip_request_t *flip_req
) {
    static bool logged_opcodes[256];
    for (size_t offset = 0U; offset < count;) {
        uint32_t header = words[offset];
        uint32_t type   = header >> 30;
        if (type == 2U) {
            ++offset;
            continue;
        }
        if (type != 3U) return -1;
        size_t length = ((header >> 16) & 0x3FFFU) + 2U;
        if (length > count - offset) return -1;
        uint32_t opcode = (header >> 8) & 0xFFU;

        switch (opcode) {
            case 0x10U: /* NOP (including prepareFlip markers retired after completion) */
            case 0x28U: /* CONTEXT_CONTROL */
            case 0x31U: /* PFP_SYNC_ME */
            case 0x58U: /* ACQUIRE_MEM */
            case 0x68U: /* SET_CONFIG_REG */
            case 0x84U: /* INCREMENT_DE_COUNTER */
            case 0x86U: /* WAIT_ON_CE_COUNTER */
                break;

            case 0x12U:
            case 0x26U:
            case 0x2AU:
            case 0x2FU:
            case 0x32U:
            case 0x69U:
            case 0x76U:
            case 0x79U:
                bbios_pm4_gfx_apply_register_packet(&g_live_gfx_state, opcode, words + offset, length);
                if (opcode == 0x76U) {
                    bbios_pm4_compute_set_registers(&g_live_gfx_cs_state, words + offset, length);
                }
                break;

            case 0x3CU: { /* WAIT_REG_MEM */
                pm4_wait_sample_t sample = {0};
                bbios_pm4_wait_result_t wait = bbios_pm4_poll_wait_reg_mem(
                    words + offset, length, read_pm4_wait_word, &sample
                );
                if (wait == BBIOS_PM4_WAIT_PENDING) {
                    char line[200];
                    snprintf(line, sizeof(line),
                             "Live GFX WAIT_REG_MEM pending | addr=0x%llx | func=%u | val=0x%08x | ref=0x%08x",
                             (unsigned long long)sample.address, words[offset + 1U] & 7U,
                             sample.value, words[offset + 4U]);
                    print_line(line);
                    return 0;
                }
                if (wait != BBIOS_PM4_WAIT_READY) return -1;
                atomic_store(&g_graphics_wait_ready, true);
                break;
            }

            case 0x3FU: { /* INDIRECT_BUFFER */
                if (length == 4U && depth < 4U) {
                    uint64_t ib_addr  = (((uint64_t)(words[offset + 2U] & 0xFFFFU)) << 32) | (words[offset + 1U] & ~3U);
                    uint32_t ib_words = words[offset + 3U] & 0xFFFFFU;
                    if (ib_addr && ib_words) {
                        uint32_t *nested = malloc((size_t)ib_words * sizeof(uint32_t));
                        if (!nested) return -1;
                        int rc = -1;
                        if (read_compute_memory(GetCurrentProcess(), ib_addr, nested, (size_t)ib_words * sizeof(uint32_t))) {
                            rc = execute_gfx_pm4_words(nested, ib_words, depth + 1U, flip_req);
                        }
                        free(nested);
                        if (rc <= 0) return rc;
                    }
                }
                break;
            }

            case 0x15U: { /* DISPATCH_DIRECT on GFX ring */
                bbios_pm4_dispatch_t disp;
                if (bbios_pm4_compute_decode_dispatch(&g_live_gfx_cs_state, words + offset, length, &disp)) {
                    (void)run_compute_dispatch(GetCurrentProcess(), &disp, &g_live_gfx_cs_state);
                }
                break;
            }

            case 0x50U: { /* DMA_DATA */
                if (length == 7U) {
                    uint32_t cmd_w   = words[offset + 1U];
                    uint32_t dst_sel = (cmd_w >> 20) & 0x3U;
                    uint32_t sas     = (cmd_w >> 26) & 0x1U;
                    uint32_t das     = (cmd_w >> 27) & 0x1U;
                    uint32_t src_sel = (cmd_w >> 29) & 0x3U;
                    uint64_t src_a   = (((uint64_t)(words[offset + 3U] & 0xFFFFU)) << 32) | words[offset + 2U];
                    uint64_t dst_a   = (((uint64_t)(words[offset + 5U] & 0xFFFFU)) << 32) | words[offset + 4U];
                    uint32_t nbytes  = words[offset + 6U] & 0x1FFFFFU;
                    if (dst_a != 0x3022CULL) {
                        char line[220];
                        snprintf(line, sizeof(line),
                                 "GFX DMA_DATA | src_sel=%u dst_sel=%u src=0x%llx dst=0x%llx bytes=%u",
                                 src_sel, dst_sel, (unsigned long long)src_a, (unsigned long long)dst_a, nbytes);
                        print_line(line);
                    }
                    if (dst_a != 0x3022CULL && das == 0U && (dst_sel == 0U || dst_sel == 3U) &&
                        nbytes > 0U && nbytes <= 32U * 1024U * 1024U) {
                        if (src_sel == 2U && (nbytes % 4U) == 0U) {
                            uint32_t *fill = malloc(nbytes);
                            if (fill) {
                                uint32_t pat = words[offset + 2U];
                                for (uint32_t i = 0U; i < nbytes / 4U; ++i) fill[i] = pat;
                                (void)bbios_hle_gpu_write(dst_a, fill, nbytes);
                                free(fill);
                            }
                        } else if (sas == 0U && (src_sel == 0U || src_sel == 3U)) {
                            uint8_t *tmp = malloc(nbytes);
                            if (tmp) {
                                if (read_compute_memory(GetCurrentProcess(), src_a, tmp, nbytes)) {
                                    (void)bbios_hle_gpu_write(dst_a, tmp, nbytes);
                                }
                                free(tmp);
                            }
                        }
                    }
                }
                break;
            }

            case 0x37U: { /* WRITE_DATA */
                if (length >= 5U) {
                    uint32_t dst_sel = (words[offset + 1U] >> 8) & 0xFU;
                    if (dst_sel == 2U || dst_sel == 5U) {
                        uint64_t dst = (((uint64_t)(words[offset + 3U] & 0xFFFFU)) << 32) | (words[offset + 2U] & ~3U);
                        size_t dwords = length - 4U;
                        if (dst && dwords == 1U) (void)bbios_hle_gpu_signal(dst, words[offset + 4U], 4U);
                        else if (dst && dwords == 2U) {
                            uint64_t v64 = (((uint64_t)words[offset + 5U]) << 32) | words[offset + 4U];
                            (void)bbios_hle_gpu_signal(dst, v64, 8U);
                        } else if (dst && dwords > 0U) {
                            (void)bbios_hle_gpu_write(dst, &words[offset + 4U], dwords * 4U);
                        }
                    }
                }
                break;
            }

            case 0x46U: { /* EVENT_WRITE */
                if (length >= 4U) {
                    uint32_t ev_type = words[offset + 1U] & 0x3FU;
                    if (ev_type == 21U || ev_type == 57U) { /* ZpassDone / PixelPipeStatDump */
                        uint64_t q_addr = (((uint64_t)words[offset + 3U]) << 32) | words[offset + 2U];
                        uint64_t ready_pair[16];
                        for (unsigned p = 0U; p < 8U; ++p) {
                            ready_pair[p * 2U]      = 0x8000000000000001ULL;
                            ready_pair[p * 2U + 1U] = 0ULL;
                        }
                        if (q_addr) (void)bbios_hle_gpu_write(q_addr, ready_pair, sizeof(ready_pair));
                    }
                }
                break;
            }

            case 0x47U: { /* EVENT_WRITE_EOP */
                if (length == 6U) {
                    uint32_t data_cntl = words[offset + 3U];
                    uint32_t data_sel  = (data_cntl >> 29) & 0x7U;
                    uint64_t dst       = (((uint64_t)(data_cntl & 0xFFFFU)) << 32) | (words[offset + 2U] & ~3U);
                    if (dst && data_sel == 1U) {
                        (void)bbios_hle_gpu_signal(dst, words[offset + 4U], 4U);
                    } else if (dst && data_sel == 2U) {
                        uint64_t v64 = (((uint64_t)words[offset + 5U]) << 32) | words[offset + 4U];
                        (void)bbios_hle_gpu_signal(dst, v64, 8U);
                    }
                }
                break;
            }

            case 0x49U: { /* RELEASE_MEM */
                if (length == 7U) {
                    uint32_t data_sel = words[offset + 2U] >> 29;
                    uint64_t dst      = (((uint64_t)(words[offset + 4U] & 0xFFFFU)) << 32) | (words[offset + 3U] & ~3U);
                    if (dst && data_sel == 1U) {
                        (void)bbios_hle_gpu_signal(dst, words[offset + 5U], 4U);
                    } else if (dst && data_sel == 2U) {
                        uint64_t v64 = (((uint64_t)words[offset + 6U]) << 32) | words[offset + 5U];
                        (void)bbios_hle_gpu_signal(dst, v64, 8U);
                    }
                }
                break;
            }

            case 0x24U: case 0x25U: case 0x27U: case 0x2CU: case 0x2DU:
            case 0x30U: case 0x35U: case 0x38U: case 0x9DU: {
                bbios_gfx_fullscreen_draw_t fs_draw;
                uint32_t arg1 = length > 1U ? words[offset + 1U] : 0U;
                uint32_t arg2 = length > 2U ? words[offset + 2U] : 0U;
                if (bbios_decode_fullscreen_draw(&g_live_gfx_state, opcode, arg1, arg2,
                                                 read_compute_memory, GetCurrentProcess(), &fs_draw)) {
                    (void)execute_live_fullscreen_draw(&fs_draw, flip_req);
                } else {
                    const uint32_t *sh  = g_live_gfx_state.shader_registers;
                    const uint32_t *ctx = g_live_gfx_state.context_registers;
                    uint64_t vs_a = ((((uint64_t)(sh[0x49] & 0xFFU)) << 32) | sh[0x48]) << 8;
                    uint64_t ps_a = ((((uint64_t)(sh[0x09] & 0xFFU)) << 32) | sh[0x08]) << 8;
                    uint32_t vs_h = 0U, ps_h = 0U;
                    (void)bbios_read_orbshdr_hash(read_compute_memory, GetCurrentProcess(), vs_a, &vs_h, NULL);
                    (void)bbios_read_orbshdr_hash(read_compute_memory, GetCurrentProcess(), ps_a, &ps_h, NULL);
                    const uint32_t *cb = ctx + 0x318U;
                    uint64_t cb_addr = ((uint64_t)cb[0]) << 8;
                    typedef struct { uint32_t vs, ps; uint64_t cb; uint32_t info; } seen_draw_sig_t;
                    static seen_draw_sig_t seen_draws[64];
                    static unsigned seen_draw_count = 0U;
                    bool already_logged = false;
                    for (unsigned s = 0U; s < seen_draw_count; ++s) {
                        if (seen_draws[s].vs == vs_h && seen_draws[s].ps == ps_h &&
                            seen_draws[s].cb == cb_addr && seen_draws[s].info == cb[4]) {
                            already_logged = true;
                            break;
                        }
                    }
                    if (!already_logged && seen_draw_count < 64U) {
                        seen_draws[seen_draw_count++] = (seen_draw_sig_t){vs_h, ps_h, cb_addr, cb[4]};
                        char line[420];
                        snprintf(line, sizeof(line),
                                 "Scene/New GFX draw #%u | op=0x%02x len=%u prim=%u idx_type=%u inst=%u idx_base=0x%llx args=0x%x,0x%x,0x%x | "
                                 "VS=%08x PS=%08x | CB0=0x%llx (pitch=0x%x slice=0x%x info=0x%x attrib=0x%x) | scissor=0x%08x | DB_Z=0x%x",
                                 seen_draw_count, opcode, (unsigned)length, g_live_gfx_state.primitive_type,
                                 g_live_gfx_state.index_type, g_live_gfx_state.num_instances,
                                 (unsigned long long)g_live_gfx_state.index_base,
                                 arg1, arg2, length > 3U ? words[offset + 3U] : 0U,
                                 vs_h, ps_h, (unsigned long long)cb_addr, cb[1], cb[2], cb[4], cb[5],
                                 ctx[0x0DU], ctx[0x010U]);
                        print_line(line);
                        snprintf(line, sizeof(line),
                                 "Scene/New GFX user_data #%u | VS[0..15]=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x",
                                 seen_draw_count,
                                 sh[0x4CU], sh[0x4DU], sh[0x4EU], sh[0x4FU], sh[0x50U], sh[0x51U], sh[0x52U], sh[0x53U],
                                 sh[0x54U], sh[0x55U], sh[0x56U], sh[0x57U], sh[0x58U], sh[0x59U], sh[0x5AU], sh[0x5BU]);
                        print_line(line);
                        snprintf(line, sizeof(line),
                                 "Scene/New GFX ps_data #%u  | PS[0..15]=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x",
                                 seen_draw_count,
                                 sh[0x0CU], sh[0x0DU], sh[0x0EU], sh[0x0FU], sh[0x10U], sh[0x11U], sh[0x12U], sh[0x13U],
                                 sh[0x14U], sh[0x15U], sh[0x16U], sh[0x17U], sh[0x18U], sh[0x19U], sh[0x1AU], sh[0x1BU]);
                        print_line(line);
                    }
                    atomic_store(&g_later_draw_seen, true);
                }
                break;
            }

            default:
                if (!logged_opcodes[opcode]) {
                    logged_opcodes[opcode] = true;
                    char line[140];
                    snprintf(line, sizeof(line), "GFX PM4 unhandled opcode | op=0x%02x | DWORDs=%u",
                             opcode, (unsigned)length);
                    print_line(line);
                }
                break;
        }
        offset += length;
    }
    return 1;
}

static int execute_graphics_submission(
    uint32_t                        count,
    const void *const              *dcb_ptrs,
    const uint32_t                 *dcb_sizes_bytes,
    const void *const              *ccb_ptrs,
    const uint32_t                 *ccb_sizes_bytes,
    const bbios_gnm_flip_request_t *flip_req
) {
    (void)ccb_ptrs;
    (void)ccb_sizes_bytes;
    bbios_pm4_stats_t stats = {0, 0};
    if (!bbios_gnm_scan_buffers(count, dcb_ptrs, dcb_sizes_bytes, &stats)) return -1;

    while (atomic_flag_test_and_set_explicit(&g_gfx_exec_lock, memory_order_acquire)) {}
    if (!g_live_gfx_state_init) {
        bbios_pm4_gfx_reset_state(&g_live_gfx_state);
        memset(&g_live_gfx_cs_state, 0, sizeof(g_live_gfx_cs_state));
        g_live_gfx_state_init = true;
    }
    int rc = 1;
    for (uint32_t i = 0U; i < count; ++i) {
        if (!dcb_ptrs[i] || dcb_sizes_bytes[i] == 0U) continue;
        rc = execute_gfx_pm4_words(
            (const uint32_t *)dcb_ptrs[i], dcb_sizes_bytes[i] / sizeof(uint32_t), 0U, flip_req
        );
        if (rc <= 0) break;
    }
    atomic_flag_clear_explicit(&g_gfx_exec_lock, memory_order_release);
    return rc;
}
#endif
#endif

static void print_fault_frames(const bbios_x64_context_t *ctx, uint64_t stack_top) {
    char buf[140];
    uint64_t frame = ctx->rbp;
    for (unsigned depth = 0; depth < 12; ++depth) {
        if (stack_top < 16 || frame < ctx->rsp || frame > stack_top - 16 || (frame & 7)) break;
        const uint64_t *pair = (const uint64_t *)(uintptr_t)frame;
        snprintf(buf, sizeof(buf), "Fault frame | depth=%u | return RVA=0x%llx",
                 depth, (unsigned long long)(pair[1] - g_live_base));
        print_line(buf);
        if (pair[0] <= frame) break;
        frame = pair[0];
    }
}

void bbios_test_boot_rip(uint64_t rip) {
    static atomic_bool saw_init;
    static atomic_bool saw_invalid_surface;
    if (g_live_base == 0) return;
    const uint64_t rva = rip - g_live_base;
    if (g_live_ctx && rva == 0x11f1fd0 && (uint32_t)g_live_ctx->rsi == 0 &&
        !atomic_exchange(&saw_invalid_surface, true)) {
        uint64_t caller = 0;
        if (g_live_ctx->rsp <= g_live_stack_top && g_live_stack_top - g_live_ctx->rsp <= 0x10000ULL) {
            caller = *(const uint64_t *)(uintptr_t)g_live_ctx->rsp - g_live_base;
        }
        char buf[256];
        snprintf(buf, sizeof(buf),
                 "Surface layout | zero input at RVA=0x11f1fd0 | caller=0x%llx | args=0x%llx,0x%llx,0x%llx",
                 (unsigned long long)caller, (unsigned long long)g_live_ctx->rdi,
                 (unsigned long long)g_live_ctx->rsi, (unsigned long long)g_live_ctx->rdx);
        print_line(buf);
        print_fault_frames(g_live_ctx, g_live_stack_top);
    }
    if (g_live_ctx && (rva == 0x21949df || rva == 0x21949e2 || rva == 0x21949f4 ||
                      rva == 0x2194b63 || rva == 0x21b66cf ||
                      rva == 0x26d3fdf ||
                      rva == 0x26d408d || rva == 0x21b6943 || rva == 0x216545a ||
                      rva == 0x216b2b0 || rva == 0x26b1216 || rva == 0x26b122e ||
                      rva == 0x26b1255 || rva == 0x2165481 || rva == 0x216b10f ||
                      rva == 0x216b16d || rva == 0x26d3e20 || rva == 0x216b4e8)) {
        char buf[256];
        snprintf(buf, sizeof(buf), "GPU dependency | RVA=0x%llx | RDI=0x%llx | RSI=0x%llx | RAX=0x%llx | R13=0x%llx",
                 (unsigned long long)rva, (unsigned long long)g_live_ctx->rdi,
                 (unsigned long long)g_live_ctx->rsi, (unsigned long long)g_live_ctx->rax,
                 (unsigned long long)g_live_ctx->r13);
        print_line(buf);
        if (rva == 0x21949df && g_live_ctx->rax >= g_live_base &&
            g_live_span >= 32 && g_live_ctx->rax - g_live_base <= g_live_span - 32) {
            const uint64_t *methods = (const uint64_t *)(uintptr_t)g_live_ctx->rax;
            snprintf(buf, sizeof(buf), "GPU wait | target RVA=0x%llx",
                     (unsigned long long)(methods[3] - g_live_base));
            print_line(buf);
        }
    }
    if (rip == g_live_base + 0x20ULL && !atomic_exchange(&saw_init, true)) {
        print_line("Checkpoint: DT_INIT entered");
    }
    if (rip == g_live_base + 0x1e4a6c0ULL && !atomic_exchange(&g_saw_main, true)) {
        print_line("Checkpoint: candidate main entered");
    }
}

void bbios_test_boot_hle(uint64_t slot, const char *name, bool returning, uint64_t result) {
    static atomic_bool seen[8192];
    static atomic_bool capture_started;
    if (!atomic_load(&g_saw_main) || slot >= 8192 || !name) return;
#ifdef BBIOS_TEST_VULKAN
    if (atomic_load(&g_traced_flips) >= 2 && g_live_ctx && g_live_stack_top == g_initial_stack_top) {
        static unsigned remaining = 120;
        if (remaining) {
            --remaining;
            char line[220];
            uint64_t caller = 0;
            (void)read_compute_memory(GetCurrentProcess(), g_live_ctx->rsp, &caller, sizeof(caller));
            snprintf(line, sizeof(line), "After second flip | %s | %s | caller RVA=0x%llx | arg0=0x%llx | result=0x%llx",
                     name, returning ? "return" : "enter", (unsigned long long)(caller - g_live_base),
                     (unsigned long long)g_live_ctx->rdi, (unsigned long long)result);
            print_line(line);
        }
    }
#endif
#if defined(BBIOS_TEST_THREADS)
#ifdef BBIOS_TEST_VULKAN
    if (!returning && g_live_ctx && getenv("BBIOS_TEST_WAIT_SCENE") &&
        (!strcmp(name, "fopen") || !strcmp(name, "open") ||
         !strcmp(name, "sceKernelOpen") || !strcmp(name, "sceFiosFHOpenSync"))) {
        char gpath[160] = {0};
        uint64_t p_arg = !strcmp(name, "sceFiosFHOpenSync") ? g_live_ctx->rsi : g_live_ctx->rdi;
        if (p_arg && read_compute_memory(GetCurrentProcess(), p_arg, gpath, sizeof(gpath) - 1U) && gpath[0] >= 32) {
            char fl[240];
            snprintf(fl, sizeof(fl), "Guest file open | %s | path=%.150s", name, gpath);
            print_line(fl);
        }
    }
#endif
    if (returning) g_recent_hle[g_recent_hle_count++ % 8U] = name;
    if (!returning && g_live_ctx &&
        (!strcmp(name, "auto_stub:libSceGnmDriver:ln33zjBrfjk") ||
         !strcmp(name, "sceGnmValidateCommandBuffers") ||
         !strcmp(name, "sceGnmMapComputeQueue") ||
         !strcmp(name, "sceGnmDingDong") ||
         !strcmp(name, "auto_stub:libSceGnmDriver:byXlqupd8cE") ||
         !strcmp(name, "auto_stub:libSceGnmDriver:29oKvKXzEZo")) &&
        g_live_ctx->rsp <= g_live_stack_top && g_live_stack_top - g_live_ctx->rsp <= 0x10000ULL) {
        char trace[280];
        uint64_t return_rip = *(const uint64_t *)(uintptr_t)g_live_ctx->rsp;
        snprintf(trace, sizeof(trace), "GPU import | %s | return RVA=0x%llx | args=0x%llx,0x%llx,0x%llx,0x%llx,0x%llx",
                 name, (unsigned long long)(return_rip - g_live_base),
                 (unsigned long long)g_live_ctx->rdi, (unsigned long long)g_live_ctx->rsi,
                 (unsigned long long)g_live_ctx->rdx, (unsigned long long)g_live_ctx->rcx,
                 (unsigned long long)g_live_ctx->r8);
        print_line(trace);
    }
#endif
    if (returning && result == BBIOS_ORBIS_OK && g_live_ctx &&
        (!strcmp(name, "sceGnmSubmitCommandBuffers") || !strcmp(name, "sceGnmSubmitAndFlipCommandBuffers"))) {
        uint32_t count = (uint32_t)g_live_ctx->rdi;
        bbios_pm4_stats_t draw = {0, 0}, constant = {0, 0};
        const void *const *dcb = (const void *const *)(uintptr_t)g_live_ctx->rsi;
        const uint32_t *dcb_sizes = (const uint32_t *)(uintptr_t)g_live_ctx->rdx;
        bool valid = bbios_gnm_scan_buffers(count, dcb, dcb_sizes, &draw);
        if (valid && g_live_ctx->rcx) {
            valid = bbios_gnm_scan_buffers(count, (const void *const *)(uintptr_t)g_live_ctx->rcx,
                (const uint32_t *)(uintptr_t)g_live_ctx->r8, &constant);
        }
        if (valid && draw.packets + constant.packets > 0 && !atomic_exchange(&capture_started, true)) {
            char buf[200];
            snprintf(buf, sizeof(buf), "Checkpoint: %s | draw packets=%llu | constant packets=%llu",
                     name, (unsigned long long)draw.packets, (unsigned long long)constant.packets);
            print_line(buf);
            for (uint32_t i = 0; i < count; ++i) {
                if (!dcb_sizes[i]) continue;
                uint32_t header = *(const uint32_t *)dcb[i];
                snprintf(buf, sizeof(buf), "First draw buffer | bytes=%u | PM4 type=%u | opcode=0x%02x",
                         dcb_sizes[i], header >> 30, (header >> 8) & 0xffU);
                print_line(buf);
                if (header >> 30 == 3 && ((header >> 8) & 0xffU) == 0x3c) {
                    size_t words = ((header >> 16) & 0x3fffU) + 2U;
                    const uint32_t *packet = dcb[i];
                    pm4_wait_sample_t sample = {0};
                    bbios_pm4_wait_result_t wait = bbios_pm4_poll_wait_reg_mem(
                        packet, words, read_pm4_wait_word, &sample);
                    snprintf(buf, sizeof(buf), "WAIT_REG_MEM | first poll=%s",
                             bbios_pm4_wait_result_name(wait));
                    print_line(buf);
#ifdef BBIOS_TEST_VULKAN
                    atomic_store(&g_graphics_wait_ready, wait == BBIOS_PM4_WAIT_READY);
#endif
                    if (sample.read) {
                        snprintf(buf, sizeof(buf),
                                 "WAIT_REG_MEM sample | address=0x%llx | function=%u | value=0x%08x | reference=0x%08x | mask=0x%08x | interval=%u",
                                 (unsigned long long)sample.address, packet[1] & 7U,
                                 sample.value, packet[4], packet[5], packet[6]);
                        print_line(buf);
#if defined(BBIOS_TEST_THREADS) && defined(_WIN32)
                        trace_compute_ring_target(sample.address);
#endif
                    }
                }
                break;
            }
            atomic_store(&g_reached_submit, true);
        }
#ifdef BBIOS_TEST_VULKAN
        const bool following_draws = getenv("BBIOS_TEST_TRACE_NEXT_DRAW") != NULL;
        const bool first_draw_seen = atomic_load(&g_draw_packet_seen);
        if (getenv("BBIOS_TEST_TRACE_DRAW") && atomic_load(&g_graphics_wait_ready) &&
            (!first_draw_seen || (following_draws && !atomic_load(&g_later_draw_seen)))) {
            draw_trace_t trace = {0};
            if (!strcmp(name, "sceGnmSubmitAndFlipCommandBuffers") && count && dcb[0] &&
                dcb_sizes[0] >= sizeof(uint32_t)) {
                char line[200];
                uint64_t arguments[3] = {0};
                if (following_draws) {
                    atomic_fetch_add(&g_traced_flips, 1);
                    // The first stack argument follows the guest return address.
                    (void)read_compute_memory(GetCurrentProcess(), g_live_ctx->rsp + 8, arguments, sizeof(arguments));
                }
                snprintf(line, sizeof(line), "Graphics flip submission | buffers=%u | first bytes=%u | header=0x%08x | framing=%s",
                         count, dcb_sizes[0], *(const uint32_t *)dcb[0], valid ? "valid" : "invalid");
                print_line(line);
                if (following_draws) {
                    snprintf(line, sizeof(line), "Graphics flip request | buffer=%u | mode=%u | arg=0x%llx",
                             (uint32_t)arguments[0], (uint32_t)arguments[1], (unsigned long long)arguments[2]);
                    print_line(line);
                }
            }
            for (uint32_t i = 0; i < count; ++i) {
                if (dcb[i] && dcb_sizes[i] && dcb_sizes[i] % sizeof(uint32_t) == 0 &&
                    find_draw_packet(&trace, dcb[i], dcb_sizes[i] / sizeof(uint32_t), 0, first_draw_seen)) {
                    if (first_draw_seen) {
                        print_line("Subsequent graphics draw received");
                        atomic_store(&g_later_draw_seen, true);
                    } else {
                        atomic_store(&g_draw_packet_seen, true);
                    }
                    break;
                }
            }
        }
#endif
    }
    if (atomic_load(&seen[slot])) return;
    char buf[256];
    snprintf(buf, sizeof(buf), "Main HLE | %s | %s | result=0x%llx",
             returning ? "return" : "enter", name, (unsigned long long)result);
    print_line(buf);
    if (returning) atomic_store(&seen[slot], true);
}

#if defined(BBIOS_TEST_THREADS)
static void report_worker_failure(const bbios_x64_context_t *ctx) {
    char buf[300];
    snprintf(buf, sizeof(buf), "Worker fault registers | RDI=0x%llx RSI=0x%llx RAX=0x%llx RCX=0x%llx RDX=0x%llx",
             (unsigned long long)ctx->rdi, (unsigned long long)ctx->rsi,
             (unsigned long long)ctx->rax, (unsigned long long)ctx->rcx,
             (unsigned long long)ctx->rdx);
    print_line(buf);

    bbios_trap_info_t trap;
    bbios_cpu_get_last_trap_info(&trap);
    snprintf(buf, sizeof(buf), "Worker trap insn | reason=%u | RVA=0x%llx | bytes=%02x %02x %02x %02x %02x %02x %02x %02x",
             trap.trap_reason, (unsigned long long)trap.trap_rva,
             trap.insn_bytes[0], trap.insn_bytes[1], trap.insn_bytes[2], trap.insn_bytes[3],
             trap.insn_bytes[4], trap.insn_bytes[5], trap.insn_bytes[6], trap.insn_bytes[7]);
    print_line(buf);
    if (trap.trap_rip == ctx->rip) {
        for (unsigned i = 0; i < 16; ++i) {
            if (trap.recent_rips[i] < g_live_base) continue;
            snprintf(buf, sizeof(buf), "Worker trace | RVA=0x%llx",
                     (unsigned long long)(trap.recent_rips[i] - g_live_base));
            print_line(buf);
        }
    }
    unsigned first = g_recent_hle_count > 8U ? g_recent_hle_count - 8U : 0U;
    for (unsigned i = first; i < g_recent_hle_count; ++i) {
        snprintf(buf, sizeof(buf), "Worker HLE | %s", g_recent_hle[i % 8U]);
        print_line(buf);
    }
}

static void run_guest_thread(bbios_x64_context_t *ctx) {
    char buf[256];
    g_live_ctx = ctx;
    g_live_stack_top = ctx->rsp;
    snprintf(buf, sizeof(buf), "Worker | start | RVA=0x%llx",
             (unsigned long long)(ctx->rip - g_live_base));
    print_line(buf);
    int status = BBIOS_STEP_OK;
    while (ctx->rip != 0 && status == BBIOS_STEP_OK) {
        status = bbios_cpu_step_or_run(ctx, 1000);
    }
    snprintf(buf, sizeof(buf), "Worker | stop | status=%d | trap=%u | RVA=0x%llx",
             status, ctx->trap_reason, (unsigned long long)(ctx->rip - g_live_base));
    print_line(buf);
    if (status != BBIOS_STEP_OK) {
        report_worker_failure(ctx);
        exit(8);
    }
    g_live_ctx = NULL;
}
#endif

static void dump_execution_state(const char *header_title) {
    char buf[512];
    print_line("");
    print_line(header_title);

    if (g_live_ctx) {
        uint64_t rva = (g_live_ctx->rip >= g_live_base) ? (g_live_ctx->rip - g_live_base) : g_live_ctx->rip;
        snprintf(buf, sizeof(buf),
                 "Guest RIP: 0x%llx (RVA: 0x%llx) | RSP: 0x%llx | RAX: 0x%llx | RDI: 0x%llx | RSI: 0x%llx",
                 (unsigned long long)g_live_ctx->rip,
                 (unsigned long long)rva,
                 (unsigned long long)g_live_ctx->rsp,
                 (unsigned long long)g_live_ctx->rax,
                 (unsigned long long)g_live_ctx->rdi,
                 (unsigned long long)g_live_ctx->rsi);
        print_line(buf);
        if (g_live_ctx->rsp <= g_live_stack_top &&
            g_live_stack_top - g_live_ctx->rsp <= 0x10000ULL) {
            const uint64_t *caller = (const uint64_t *)(uintptr_t)g_live_ctx->rsp;
            snprintf(buf, sizeof(buf), "Fault caller | return RVA=0x%llx",
                     (unsigned long long)(*caller - g_live_base));
            print_line(buf);
        }
    }

    bbios_aot_telemetry_t tel;
    bbios_cpu_get_telemetry(&tel);
    snprintf(buf, sizeof(buf),
             "Telemetry: AOT_Dispatches=%llu | AOT_O1_Hits=%llu | Interp_Insts=%llu | HLE_Calls=%llu | Video/Gnm=%s",
             (unsigned long long)tel.aot_direct_dispatches,
             (unsigned long long)tel.aot_indirect_cache_hits,
             (unsigned long long)tel.interp_fallback_insts,
             (unsigned long long)tel.hle_trampoline_calls,
             bbios_hle_reached_video_or_gnm() ? "YES!" : "NO");
    print_line(buf);

    size_t unique_calls = bbios_hle_get_unique_called_count();
    snprintf(buf, sizeof(buf), "\nChronological Unique Orbis HLE / Libc Calls (%llu unique APIs invoked):",
             (unsigned long long)unique_calls);
    print_line(buf);
    for (size_t i = 0; i < unique_calls && i < 300; ++i) {
        const bbios_hle_trace_entry_t *e = bbios_hle_get_unique_called_at(i);
        if (e) {
            snprintf(buf, sizeof(buf),
                     "  [%02llu] %-20s :: %-34s (nid=%s, calls=%llu, arg0=0x%llx)",
                     (unsigned long long)(i + 1),
                     e->module_name ? e->module_name : "?",
                     e->debug_name ? e->debug_name : "<auto-stub>",
                     e->nid ? e->nid : "?",
                     (unsigned long long)e->call_count,
                     (unsigned long long)e->first_arg0);
            print_line(buf);
        }
    }

    bbios_trap_info_t trap;
    bbios_cpu_get_last_trap_info(&trap);
    print_line("\nRecent RIP History (oldest -> newest):");
    for (int i = 0; i < 16; ++i) {
        if (trap.recent_rips[i] != 0ULL) {
            uint64_t r = (trap.recent_rips[i] >= g_live_base) ? (trap.recent_rips[i] - g_live_base) : trap.recent_rips[i];
            snprintf(buf, sizeof(buf), "  [%02d] 0x%llx (RVA 0x%llx)",
                     i, (unsigned long long)trap.recent_rips[i], (unsigned long long)r);
            print_line(buf);
        }
    }
}

#if defined(_WIN32)
typedef struct _WIN_EXC_RECORD {
    unsigned int ExceptionCode;
    unsigned int ExceptionFlags;
    void        *ExceptionRecord;
    void        *ExceptionAddress;
    unsigned int NumberParameters;
    unsigned int _pad;
    unsigned long long ExceptionInformation[15];
} WIN_EXC_RECORD;

typedef struct _WIN_EXC_PTRS {
    WIN_EXC_RECORD *ExceptionRecord;
    void           *ContextRecord;
} WIN_EXC_PTRS;

typedef long (__stdcall *LPTOP_LEVEL_EXC_FILTER)(WIN_EXC_PTRS *);
__declspec(dllimport) LPTOP_LEVEL_EXC_FILTER __stdcall SetUnhandledExceptionFilter(LPTOP_LEVEL_EXC_FILTER fn);


static long __stdcall crash_filter(WIN_EXC_PTRS *ep) {
    char buf[512];
    if (ep && ep->ExceptionRecord) {
        snprintf(buf, sizeof(buf),
                 "\n[FAULT CAUGHT] Code=0x%08x | HostIP=%p | FaultAddr=0x%llx",
                 ep->ExceptionRecord->ExceptionCode,
                 ep->ExceptionRecord->ExceptionAddress,
                 ep->ExceptionRecord->ExceptionInformation[1]);
        print_line(buf);
    }
#if !defined(BBIOS_TEST_THREADS)
    /* Scan top 16 KiB of initial stack for return RVAs inside PT_LOAD[0] and string pointers in .rodata */
    if (g_initial_stack_top != 0ULL && g_live_base != 0ULL) {
        print_line("\nTop-of-Stack Root Call Frames & .rodata Strings:");
        int shown = 0;
        for (uint64_t sp = g_initial_stack_top - 8ULL; sp >= g_initial_stack_top - 0x4000ULL && shown < 30; sp -= 8ULL) {
            uint64_t val = *(uint64_t *)(uintptr_t)sp;
            if (val > g_live_base && val < g_live_base + 0x50D96DCULL) {
                uint64_t rva = val - g_live_base;
                if (rva >= 0x4500000ULL) {
                    const char *str = (const char *)(uintptr_t)val;
                    if (str[0] >= 32 && str[0] < 127) {
                        snprintf(buf, sizeof(buf), "  [SP -0x%04llx] STR @ RVA 0x%llx: %.90s",
                                 (unsigned long long)(g_initial_stack_top - sp), (unsigned long long)rva, str);
                        print_line(buf);
                        shown++;
                    }
                } else {
                    snprintf(buf, sizeof(buf), "  [SP -0x%04llx] CODE RVA 0x%llx",
                             (unsigned long long)(g_initial_stack_top - sp), (unsigned long long)rva);
                    print_line(buf);
                    shown++;
                }
            }
        }
    }
    dump_execution_state("=== State Snapshot at Fault ===");
#else
    if (g_live_ctx) {
        snprintf(buf, sizeof(buf), "Fault guest | RVA=0x%llx | RAX=0x%llx | RDI=0x%llx | RSI=0x%llx | RDX=0x%llx",
                 (unsigned long long)(g_live_ctx->rip - g_live_base),
                 (unsigned long long)g_live_ctx->rax, (unsigned long long)g_live_ctx->rdi,
                 (unsigned long long)g_live_ctx->rsi, (unsigned long long)g_live_ctx->rdx);
        print_line(buf);
    }
#endif
    exit(7);
    return 1;
}
#endif

static void on_dantelion2_panic_hook(bbios_x64_context_t *ctx) {
    char buf[512];
    const char *s_rdi = (ctx->rdi > g_live_base && ctx->rdi < g_live_base + 0x6000000ULL) ? (const char *)(uintptr_t)ctx->rdi : "";
    const char *s_rsi = (ctx->rsi > g_live_base && ctx->rsi < g_live_base + 0x6000000ULL) ? (const char *)(uintptr_t)ctx->rsi : "";
    const char *s_rdx = (ctx->rdx > g_live_base && ctx->rdx < g_live_base + 0x6000000ULL) ? (const char *)(uintptr_t)ctx->rdx : "";
    const char *s_rcx = (ctx->rcx > g_live_base && ctx->rcx < g_live_base + 0x6000000ULL) ? (const char *)(uintptr_t)ctx->rcx : "";
    uint64_t ret_rip = *(uint64_t *)(uintptr_t)ctx->rsp;
    uint64_t ret_rva = (ret_rip >= g_live_base) ? (ret_rip - g_live_base) : ret_rip;

    snprintf(buf, sizeof(buf),
             "\n[DANTELION2 PANIC INTERCEPTED] Caller RVA=0x%llx\n"
             "  RDI=0x%llx (%s)\n  RSI=0x%llx (%s)\n  RDX=0x%llx (%s)\n  RCX=0x%llx (%s)\n  R8=0x%llx",
             (unsigned long long)ret_rva,
             (unsigned long long)ctx->rdi, s_rdi,
             (unsigned long long)ctx->rsi, s_rsi,
             (unsigned long long)ctx->rdx, s_rdx,
             (unsigned long long)ctx->rcx, s_rcx,
             (unsigned long long)ctx->r8);
    print_line(buf);
    ctx->rip = 0ULL; /* Halt cleanly on first panic */
}

int main(int argc, char **argv) {
#if defined(_WIN32)
    SetUnhandledExceptionFilter(crash_filter);
#endif
    const char *game_dir   = (argc > 1) ? argv[1] : "C:/Bloodborne/game";
    const char *eboot_path = (argc > 2) ? argv[2] : "C:/Bloodborne/game/eboot.bin";
    size_t      max_steps  = (argc > 3) ? (size_t)strtoull(argv[3], NULL, 10) : 2000000ULL;
    char        buf[512];

    print_line("=== Bloodborne-iOS Zero-JIT AOT Headless Boot Runner ===");
    if (bbios_memory_init(BBIOS_DIRECT_MEM_12GB_BYTES, BBIOS_FLEX_MEM_12GB_BYTES) != 0) {
        return 1;
    }

    bbios_hle_init(game_dir);
    bbios_hle_set_guest_compar_runner(bbios_guest_compare);
#if defined(BBIOS_TEST_THREADS)
    bbios_hle_set_guest_thread_runner(run_guest_thread);
#ifdef _WIN32
    bbios_hle_set_compute_queue_notifier(trace_first_compute_submit);
#ifdef BBIOS_TEST_VULKAN
    if (getenv("BBIOS_TEST_PM4_EXECUTE")) {
        bbios_hle_set_graphics_submit_handler(execute_graphics_submission);
    }
#endif
#endif
#endif

    bbios_x64_context_t ctx;
    bbios_reloc_stats_t reloc_stats = {0};
    const int load_status = bbios_guest_boot_prepare(eboot_path, &ctx, &reloc_stats);
    if (load_status != 0) return load_status;
    g_live_base = (uint64_t)(uintptr_t)ctx.guest_image_base;
    bbios_eboot_image_info_t image_info;
    if (bbios_get_loaded_eboot_info(&image_info) == 0) {
        g_live_span = image_info.image_span_bytes;
    }

    snprintf(buf, sizeof(buf),
             "Loaded Image Base: 0x%llx | RELA=%u | JMPREL=%u | AOT Mode: Zero-JIT",
             (unsigned long long)g_live_base,
             reloc_stats.rela_applied,
             reloc_stats.jmprel_bound);
    print_line(buf);

    const uint64_t stack_top = ctx.rsp;
    g_initial_stack_top = stack_top;
    g_live_stack_top = stack_top;

    g_live_ctx = &ctx;

    bbios_aot_telemetry_t initial;
    bbios_cpu_get_telemetry(&initial);
    snprintf(buf, sizeof(buf), "Entering guest | RVA=0x%llx | registered AOT=%llu",
             (unsigned long long)(ctx.rip - g_live_base),
             (unsigned long long)initial.aot_registered_funcs);
    print_line(buf);

    size_t chunk = 1000ULL;
    size_t executed = 0ULL;
    int step_rc = BBIOS_STEP_OK;

    while (executed < max_steps) {
        size_t batch = (max_steps - executed < chunk) ? (max_steps - executed) : chunk;
        step_rc = bbios_cpu_step_or_run(&ctx, batch);
        executed += batch;

        if (executed % 25000000ULL == 0) {
            bbios_aot_telemetry_t sample;
            bbios_cpu_get_telemetry(&sample);
            snprintf(buf, sizeof(buf), "Progress | blocks=%llu | RVA=0x%llx | HLE=%llu",
                     (unsigned long long)executed, (unsigned long long)(ctx.rip - g_live_base),
                     (unsigned long long)sample.hle_trampoline_calls);
            print_line(buf);
        }

#if defined(BBIOS_TEST_THREADS)
        bool reached_checkpoint = atomic_load(&g_reached_submit);
#ifdef BBIOS_TEST_VULKAN
        if (reached_checkpoint && getenv("BBIOS_TEST_TRACE_DRAW") && atomic_load(&g_graphics_wait_ready)) {
            if (getenv("BBIOS_TEST_WAIT_SCENE")) {
                const char *mf = getenv("BBIOS_TEST_MAX_FLIPS");
                unsigned max_flips = mf ? (unsigned)strtoull(mf, NULL, 10) : 12U;
                reached_checkpoint = atomic_load(&g_patterned_frame_seen) ||
                    atomic_load(&g_completed_live_flips) >= max_flips;
            } else {
                reached_checkpoint = getenv("BBIOS_TEST_TRACE_NEXT_DRAW") ?
                    atomic_load(&g_later_draw_seen) : atomic_load(&g_draw_packet_seen);
            }
        }
#endif
#else
        const bool reached_checkpoint = bbios_hle_reached_video_or_gnm();
#endif
        if (reached_checkpoint || step_rc != BBIOS_STEP_OK || ctx.rip == 0ULL) {
            break;
        }
    }

#if defined(BBIOS_TEST_THREADS)
    const bool reached_video = atomic_load(&g_reached_submit);
#else
    const bool reached_video = bbios_hle_reached_video_or_gnm();
#endif
    const char *outcome = "step budget exhausted before video";
    if (step_rc != BBIOS_STEP_OK) {
        outcome = "CPU stopped with an error";
    } else if (reached_video) {
        outcome = "graphics checkpoint reached";
    } else if (ctx.rip == 0ULL) {
        outcome = "guest exited before video";
    }
    snprintf(buf, sizeof(buf), "=== Boot outcome: %s (CPU status=%d) ===", outcome, step_rc);
#if defined(BBIOS_TEST_THREADS)
    print_line(buf);
#else
    dump_execution_state(buf);
#endif

    if (step_rc == BBIOS_STEP_TRAP) {
        print_fault_frames(&ctx, stack_top);
        if (ctx.rsp <= stack_top && stack_top - ctx.rsp <= 0x10000ULL) {
            snprintf(buf, sizeof(buf), "Fault caller | stack-top value relative to image=0x%llx",
                     (unsigned long long)(*(const uint64_t *)(uintptr_t)ctx.rsp - g_live_base));
            print_line(buf);
        }
        bbios_trap_info_t trap;
        bbios_cpu_get_last_trap_info(&trap);
        snprintf(buf, sizeof(buf),
                 "\nTrap Reason=%u @ RVA 0x%llx | Bytes: %02x %02x %02x %02x %02x %02x %02x %02x",
                 trap.trap_reason,
                 (unsigned long long)trap.trap_rva,
                 trap.insn_bytes[0], trap.insn_bytes[1], trap.insn_bytes[2], trap.insn_bytes[3],
                 trap.insn_bytes[4], trap.insn_bytes[5], trap.insn_bytes[6], trap.insn_bytes[7]);
        print_line(buf);
    }

    int result = step_rc != BBIOS_STEP_OK ? 5 : (reached_video ? 0 : 6);
#ifdef BBIOS_TEST_VULKAN
    if (result == 0) {
        const unsigned verified = atomic_load(&g_verified_vulkan_dispatches);
        const unsigned flips    = atomic_load(&g_completed_live_flips);
        snprintf(buf, sizeof(buf),
                 "Vulkan boot diagnostic | dispatches with verified guest writeback=%u | completed live flips=%u | nonblack=%u",
                 verified, flips, atomic_load(&g_nonblack_frame_seen) ? 1U : 0U);
        print_line(buf);
        if (getenv("BBIOS_TEST_WAIT_SCENE")) {
            dump_execution_state("=== Post-Flip Diagnostic Snapshot ===");
        }
        if (!verified) result = 7;
        if (getenv("BBIOS_TEST_PM4_EXECUTE") && !atomic_load(&g_graphics_wait_ready)) result = 9;
        if (getenv("BBIOS_TEST_TRACE_DRAW") && atomic_load(&g_graphics_wait_ready) &&
            !atomic_load(&g_draw_packet_seen)) result = 10;
        if (getenv("BBIOS_TEST_TRACE_NEXT_DRAW") && !atomic_load(&g_later_draw_seen)) result = 11;
    }
#endif
#if !defined(BBIOS_TEST_THREADS)
    g_live_ctx = NULL;
    bbios_release_orbis_entry_stack();
    bbios_unload_eboot_image();
    bbios_memory_shutdown();
#endif
    return result;
}
