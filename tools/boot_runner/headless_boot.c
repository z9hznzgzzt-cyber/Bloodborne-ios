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

static _Thread_local bbios_x64_context_t *g_live_ctx = NULL;
static _Thread_local uint64_t g_live_stack_top = 0;
static uint64_t             g_live_base = 0ULL;
static uint64_t             g_live_span = 0ULL;
static atomic_bool          g_saw_main = false;
static atomic_bool          g_reached_submit = false;
#ifdef BBIOS_TEST_VULKAN
static atomic_uint          g_verified_vulkan_dispatches = 0;
#endif

#if defined(BBIOS_TEST_THREADS)
static _Thread_local const char *g_recent_hle[8];
static _Thread_local unsigned g_recent_hle_count;
static atomic_flag g_mapping_lock = ATOMIC_FLAG_INIT;
static struct {
    uint64_t begin, size;
    uint32_t prot;
} g_guest_mappings[512];
static size_t g_guest_mapping_count;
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
bool bbios_vulkan_verify_first_dispatch(const char *spirv_path, const uint32_t constants[8],
                                        const uint32_t *input, uint32_t pixels, uint32_t groups,
                                        uint32_t *output_pixels);

static size_t thin_1d_first_row_index(size_t x) {
    // 8x8 microtiles with interleaved X/Y bits, restricted to row and slice zero.
    return (x / 8) * 64 + (x & 1U) + ((x & 2U) << 1) + ((x & 4U) << 2);
}

static bool write_first_compute_image(HANDLE process, const uint32_t image[8],
                                      const uint32_t *pixels, size_t count) {
    enum { orbis_write_permissions = 0x02 | 0x20 }; // CPU_WRITE | GPU_WRITE
    const uint64_t base = (((uint64_t)(image[1] & 0x3fU) << 32) | image[0]) << 8;
    const size_t pitch = ((image[4] >> 13) & 0x3fffU) + 1;
    const uint32_t layer = image[5] & 0x1fffU;
    if (!base || !count || (image[3] >> 20 & 31U) != 13 || pitch % 8 || pitch < count) return false;
    // One 8-row stripe per array slice for a height-one Thin1DThin texture.
    const uint64_t address = base + (uint64_t)layer * pitch * 8U * sizeof(uint32_t);

    const size_t bytes = (thin_1d_first_row_index(count - 1) + 1) * sizeof(uint32_t);
    uint32_t *tiled = malloc(bytes);
    if (!tiled) return false;
    void *guest = (void *)(uintptr_t)address;
    bool ok = false;
    while (atomic_flag_test_and_set_explicit(&g_mapping_lock, memory_order_acquire)) {}
    for (size_t i = 0; i < g_guest_mapping_count; ++i) {
        const uint64_t start = g_guest_mappings[i].begin;
        const uint64_t mapping_size = g_guest_mappings[i].size;
        const uint32_t prot = g_guest_mappings[i].prot;
        if (address < start || mapping_size < bytes || address - start > mapping_size - bytes) continue;
        if ((prot & orbis_write_permissions) == 0 && prot) break;
        if (!ReadProcessMemory(process, guest, tiled, bytes, NULL)) break;
        for (size_t x = 0; x < count; ++x) tiled[thin_1d_first_row_index(x)] = pixels[x];
        ok = WriteProcessMemory(process, guest, tiled, bytes, NULL) != 0 &&
            ReadProcessMemory(process, guest, tiled, bytes, NULL) != 0;
        for (size_t x = 0; ok && x < count; ++x) {
            ok = tiled[thin_1d_first_row_index(x)] == pixels[x];
        }
        break;
    }
    atomic_flag_clear_explicit(&g_mapping_lock, memory_order_release);
    free(tiled);
    return ok;
}
#endif

static void inspect_first_compute_inputs(HANDLE process, const uint32_t *user_data,
                                         const bbios_pm4_dispatch_t *dispatch, bool capture) {
    (void)dispatch;
    const uint64_t table = ((uint64_t)(user_data[3] & 0xffffU) << 32) | user_data[2];
    uint32_t constants_desc[4], constants[8], input[4096];
    if (!table ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)table, constants_desc,
                           sizeof(constants_desc), NULL)) return;
    const uint64_t constants_address = ((uint64_t)(constants_desc[1] & 0xfffU) << 32) | constants_desc[0];
    const uint64_t input_address = ((uint64_t)(user_data[5] & 0xfffU) << 32) | user_data[4];
    const size_t input_count = user_data[6];
    if (!constants_address || !input_address || (user_data[5] >> 16 & 0x3fffU) != 4 ||
        !input_count || input_count > sizeof(input) / sizeof(input[0]) ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)constants_address, constants,
                           sizeof(constants), NULL) ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)input_address, input,
                           input_count * sizeof(input[0]), NULL)) {
        print_line("Compute shader capture | input buffers unavailable");
        return;
    }
    if (capture) {
        FILE *output = fopen("build/pm4-first-compute-inputs.bin", "wb");
        if (output) {
            const bool complete = fwrite(constants, sizeof(constants), 1, output) == 1 &&
                fwrite(input, sizeof(input[0]), input_count, output) == input_count;
            const int status = fclose(output);
            if (complete && status == 0) print_line("Compute shader capture | input buffers saved");
        }
    }
#ifdef BBIOS_TEST_VULKAN
    const char *spirv_path = getenv("BBIOS_TEST_VULKAN_SPIRV");
    if (!spirv_path) return;
    const uint32_t *image = user_data + 8;
    const uint32_t pixels = (image[2] & 0x3fffU) + 1;
    const uint32_t base_layer = image[5] & 0x1fffU;
    const uint32_t last_layer = (image[5] >> 13) & 0x1fffU;
    const bool compatible = (image[1] >> 20 & 0x3fU) == 4 && (image[1] >> 26 & 0xfU) == 7 &&
        (image[2] >> 14 & 0x3fffU) == 0 && (image[3] >> 28) == 12 &&
        (image[3] >> 12 & 0xffU) == 0 && base_layer == last_layer &&
        last_layer <= (image[4] & 0x1fffU) && pixels == input_count &&
        dispatch->groups[1] == 1 && dispatch->groups[2] == 1 &&
        dispatch->threads[0] == 64 && dispatch->threads[1] == 1 && dispatch->threads[2] == 1 &&
        dispatch->initiator == 1;
    if (!compatible) {
        char line[240];
        snprintf(line, sizeof(line),
                 "Live Vulkan boot dispatch | unsupported target | width=%u height=%u format=%u number=%u type=%u levels=0x%x layers=0x%x input=%u",
                 pixels, (image[2] >> 14 & 0x3fffU) + 1U, image[1] >> 20 & 0x3fU,
                 image[1] >> 26 & 0xfU, image[3] >> 28, image[3] >> 12 & 0xffU,
                 image[5] & 0x3ffffffU, (unsigned)input_count);
        print_line(line);
    } else {
        uint32_t *output_pixels = malloc(pixels * sizeof(*output_pixels));
        if (output_pixels &&
            bbios_vulkan_verify_first_dispatch(spirv_path, constants, input, pixels,
                                              dispatch->groups[0], output_pixels)) {
            if (write_first_compute_image(process, image, output_pixels, pixels)) {
                atomic_fetch_add(&g_verified_vulkan_dispatches, 1U);
                char line[140];
                snprintf(line, sizeof(line), "Live Vulkan boot dispatch | guest texture layer=%u | writeback verified",
                         base_layer);
                print_line(line);
            } else {
                print_line("Live Vulkan boot dispatch | verified host image; guest texture writeback failed");
            }
        } else {
            print_line("Live Vulkan boot dispatch | failed verification");
        }
        free(output_pixels);
    }
#endif
}

static void capture_compute_shader(const bbios_pm4_dispatch_t *dispatch,
                                   const bbios_pm4_compute_state_t *compute, bool first) {
    const bool capture = first && getenv("BBIOS_CAPTURE_COMPUTE_SHADER") != NULL;
#ifdef BBIOS_TEST_VULKAN
    if (!capture && !getenv("BBIOS_TEST_VULKAN_SPIRV")) return;
#else
    if (!capture) return;
#endif
    const uint64_t address = dispatch->program_address;

    // The opening literal points at the OrbShdr shader metadata in eight-byte units.
    uint32_t prologue[2];
    HANDLE process = GetCurrentProcess();
    if (!address || address > UINTPTR_MAX ||
        !ReadProcessMemory(process, (const void *)(uintptr_t)address, prologue, sizeof(prologue), NULL) ||
        prologue[0] != 0xbeeb03ffU) {
        print_line("Compute shader capture | unsupported prologue");
        return;
    }
    const uint64_t metadata_offset = ((uint64_t)prologue[1] + 1U) * 8U;
    enum { max_shader_bytes = 256 * 1024 };
    uint32_t metadata[8];
    if (metadata_offset > max_shader_bytes ||
        address > UINTPTR_MAX - metadata_offset - sizeof(metadata)) {
        print_line("Compute shader capture | metadata outside capture limit");
        return;
    }
    if (!ReadProcessMemory(process, (const void *)(uintptr_t)(address + metadata_offset),
                           metadata, sizeof(metadata), NULL)) {
        print_line("Compute shader capture | metadata unavailable");
        return;
    }
    const uint32_t *info = metadata;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) info++;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) {
        print_line("Compute shader capture | missing OrbShdr metadata");
        return;
    }
    const size_t code_bytes = info[2] >> 8;
    if (code_bytes < sizeof(prologue) || code_bytes > metadata_offset + sizeof(uint32_t) ||
        code_bytes % sizeof(uint32_t) != 0) {
        print_line("Compute shader capture | invalid code size");
        return;
    }
    // The known SPIR-V variant consumes the first two buffer descriptors and one image.
    if (info[4] == 0x306ce628U && info[5] == 0) {
        inspect_first_compute_inputs(process, compute->registers + 0x40, dispatch, capture);
    }
    if (!capture) return;
    void *code = malloc(code_bytes);
    if (!code) return;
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
}

static void trace_first_compute_submit(uint32_t queue, uint32_t next_word) {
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
#if defined(BBIOS_TEST_THREADS)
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
    if (returning && result == 0 && g_live_ctx &&
        (!strcmp(name, "sceKernelMapDirectMemory") || !strcmp(name, "sceKernelMapFlexibleMemory"))) {
        const uint64_t out_ptr = g_live_ctx->rdi;
        if (out_ptr) {
            while (atomic_flag_test_and_set_explicit(&g_mapping_lock, memory_order_acquire)) {}
            if (g_guest_mapping_count < sizeof(g_guest_mappings) / sizeof(g_guest_mappings[0])) {
                size_t i = g_guest_mapping_count++;
                g_guest_mappings[i].begin = *(const uint64_t *)(uintptr_t)out_ptr;
                g_guest_mappings[i].size = g_live_ctx->rsi;
                g_guest_mappings[i].prot = (uint32_t)g_live_ctx->rdx;
            }
            atomic_flag_clear_explicit(&g_mapping_lock, memory_order_release);
        }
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
    }
    if (atomic_load(&seen[slot])) return;
    char buf[256];
    snprintf(buf, sizeof(buf), "Main HLE | %s | %s | result=0x%llx",
             returning ? "return" : "enter", name, (unsigned long long)result);
    print_line(buf);
    if (returning) atomic_store(&seen[slot], true);
}

#if defined(BBIOS_TEST_THREADS)
static uint64_t headless_query_memory_protection(
    uint64_t address, uint64_t start_out, uint64_t end_out,
    uint64_t prot_out, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    uint64_t result = BBIOS_ORBIS_ERROR_EINVAL;
    while (atomic_flag_test_and_set_explicit(&g_mapping_lock, memory_order_acquire)) {}
    for (size_t i = g_guest_mapping_count; i > 0; --i) {
        uint64_t start = g_guest_mappings[i - 1].begin;
        uint64_t size = g_guest_mappings[i - 1].size;
        if (address >= start && address - start < size) {
            if (start_out) *(uint64_t *)(uintptr_t)start_out = start;
            if (end_out) *(uint64_t *)(uintptr_t)end_out = start + size;
            if (prot_out) *(uint32_t *)(uintptr_t)prot_out = g_guest_mappings[i - 1].prot;
            result = BBIOS_ORBIS_OK;
            break;
        }
    }
    atomic_flag_clear_explicit(&g_mapping_lock, memory_order_release);
    return result;
}

static void report_worker_failure(const bbios_x64_context_t *ctx) {
    char buf[300];
    snprintf(buf, sizeof(buf), "Worker fault registers | RDI=0x%llx RSI=0x%llx RAX=0x%llx RCX=0x%llx RDX=0x%llx",
             (unsigned long long)ctx->rdi, (unsigned long long)ctx->rsi,
             (unsigned long long)ctx->rax, (unsigned long long)ctx->rcx,
             (unsigned long long)ctx->rdx);
    print_line(buf);

    bbios_trap_info_t trap;
    bbios_cpu_get_last_trap_info(&trap);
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
    for (size_t i = 0; i < unique_calls && i < 120; ++i) {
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

static uint64_t g_initial_stack_top = 0ULL;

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
#endif
    bbios_hle_register_nid("libkernel", "WFcfL2lzido",
                           "sceKernelQueryMemoryProtection", headless_query_memory_protection);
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
        const bool reached_checkpoint = atomic_load(&g_reached_submit);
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
        snprintf(buf, sizeof(buf), "Vulkan boot diagnostic | dispatches with verified guest writeback=%u",
                 verified);
        print_line(buf);
        if (!verified) result = 7;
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
