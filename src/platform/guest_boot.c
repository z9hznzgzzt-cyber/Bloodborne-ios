#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_hle.h"
#if defined(BBIOS_HAS_METAL_BACKEND)
#include "bbios/bbios_live_compute_metal.h"
#endif

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define BBIOS_LOG_MAX_BYTES (8U * 1024U * 1024U)

static atomic_bool g_session_started;
static atomic_bool g_stop_guest;
static atomic_bool g_guest_failed;
static atomic_bool g_log_ready;
static atomic_flag g_log_lock = ATOMIC_FLAG_INIT;
static atomic_uint g_next_log_thread_id;
static _Thread_local unsigned t_log_thread_id;
static char g_log_path[1200];
static FILE *g_log_file;
static uint64_t g_log_start_ns;
static size_t g_log_bytes_written;
static bool g_log_limit_logged;

static uint64_t log_monotonic_ns(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq;
    LARGE_INTEGER now;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    if (freq.QuadPart <= 0) return 0ULL;
    uint64_t ticks = (uint64_t)now.QuadPart;
    uint64_t f     = (uint64_t)freq.QuadPart;
    return (ticks / f) * 1000000000ULL + ((ticks % f) * 1000000000ULL) / f;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static void close_boot_log_locked(void) {
    while (atomic_flag_test_and_set(&g_log_lock)) {}
    if (g_log_file) {
        fflush(g_log_file);
        fclose(g_log_file);
        g_log_file = NULL;
    }
    atomic_flag_clear(&g_log_lock);
}

void bbios_guest_boot_log(const char *message) {
    if (!message || !atomic_load(&g_log_ready)) return;
    if (t_log_thread_id == 0U) {
        t_log_thread_id = atomic_fetch_add(&g_next_log_thread_id, 1U) + 1U;
    }
    const unsigned tid = t_log_thread_id - 1U;
    const uint64_t now_ns = log_monotonic_ns();
    const double elapsed_s = now_ns >= g_log_start_ns ? (double)(now_ns - g_log_start_ns) / 1e9 : 0.0;
    char prefix[48];
    const int plen = snprintf(prefix, sizeof(prefix), "[+%7.3fs][T%u] ", elapsed_s, tid);
    const size_t mlen = strlen(message);

    while (atomic_flag_test_and_set(&g_log_lock)) {}
    if (!g_log_file && g_log_path[0]) {
        g_log_file = fopen(g_log_path, "ab");
    }
    if (g_log_file) {
        if (g_log_bytes_written < BBIOS_LOG_MAX_BYTES) {
            if (plen > 0) {
                fwrite(prefix, 1, (size_t)plen, g_log_file);
                g_log_bytes_written += (size_t)plen;
            }
            fwrite(message, 1, mlen, g_log_file);
            fwrite("\n", 1, 1, g_log_file);
            g_log_bytes_written += mlen + 1U;
            fflush(g_log_file);
        } else if (!g_log_limit_logged) {
            static const char kLimitMsg[] = "[log atingiu limite de 8 MB]\n";
            g_log_limit_logged = true;
            fwrite(kLimitMsg, 1, sizeof(kLimitMsg) - 1U, g_log_file);
            fflush(g_log_file);
        }
    }
    atomic_flag_clear(&g_log_lock);
}

int bbios_guest_boot_prepare(const char *eboot_path, bbios_x64_context_t *context,
                            bbios_reloc_stats_t *relocations) {
    uint8_t *image = NULL;
    uint64_t entry = 0;
    const int load = bbios_load_fself_or_elf_eboot(eboot_path, &image, &entry);
    char line[160];
    snprintf(line, sizeof(line), "Loader eboot | status=%d", load);
    bbios_guest_boot_log(line);
    if (load != BBIOS_LOAD_OK) return 2;
    if (bbios_relocate_loaded_eboot(eboot_path, relocations) != 0) {
        bbios_guest_boot_log("Falha ao aplicar as realocacoes");
        bbios_unload_eboot_image();
        return 3;
    }
    bbios_guest_boot_log("Realocacoes concluidas");

    bbios_cpu_init(false);
    bbios_cpu_clear_trap_info();
    uint64_t stack = 0;
    uint64_t arguments = 0;
    if (bbios_prepare_orbis_entry_stack(&stack, &arguments) != 0) {
        bbios_guest_boot_log("Falha ao preparar a pilha inicial");
        bbios_unload_eboot_image();
        return 4;
    }
    bbios_cpu_reset_context(context, image, stack, bbios_get_initial_tls_base());
    context->rip = entry;
    context->rdi = arguments;
    return 0;
}

int bbios_guest_compare(bbios_x64_context_t *parent, uint64_t target, uint64_t a, uint64_t b) {
    if (!parent || !target) return 0;
    bbios_x64_context_t comparator = *parent;
    comparator.rsp = (parent->rsp - 256ULL) & ~15ULL;
    comparator.rdi = a;
    comparator.rsi = b;
    comparator.trap_reason = BBIOS_TRAP_NONE;
    bbios_aot_indirect_call(&comparator, target, 0x00007FFFDEAD0000ULL);
    return (int)(int32_t)(uint32_t)comparator.rax;
}

static void run_guest_context(bbios_x64_context_t *context) {
    uint64_t loops = 0ULL;
    uint64_t next_hb_ns = 35000000000ULL;
    unsigned hb_count = 0U;
    while (context->rip && !atomic_load(&g_stop_guest)) {
        const int result = bbios_cpu_step_or_run(context, 1000);
        if (result != BBIOS_STEP_OK) {
            atomic_store(&g_guest_failed, true);
            atomic_store(&g_stop_guest, true);
            char line[200];
            const uint64_t base = (uintptr_t)context->guest_image_base;
            snprintf(line, sizeof(line),
                     "Zero-JIT guest stopped | status=%d | RIP=0x%llx | guest base=0x%llx | trap=%u",
                     result, (unsigned long long)context->rip, (unsigned long long)base,
                     context->trap_reason);
            puts(line);
            bbios_guest_boot_log(line);
            break;
        }
        ++loops;
        if (hb_count < 4U && (loops & 0x7FU) == 0ULL) {
            const uint64_t now = log_monotonic_ns();
            const uint64_t elapsed = now >= g_log_start_ns ? (now - g_log_start_ns) : 0ULL;
            if (elapsed >= next_hb_ns) {
                ++hb_count;
                next_hb_ns = elapsed + 20000000000ULL;
                const uint64_t base = (uintptr_t)context->guest_image_base;
                const uint64_t rva = (context->rip >= base) ? (context->rip - base) : context->rip;
                char hb[160];
                snprintf(hb, sizeof(hb), "Heartbeat | RVA=0x%llx | loops=%llu",
                         (unsigned long long)rva, (unsigned long long)loops);
                bbios_guest_boot_log(hb);
            }
        }
    }
    bbios_aot_telemetry_t flush_tel;
    bbios_cpu_get_telemetry(&flush_tel);
}

int bbios_guest_boot_run(const char *documents, uint64_t direct_bytes, uint64_t flexible_bytes) {
    if (atomic_exchange(&g_session_started, true)) return 6;
    if (!documents || !documents[0]) {
        atomic_store(&g_session_started, false);
        return 7;
    }
    int log_length = snprintf(g_log_path, sizeof(g_log_path), "%s/Diagnostico.log", documents);
    if (log_length < 0 || (size_t)log_length >= sizeof(g_log_path)) {
        atomic_store(&g_session_started, false);
        return 7;
    }
    FILE *log = fopen(g_log_path, "wb");
    if (!log) {
        atomic_store(&g_session_started, false);
        return 7;
    }
    while (atomic_flag_test_and_set(&g_log_lock)) {}
    g_log_file = log;
    g_log_start_ns = log_monotonic_ns();
    g_log_bytes_written = 0;
    g_log_limit_logged = false;
    atomic_flag_clear(&g_log_lock);
    atomic_store(&g_next_log_thread_id, 0U);
    t_log_thread_id = 0U;
    atomic_store(&g_log_ready, true);
#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
    bbios_guest_boot_log("Inicio do diagnostico | CPU Zero-JIT | GPU MoltenVK/shadPS4 | Build 2007");
#else
    bbios_guest_boot_log("Inicio do diagnostico | CPU Zero-JIT | GPU Metal | Build 2007");
#endif
    if (bbios_memory_init(direct_bytes, flexible_bytes) != 0) {
        bbios_guest_boot_log("Falha na inicializacao da memoria");
        atomic_store(&g_log_ready, false);
        close_boot_log_locked();
        atomic_store(&g_session_started, false);
        return 1;
    }

    bbios_hle_init(documents);
    bbios_hle_set_boot_logger(bbios_guest_boot_log);
    char root[1024];
    if (bbios_hle_find_game_root(documents, root, sizeof(root)) != 0) {
        bbios_guest_boot_log("Dump ausente | copie a pasta games inteira com games/eboot.bin");
        bbios_memory_shutdown();
        atomic_store(&g_log_ready, false);
        close_boot_log_locked();
        atomic_store(&g_session_started, false);
        return 2;
    }
    char binary[1200];
    const int length = snprintf(binary, sizeof(binary), "%s/eboot.bin", root);
    bbios_guest_boot_log("Caminho solicitado para o eboot:");
    bbios_guest_boot_log(binary);
    char metadata[1200];
    int metadata_status = bbios_hle_translate_orbis_path("/app0/sce_sys/param.sfo", metadata, sizeof(metadata));
    FILE *param = metadata_status == 0 ? fopen(metadata, "rb") : NULL;
    bool metadata_ready = false;
    if (!param) {
        bbios_guest_boot_log("/app0/sce_sys/param.sfo | nao foi possivel abrir");
    } else {
        unsigned char header[4];
        metadata_ready = fread(header, 1, sizeof(header), param) == sizeof(header);
        fclose(param);
        bbios_guest_boot_log(metadata_ready ? "/app0/sce_sys/param.sfo | leitura OK" :
                                    "/app0/sce_sys/param.sfo | leitura incompleta");
    }
    bbios_x64_context_t context;
    bbios_reloc_stats_t relocations = {0};
    const int result = !metadata_ready ? 8 : (length < 0 || (size_t)length >= sizeof(binary)) ? 2 :
        bbios_guest_boot_prepare(binary, &context, &relocations);
    if (result != 0) {
        bbios_memory_shutdown();
        atomic_store(&g_log_ready, false);
        close_boot_log_locked();
        atomic_store(&g_session_started, false);
        return result;
    }

    bbios_hle_set_guest_compar_runner(bbios_guest_compare);
    bbios_hle_set_guest_thread_runner(run_guest_context);
#if defined(BBIOS_HAS_METAL_BACKEND)
    bbios_gpu_start_live_compute(documents);
#endif
    bbios_aot_telemetry_t telemetry;
    bbios_cpu_get_telemetry(&telemetry);
    char entry_line[160];
    snprintf(entry_line, sizeof(entry_line), "Entrada do guest | RVA=0x%llx | funcoes AOT=%llu",
             (unsigned long long)(context.rip - (uintptr_t)context.guest_image_base),
             (unsigned long long)telemetry.aot_registered_funcs);
    bbios_guest_boot_log(entry_line);
    puts("Zero-JIT boot | eboot loaded; entering guest");
    run_guest_context(&context);
    atomic_store(&g_stop_guest, true);
    bbios_guest_boot_log(atomic_load(&g_guest_failed) ? "Sessao interrompida por erro de CPU" :
                                                       "Sessao do guest terminada");
    atomic_store(&g_log_ready, false);
    close_boot_log_locked();
    return atomic_load(&g_guest_failed) ? 5 : 0;
}
