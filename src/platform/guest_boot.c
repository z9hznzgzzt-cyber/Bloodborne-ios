#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_hle.h"
#if defined(BBIOS_HAS_METAL_BACKEND)
#include "bbios/bbios_live_compute_metal.h"
#endif

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

static atomic_bool g_session_started;
static atomic_bool g_stop_guest;
static atomic_bool g_guest_failed;
static atomic_bool g_log_ready;
static atomic_flag g_log_lock = ATOMIC_FLAG_INIT;
static char g_log_path[1200];

void bbios_guest_boot_log(const char *message) {
    if (!message || !atomic_load(&g_log_ready)) return;
    while (atomic_flag_test_and_set(&g_log_lock)) {}
    FILE *log = fopen(g_log_path, "ab");
    if (log) {
        fwrite(message, 1, strlen(message), log);
        fwrite("\n", 1, 1, log);
        fclose(log);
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
    }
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
    fclose(log);
    atomic_store(&g_log_ready, true);
    bbios_guest_boot_log("Inicio do diagnostico | CPU Zero-JIT");
    if (bbios_memory_init(direct_bytes, flexible_bytes) != 0) {
        bbios_guest_boot_log("Falha na inicializacao da memoria");
        atomic_store(&g_log_ready, false);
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
    return atomic_load(&g_guest_failed) ? 5 : 0;
}
