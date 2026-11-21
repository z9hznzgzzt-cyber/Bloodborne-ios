#import "GuestBoot.h"
#import "bbios/bbios_cpu.h"
#import "bbios/bbios_hle.h"
#import "bbios/bbios_memory.h"

#include <stdatomic.h>
#include <string.h>

static void (^gReport)(NSString *);
static uintptr_t gImageBase;
static atomic_bool gAttempted, gStop, gFinished, gReady, gGraphicsSubmit, gWorkerFailed;
static atomic_bool gSawInit, gSawMain;
static atomic_uint gGraphicsMessages;
static atomic_ullong gMainRIP, gMainSteps;
static _Atomic(const char *) gMainHLE;
static _Thread_local bool gIsWorker;
static _Thread_local const char *gThreadHLE;

static const int BootTimeoutSeconds = 180;

static NSString *HLEName(const char *name) {
    return name ? [NSString stringWithUTF8String:name] : @"nenhuma";
}

void bbios_test_boot_rip(uint64_t rip) {
    if (!gImageBase || gIsWorker) return;
    if (rip == gImageBase + 0x20 && !atomic_exchange(&gSawInit, true))
        gReport(@"Boot | DT_INIT alcançado");
    if (rip == gImageBase + 0x1e4a6c0 && !atomic_exchange(&gSawMain, true))
        gReport(@"Boot | endereço candidato de main alcançado");
}

void bbios_test_boot_hle(uint64_t slot, const char *name, bool returning, uint64_t result) {
    (void)slot;
    if (atomic_load(&gStop) || !name) return;
    gThreadHLE = name;
    if (!gIsWorker) atomic_store(&gMainHLE, returning ? NULL : name);
    bool graphics = strstr(name, "Gnm") || strstr(name, "VideoOut");
    if (graphics && atomic_fetch_add(&gGraphicsMessages, 1) < 40) {
        @autoreleasepool {
            gReport([NSString stringWithFormat:@"GPU | %@ | %@ | %@ | retorno=0x%llx",
                     gIsWorker ? @"thread" : @"principal", returning ? @"retornou" : @"entrou",
                     HLEName(name), (unsigned long long)result]);
        }
    }
    if (returning && (!strcmp(name, "sceGnmSubmitCommandBuffers") ||
                      !strcmp(name, "sceGnmSubmitAndFlipCommandBuffers"))) {
        atomic_store(&gGraphicsSubmit, true);
        atomic_store(&gStop, true);
    }
}

static void ReportTrap(const char *role, int status, const bbios_x64_context_t *cpu) {
    @autoreleasepool {
        gReport([NSString stringWithFormat:@"Boot | falha %s | CPU=%d | trap=%u | RVA=0x%llx | RDI=0x%llx | HLE anterior=%@",
                 role, status, cpu->trap_reason, (unsigned long long)(cpu->rip - gImageBase),
                 (unsigned long long)cpu->rdi, HLEName(gThreadHLE)]);
    }
}

static void RunGuestThread(bbios_x64_context_t *cpu) {
    gIsWorker = true;
    @autoreleasepool {
        gReport([NSString stringWithFormat:@"Boot | thread convidada | RVA=0x%llx",
                 (unsigned long long)(cpu->rip - gImageBase)]);
    }
    while (!atomic_load(&gStop) && cpu->rip != 0) {
        int status = bbios_cpu_step_or_run(cpu, 1000);
        if (status != BBIOS_STEP_OK) {
            if (!atomic_exchange(&gWorkerFailed, true)) ReportTrap("thread", status, cpu);
            atomic_store(&gStop, true);
            break;
        }
    }
}

static void ReportBootProgress(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15LL * NSEC_PER_SEC),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        if (atomic_load(&gFinished) || !atomic_load(&gReady)) return;
        const char *pending = atomic_load(&gMainHLE);
        gReport([NSString stringWithFormat:@"Boot | progresso | passos=%llu | RVA=0x%llx | HLE principal em curso=%@",
                 atomic_load(&gMainSteps), atomic_load(&gMainRIP), HLEName(pending)]);
        ReportBootProgress();
    });
}

static int CompareGuestElements(bbios_x64_context_t *parent, uint64_t target,
                                uint64_t first, uint64_t second) {
    bbios_x64_context_t child = *parent;
    child.rsp = (parent->rsp - 256ULL) & ~0xFULL;
    child.rdi = first;
    child.rsi = second;
    child.trap_reason = BBIOS_TRAP_NONE;
    bbios_aot_indirect_call(&child, target, 0x00007FFFDEAD0000ULL);
    if (child.trap_reason != BBIOS_TRAP_NONE) {
        parent->trap_reason = child.trap_reason;
    }
    return (int)(int32_t)child.rax;
}

void RunGuestBoot(NSURL *gameRoot, void (^report)(NSString *)) {
    if (atomic_exchange(&gAttempted, true)) return;
    gReport = [report copy];
    NSURL *binary = [gameRoot URLByAppendingPathComponent:@"eboot.bin" isDirectory:NO];
    report(@"Boot | reservando memória Orbis");
    if (bbios_memory_init(BBIOS_DIRECT_MEM_12GB_BYTES, BBIOS_FLEX_MEM_12GB_BYTES) != 0) {
        report(@"Boot interrompido | falha ao reservar memória Orbis");
        return;
    }

    uint8_t *image = NULL;
    uint64_t entry = 0;
    uint64_t stack = 0, args = 0;
    bbios_reloc_stats_t relocations = {0};
    bbios_x64_context_t cpu;
    bbios_aot_telemetry_t telemetry;
    int status = BBIOS_STEP_OK;
    size_t blocks = 0;
    const size_t budget = 1000000000;

    bbios_hle_init(gameRoot.fileSystemRepresentation);
    bbios_hle_set_guest_compar_runner(CompareGuestElements);
    status = bbios_load_fself_or_elf_eboot(binary.fileSystemRepresentation, &image, &entry);
    if (status != BBIOS_LOAD_OK) {
        report([NSString stringWithFormat:@"Boot interrompido | carregador: %d", status]);
        goto cleanup;
    }
    report(@"Boot | executável carregado");

    if (bbios_relocate_loaded_eboot(binary.fileSystemRepresentation, &relocations) != 0) {
        report(@"Boot interrompido | falha nas relocações");
        goto cleanup;
    }
    report([NSString stringWithFormat:@"Boot | RELA=%u | PLT=%u | imports provisórios=%u",
            relocations.rela_applied, relocations.jmprel_bound, relocations.auto_stubbed_nids]);

    if (bbios_prepare_orbis_entry_stack(&stack, &args) != 0) {
        report(@"Boot interrompido | falha ao preparar a pilha");
        goto cleanup;
    }
    gImageBase = (uintptr_t)image;
    bbios_hle_set_guest_thread_runner(RunGuestThread);
    bbios_cpu_init(false);
    bbios_cpu_clear_trap_info();
    bbios_cpu_reset_context(&cpu, image, stack, bbios_get_initial_tls_base());
    cpu.rip = entry;
    cpu.rdi = args;
    bbios_cpu_get_telemetry(&telemetry);
    report([NSString stringWithFormat:@"Boot | entrando no executável | RVA=0x%llx | AOT=%llu",
            (unsigned long long)(entry - (uintptr_t)image),
            (unsigned long long)telemetry.aot_registered_funcs]);

    atomic_store(&gReady, true);
    atomic_store(&gMainRIP, entry - gImageBase);
    ReportBootProgress();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)BootTimeoutSeconds * NSEC_PER_SEC),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        if (atomic_load(&gFinished)) return;
        atomic_store(&gStop, true);
        gReport([NSString stringWithFormat:@"Boot | tempo de teste esgotado | HLE principal em curso=%@ | passos=%llu",
                 HLEName(atomic_load(&gMainHLE)), atomic_load(&gMainSteps)]);
    });

    while (blocks < budget && !atomic_load(&gStop) && cpu.rip != 0) {
        status = bbios_cpu_step_or_run(&cpu, 1000);
        if (status != BBIOS_STEP_OK) break;
        blocks += 1000;
        atomic_store(&gMainSteps, blocks);
        atomic_store(&gMainRIP, cpu.rip - gImageBase);
    }
    atomic_store(&gStop, true);
    atomic_store(&gFinished, true);
    bbios_cpu_get_telemetry(&telemetry);
    if (status != BBIOS_STEP_OK) {
        ReportTrap("principal", status, &cpu);
    } else if (atomic_load(&gWorkerFailed)) {
        report(@"Boot | teste encerrado após falha em thread convidada");
    } else if (atomic_load(&gGraphicsSubmit)) {
        report(@"Boot | primeiro envio GNM alcançado | renderizador ainda simulado");
    } else if (cpu.rip == 0) {
        report(@"Boot | execução encerrou antes do primeiro envio GNM");
    } else {
        report([NSString stringWithFormat:@"Boot | limite do teste atingido | RVA=0x%llx",
                (unsigned long long)(cpu.rip - gImageBase)]);
    }
    report([NSString stringWithFormat:@"Boot | instruções interpretadas=%llu | chamadas HLE=%llu",
            (unsigned long long)telemetry.interp_fallback_insts,
            (unsigned long long)telemetry.hle_trampoline_calls]);

    // Guest workers may still be blocked in HLE. Keep guest mappings valid until app exit.
    return;

cleanup:
    bbios_hle_set_guest_compar_runner(NULL);
    if (stack != 0) bbios_release_orbis_entry_stack();
    if (image != NULL) bbios_unload_eboot_image();
    bbios_memory_shutdown();
}
